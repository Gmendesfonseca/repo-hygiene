mod common;

use std::path::Path;

use common::*;
use serde_json::Value;

/// Commits `name` holding the key, deletes it again and returns the adding commit.
fn add_and_delete(dir: &Path, name: &str, key: &str) -> String {
    write(dir, name, format!("x\nkey = {key}\n"));
    let added = commit_all(dir, "add");
    std::fs::remove_file(dir.join(name)).unwrap();
    commit_all(dir, "remove");
    added
}

fn history_secrets(dir: &Path) -> (i32, Vec<Value>) {
    let (code, stdout, stderr) = check(dir, &["--history", "--format", "json"]);
    assert!(!stdout.is_empty(), "no report: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let hits = findings(&report, "secrets")
        .into_iter()
        .filter(|f| f["severity"] != "info")
        .collect();
    (code, hits)
}

#[test]
fn a_deleted_secret_is_found_only_with_history() {
    let repo = clean_repo();
    let key = fake_aws_key();
    let added = add_and_delete(repo.path(), "conf/old.txt", &key);

    let (code, stdout, _) = check(repo.path(), &[]);
    assert_eq!(code, 0, "{stdout}");

    let (code, hits) = history_secrets(repo.path());
    assert_eq!(code, 1);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0]["file"], "conf/old.txt");
    assert_eq!(hits[0]["line"], 2);
    assert_eq!(hits[0]["rule"], "aws-access-key-id");
    let commit = hits[0]["commit"].as_str().unwrap();
    assert!(commit.len() >= 7 && commit.len() < 40 && added.starts_with(commit));

    let (_, text, _) = check(repo.path(), &["--history"]);
    assert!(text.contains("conf/old.txt:2"), "{text}");
    assert!(text.contains(commit), "{text}");
    assert!(text.contains("AKIA****") && !text.contains(&key), "{text}");
}

#[test]
fn a_secret_is_reported_once_with_the_commit_that_introduced_it() {
    let repo = clean_repo();
    let key = fake_aws_key();
    write(repo.path(), "a.txt", format!("{key}\n"));
    let added = commit_all(repo.path(), "add");
    write(repo.path(), "a.txt", format!("{key}\nmore\n"));
    commit_all(repo.path(), "edit");
    write(repo.path(), "b.txt", format!("copy {key}\n"));
    commit_all(repo.path(), "copy");
    std::fs::remove_file(repo.path().join("a.txt")).unwrap();
    std::fs::remove_file(repo.path().join("b.txt")).unwrap();
    commit_all(repo.path(), "remove");

    let (_, hits) = history_secrets(repo.path());

    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0]["file"], "a.txt");
    assert!(added.starts_with(hits[0]["commit"].as_str().unwrap()));
}

#[test]
fn what_the_working_tree_reports_is_not_repeated() {
    let repo = clean_repo();
    write(repo.path(), "a.txt", format!("{}\n", fake_aws_key()));
    commit_all(repo.path(), "add");
    write(repo.path(), "a.txt", format!("moved\n{}\n", fake_aws_key()));
    commit_all(repo.path(), "move");

    let (code, hits) = history_secrets(repo.path());

    assert_eq!(code, 1);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0]["line"], 2);
    assert!(hits[0]["commit"].is_null());
}

#[test]
fn every_ref_is_scanned_including_tagged_blobs_and_merge_resolutions() {
    let repo = clean_repo();
    let dir = repo.path();
    git_output(dir, &["checkout", "-q", "-b", "side"]);
    add_and_delete(dir, "side.txt", &fake_aws_key());
    git_output(dir, &["checkout", "-q", "main"]);

    let token = ["ghp", "_", &"a1B2".repeat(9)].concat();
    let loose = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(loose.path(), &token).unwrap();
    let blob = git_output(dir, &["hash-object", "-w", loose.path().to_str().unwrap()]);
    git_output(dir, &["tag", "loose", &blob]);

    // A secret that only exists in the result of a merge.
    git_output(dir, &["checkout", "-q", "-b", "feature"]);
    write(dir, "f.txt", "f\n");
    commit_all(dir, "feature");
    git_output(dir, &["checkout", "-q", "main"]);
    git_output(dir, &["merge", "-q", "--no-ff", "--no-commit", "feature"]);
    write(dir, "merged.txt", other_aws_key());
    let merge = commit_all(dir, "merge");
    git_output(dir, &["rm", "-q", "merged.txt"]);
    git_output(dir, &["commit", "-q", "-m", "drop"]);

    let (_, hits) = history_secrets(dir);

    let files: Vec<_> = hits.iter().filter_map(|f| f["file"].as_str()).collect();
    assert!(files.contains(&"side.txt"), "{hits:?}");
    assert!(files.contains(&"merged.txt"), "{hits:?}");
    assert!(hits.iter().any(|f| f["rule"] == "github-token"), "{hits:?}");
    let merged = hits.iter().find(|f| f["file"] == "merged.txt").unwrap();
    assert!(merge.starts_with(merged["commit"].as_str().unwrap()));
}

#[test]
fn replace_refs_do_not_hide_history() {
    let repo = clean_repo();
    let added = add_and_delete(repo.path(), "a.txt", &fake_aws_key());
    let parent = git_output(repo.path(), &["rev-parse", &format!("{added}^")]);
    git_output(repo.path(), &["replace", &added, &parent]);

    let (_, hits) = history_secrets(repo.path());

    assert_eq!(hits.len(), 1, "{hits:?}");
}

#[test]
fn the_allowlist_applies_to_history() {
    let repo = clean_repo();
    add_and_delete(repo.path(), "fixtures/a.txt", &fake_aws_key());
    write(repo.path(), ".repo-hygiene-allow", "fixtures/**\n");

    let (code, hits) = history_secrets(repo.path());

    assert_eq!((code, hits.len()), (0, 0), "{hits:?}");
}

#[test]
fn a_history_entry_silences_one_commit_of_one_file_only() {
    let repo = clean_repo();
    let first = add_and_delete(repo.path(), "t/a.txt", &fake_aws_key());
    add_and_delete(repo.path(), "t/b.txt", &other_aws_key());
    write(
        repo.path(),
        ".repo-hygiene-allow",
        format!("history:{}:t/a.txt\n", &first[..10]),
    );

    let (_, hits) = history_secrets(repo.path());
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0]["file"], "t/b.txt");

    // The entry says nothing about the working tree.
    write(repo.path(), "t/a.txt", format!("{}\n", fake_aws_key()));
    commit_all(repo.path(), "again");
    let (code, stdout, _) = check(repo.path(), &[]);
    assert_eq!(code, 1, "{stdout}");
}

#[test]
fn a_malformed_history_entry_is_an_error() {
    let repo = clean_repo();
    write(repo.path(), ".repo-hygiene-allow", "history:zz:a.txt\n");

    let (code, _, stderr) = check(repo.path(), &[]);

    assert_eq!(code, 2);
    assert!(stderr.contains("history:zz:a.txt"), "{stderr}");
}

#[test]
fn binary_and_oversized_blobs_are_skipped() {
    let repo = clean_repo();
    let key = fake_aws_key();
    write(repo.path(), "blob.bin", format!("{key}\0"));
    write(
        repo.path(),
        "big.txt",
        format!("{}\n{key}\n", "x".repeat(1024 * 1024)),
    );
    commit_all(repo.path(), "add");
    git_output(repo.path(), &["rm", "-q", "blob.bin", "big.txt"]);
    git_output(repo.path(), &["commit", "-q", "-m", "drop"]);

    let (code, hits) = history_secrets(repo.path());

    assert_eq!((code, hits.len()), (0, 0), "{hits:?}");
}

#[test]
fn a_shallow_clone_warns_that_history_is_incomplete() {
    let origin = clean_repo();
    add_and_delete(origin.path(), "a.txt", &fake_aws_key());
    let parent = tempfile::tempdir().unwrap();
    let url = format!("file://{}", origin.path().display());
    git_output(
        parent.path(),
        &["clone", "-q", "--depth", "1", &url, "copy"],
    );
    let copy = parent.path().join("copy");

    let (code, stdout, _) = check(&copy, &["--history"]);

    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("⚠ secrets"), "{stdout}");
    assert!(stdout.contains("shallow"), "{stdout}");
    let (_, full, _) = check(origin.path(), &["--history"]);
    assert!(!full.contains("shallow"), "{full}");
}

#[test]
fn history_outside_a_git_repository_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "README.md", good_readme());
    let (code, _, stderr) = check(dir.path(), &["--history"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("git repository"), "{stderr}");

    // A subdirectory is not the root either: history paths would not match.
    let repo = clean_repo();
    write(repo.path(), "sub/a.txt", "a\n");
    let (code, _, stderr) = check(&repo.path().join("sub"), &["--history"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("git repository"), "{stderr}");

    // An empty `.git` directory.
    std::fs::create_dir(dir.path().join(".git")).unwrap();
    let (code, _, stderr) = check(dir.path(), &["--history"]);
    assert_eq!(code, 2, "{stderr}");
}

#[cfg(unix)]
#[test]
fn hostile_file_names_are_harmless() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let repo = clean_repo();
    let dir = repo.path();
    let content = format!("{}\n", fake_aws_key());
    write(dir, "-rf --all", &content);
    let escape = "\u{1b}[2J\nfake.txt";
    write(dir, escape, format!("{}\n", other_aws_key()));
    let token = ["ghp", "_", &"a1B2".repeat(9)].concat();
    let not_utf8 = OsStr::from_bytes(b"caf\xe9.txt");
    std::fs::write(dir.join(not_utf8), token).unwrap();
    commit_all(dir, "add");
    for name in [OsStr::new("-rf --all"), OsStr::new(escape), not_utf8] {
        std::fs::remove_file(dir.join(name)).unwrap();
    }
    commit_all(dir, "remove");

    let (_, hits) = history_secrets(dir);
    assert_eq!(hits.len(), 3, "{hits:?}");

    let (code, text, _) = check(dir, &["--history"]);
    assert_eq!(code, 1);
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(
        !text.lines().any(|line| line.starts_with("fake.txt")),
        "{text:?}"
    );
    assert!(text.contains("-rf --all:1"), "{text}");
}

#[test]
fn a_repository_without_commits_has_an_empty_history() {
    let dir = tempfile::tempdir().unwrap();
    git_output(dir.path(), &["init", "-q"]);

    let (code, _, stderr) = check(dir.path(), &["--history"]);

    // Exit 1: the README and license are missing.
    assert_eq!(code, 1, "{stderr}");
}

#[test]
fn a_partial_clone_warns_and_fetches_nothing() {
    let origin = clean_repo();
    add_and_delete(origin.path(), "a.txt", &fake_aws_key());
    git_output(origin.path(), &["config", "uploadpack.allowFilter", "true"]);
    let parent = tempfile::tempdir().unwrap();
    let url = format!("file://{}", origin.path().display());
    git_output(
        parent.path(),
        &["clone", "-q", "--filter=blob:none", &url, "copy"],
    );

    let (code, stdout, stderr) = check(&parent.path().join("copy"), &["--history"]);

    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("partial clone"), "{stdout}");
}

#[test]
fn a_linked_worktree_is_a_repository_root_too() {
    let repo = clean_repo();
    add_and_delete(repo.path(), "a.txt", &fake_aws_key());
    let parent = tempfile::tempdir().unwrap();
    let linked = parent.path().join("linked");
    git_output(
        repo.path(),
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );

    let (code, hits) = history_secrets(&linked);

    assert_eq!((code, hits.len()), (1, 1), "{hits:?}");
}
