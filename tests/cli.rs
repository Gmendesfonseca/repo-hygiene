use std::path::Path;
use std::process::Command as Process;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use tempfile::TempDir;

const MIT_TEXT: &str = "MIT License\n\nCopyright (c) 2026 Test\n\n\
    Permission is hereby granted, free of charge, to any person obtaining a copy\n";

fn good_readme() -> String {
    let mut text = String::from("# Demo\n\n## Usage\n\nRun `demo`.\n");
    for i in 0..8 {
        text.push_str(&format!("More detail {i}.\n"));
    }
    text
}

fn git(dir: &Path, args: &[&str]) {
    let status = Process::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=test", "-c", "user.email=test@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("git is installed");
    assert!(status.success(), "git {args:?} failed");
}

/// Writes `files` into a new directory and commits them in a fresh git repository.
fn committed_repo(files: &[(&str, &str)]) -> TempDir {
    let dir = write_files(files);
    git(dir.path(), &["init", "-q"]);
    git(dir.path(), &["add", "--force", "."]);
    git(dir.path(), &["commit", "-q", "-m", "init"]);
    dir
}

fn write_files(files: &[(&str, &str)]) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    dir
}

fn clean_files() -> Vec<(&'static str, String)> {
    vec![
        ("README.md", good_readme()),
        ("LICENSE", MIT_TEXT.to_string()),
        (".gitignore", "target\n".to_string()),
        ("src/main.rs", "fn main() {}\n".to_string()),
    ]
}

fn clean_repo_with(extra: &[(&str, &str)]) -> TempDir {
    let mut files = clean_files();
    files.retain(|(name, _)| !extra.iter().any(|(extra_name, _)| extra_name == name));
    let mut all: Vec<(&str, &str)> = files.iter().map(|(n, c)| (*n, c.as_str())).collect();
    all.extend_from_slice(extra);
    committed_repo(&all)
}

fn cli() -> Command {
    Command::cargo_bin("repo-hygiene").unwrap()
}

fn fake_aws_key() -> String {
    ["AKIA", "ABCDEFGHIJKLMNOP"].concat()
}

#[test]
fn clean_repo_passes_with_exit_0() {
    let repo = clean_repo_with(&[]);

    cli()
        .args(["check"])
        .arg(repo.path())
        .assert()
        .code(0)
        .stdout(predicate::str::contains("Summary: 0 errors, 0 warnings"))
        .stdout(predicate::str::contains("detected MIT"));
}

#[test]
fn missing_license_is_an_error_with_exit_1() {
    let repo = committed_repo(&[("README.md", &good_readme()), (".gitignore", "target\n")]);

    cli()
        .arg("check")
        .arg(repo.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("✗ license"))
        .stdout(predicate::str::contains("Summary: 1 error, 0 warnings"));
}

#[test]
fn committed_env_file_is_flagged_by_gitignore_and_secrets_checks() {
    let repo = clean_repo_with(&[(".env", "DB_HOST=localhost\n")]);

    cli()
        .arg("check")
        .arg(repo.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            ".env: environment file is tracked",
        ))
        .stdout(predicate::str::contains(
            ".env:1 value in an environment file",
        ));
}

#[test]
fn untracked_env_file_is_not_reported_in_a_git_repo() {
    let repo = clean_repo_with(&[]);
    std::fs::write(repo.path().join(".env"), "DB_HOST=localhost\n").unwrap();

    cli().arg("check").arg(repo.path()).assert().code(0);
}

#[test]
fn fake_aws_key_is_reported_with_file_line_and_redacted_value() {
    let key = fake_aws_key();
    let repo = clean_repo_with(&[(
        "src/config.rs",
        &format!("// header\nconst K: &str = \"{key}\";\n"),
    )]);

    cli()
        .arg("check")
        .arg(repo.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("src/config.rs:2"))
        .stdout(predicate::str::contains("AKIA****"))
        .stdout(predicate::str::contains(&key).not());
}

#[test]
fn json_output_never_contains_the_secret_either() {
    let key = fake_aws_key();
    let repo = clean_repo_with(&[("notes.txt", &format!("key {key}\n"))]);

    cli()
        .args(["check", "--format", "json"])
        .arg(repo.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains(&key).not());
}

#[test]
fn allowlist_silences_matching_paths() {
    let key = fake_aws_key();
    let repo = clean_repo_with(&[
        ("fixtures/sample.txt", &format!("key {key}\n")),
        (".repo-hygiene-allow", "# test data\nfixtures/**\n"),
    ]);

    cli()
        .arg("check")
        .arg(repo.path())
        .assert()
        .code(0)
        .stdout(predicate::str::contains("Summary: 0 errors, 0 warnings"));
}

#[test]
fn json_report_has_the_documented_shape() {
    let repo = committed_repo(&[("README.md", "# Tiny\n")]);

    let output = cli()
        .args(["check", "--format", "json"])
        .arg(repo.path())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).expect("stdout is JSON");

    assert_eq!(report["schema_version"], 1);
    assert!(report["path"].is_string());
    assert_eq!(report["summary"]["errors"], 1);
    assert_eq!(report["summary"]["warnings"], 3);

    let names: Vec<&str> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["readme", "license", "gitignore", "secrets"]);

    let license = &report["checks"][1]["findings"][0];
    assert_eq!(license["severity"], "error");
    for key in ["severity", "message", "file", "line", "rule"] {
        assert!(license.get(key).is_some(), "finding is missing '{key}'");
    }
    assert!(license["file"].is_null());
}

#[test]
fn json_findings_carry_file_line_and_rule() {
    let key = fake_aws_key();
    let repo = clean_repo_with(&[("a.txt", &format!("x\n{key}\n"))]);

    let output = cli()
        .args(["check", "--format", "json"])
        .arg(repo.path())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();

    let finding = &report["checks"][3]["findings"][0];
    assert_eq!(finding["file"], "a.txt");
    assert_eq!(finding["line"], 2);
    assert_eq!(finding["rule"], "aws-access-key-id");
}

#[test]
fn fail_on_warn_turns_warnings_into_exit_1() {
    // Everything present, but the README is thin: warnings only.
    let repo = clean_repo_with(&[("README.md", "# Demo\n\n## Usage\n")]);

    cli().arg("check").arg(repo.path()).assert().code(0);
    cli()
        .args(["check", "--fail-on", "warn"])
        .arg(repo.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("⚠ readme"));
}

#[test]
fn min_readme_lines_is_configurable() {
    let repo = clean_repo_with(&[("README.md", "# Demo\n\n## Usage\n")]);

    cli()
        .args(["check", "--fail-on", "warn", "--min-readme-lines", "3"])
        .arg(repo.path())
        .assert()
        .code(0);
}

#[test]
fn a_plain_directory_is_scanned_by_walking_the_filesystem() {
    let dir = write_files(&[
        ("README.md", &good_readme()),
        ("LICENSE", MIT_TEXT),
        (".gitignore", "target\n"),
        ("node_modules/pkg/index.js", "x\n"),
    ]);

    cli()
        .arg("check")
        .arg(dir.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("node_modules/ is present"));
}

#[test]
fn missing_path_exits_2() {
    cli()
        .args(["check", "/definitely/not/a/real/path"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("error:"));
}

#[test]
fn bad_flag_values_exit_2() {
    let repo = clean_repo_with(&[]);

    cli()
        .args(["check", "--format", "yaml"])
        .arg(repo.path())
        .assert()
        .code(2);
    cli()
        .args(["check", "--github", "not-a-slug"])
        .arg(repo.path())
        .assert()
        .code(2);
}

#[test]
fn invalid_allowlist_glob_exits_2() {
    let repo = clean_repo_with(&[(".repo-hygiene-allow", "[unclosed\n")]);

    cli().arg("check").arg(repo.path()).assert().code(2);
}

#[cfg(not(feature = "github"))]
#[test]
fn owner_audit_needs_the_github_feature() {
    cli()
        .args(["--owner", "someone"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("`github` cargo feature"));
}
