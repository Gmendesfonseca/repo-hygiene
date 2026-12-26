mod common;

use common::*;
use serde_json::Value;
use tempfile::TempDir;

const CONFIG: &str = ".repo-hygiene.toml";

/// A clean repository with a short README, so that only warnings remain.
fn thin_repo(config: &str) -> TempDir {
    let repo = clean_repo();
    write(repo.path(), "README.md", "# Demo\n\n## Usage\n");
    write(repo.path(), CONFIG, config);
    commit_all(repo.path(), "thin");
    repo
}

fn report(dir: &std::path::Path, args: &[&str]) -> Value {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(args);
    let (_, stdout, stderr) = check(dir, &all);
    serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("no report: {stderr}"))
}

#[test]
fn fail_on_comes_from_the_file_and_the_command_line_wins() {
    let repo = thin_repo("fail_on = \"warn\"\n");

    assert_eq!(check(repo.path(), &[]).0, 1);
    assert_eq!(check(repo.path(), &["--fail-on", "error"]).0, 0);
}

#[test]
fn min_readme_lines_comes_from_the_file_and_the_command_line_wins() {
    let repo = thin_repo("min_readme_lines = 2\nfail_on = \"warn\"\n");

    assert_eq!(check(repo.path(), &[]).0, 0);
    assert_eq!(check(repo.path(), &["--min-readme-lines", "20"]).0, 1);
}

#[test]
fn history_comes_from_the_file_and_the_command_line_wins() {
    let repo = clean_repo();
    write(repo.path(), "a.txt", fake_aws_key());
    commit_all(repo.path(), "add");
    std::fs::remove_file(repo.path().join("a.txt")).unwrap();
    write(repo.path(), CONFIG, "history = true\n");
    commit_all(repo.path(), "remove");

    assert_eq!(check(repo.path(), &[]).0, 1);
    assert_eq!(check(repo.path(), &["--no-history"]).0, 0);
}

#[test]
fn checks_can_be_turned_off_and_the_report_says_so() {
    let repo = thin_repo("disable = [\"readme\", \"secrets\"]\nfail_on = \"warn\"\n");
    write(repo.path(), "a.txt", fake_aws_key());
    commit_all(repo.path(), "add");

    let (code, stdout, stderr) = check(repo.path(), &[]);

    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        stdout.contains("turned off by .repo-hygiene.toml"),
        "{stdout}"
    );
    let report = report(repo.path(), &[]);
    assert_eq!(findings(&report, "readme")[0]["severity"], "info");
    assert_eq!(findings(&report, "secrets")[0]["severity"], "info");
}

#[test]
fn asking_for_history_runs_the_secret_rules_even_when_the_file_turns_them_off() {
    let repo = clean_repo();
    write(repo.path(), "a.txt", fake_aws_key());
    write(repo.path(), CONFIG, "disable = [\"secrets\"]\n");
    commit_all(repo.path(), "add");

    assert_eq!(check(repo.path(), &["--history"]).0, 1);
}

#[test]
fn allow_globs_extend_the_allow_file() {
    let repo = clean_repo();
    write(repo.path(), "fixtures/a.txt", fake_aws_key());
    write(repo.path(), "b.pem", fake_aws_key());
    write(repo.path(), ".repo-hygiene-allow", "fixtures/**\n");
    write(repo.path(), CONFIG, "allow = [\"*.pem\"]\n");
    commit_all(repo.path(), "add");

    let (code, stdout, stderr) = check(repo.path(), &[]);

    assert_eq!(code, 0, "{stdout}{stderr}");
}

#[test]
fn extra_secret_rules_redact_the_value_group() {
    let repo = clean_repo();
    let value = "0123456789abcdef".repeat(2);
    write(repo.path(), "a.txt", format!("x\nacme_key={value}\n"));
    write(
        repo.path(),
        CONFIG,
        "[[secret_rules]]\nid = \"acme-key\"\ndescription = \"Acme API key\"\n\
         regex = 'acme_key=([0-9a-f]{32})'\nvalue_group = 1\n",
    );
    commit_all(repo.path(), "add");

    let (code, stdout, _) = check(repo.path(), &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        stdout.contains("a.txt:2 Acme API key: 0123****"),
        "{stdout}"
    );
    assert!(!stdout.contains(&value));

    std::fs::remove_file(repo.path().join("a.txt")).unwrap();
    commit_all(repo.path(), "remove");
    let (code, stdout, _) = check(repo.path(), &["--history"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("Acme API key: 0123****"), "{stdout}");
}

#[test]
fn an_applied_config_is_announced_and_no_config_ignores_it() {
    let repo = clean_repo();
    write(repo.path(), "a.txt", fake_aws_key());
    write(repo.path(), CONFIG, "allow = [\"a.txt\"]\n");
    commit_all(repo.path(), "add");

    let (code, _, stderr) = check(repo.path(), &[]);
    assert_eq!(code, 0);
    assert!(stderr.contains("applied .repo-hygiene.toml"), "{stderr}");
    assert!(stderr.contains("--no-config"), "{stderr}");
    assert_eq!(report(repo.path(), &[])["config"], CONFIG);

    let (code, _, stderr) = check(repo.path(), &["--no-config"]);
    assert_eq!(code, 1);
    assert!(!stderr.contains("applied"), "{stderr}");
    assert!(report(repo.path(), &["--no-config"])["config"].is_null());
}

#[test]
fn no_config_also_ignores_a_broken_file() {
    let repo = clean_repo();
    write(repo.path(), CONFIG, "not toml [");

    assert_eq!(check(repo.path(), &[]).0, 2);
    assert_eq!(check(repo.path(), &["--no-config"]).0, 0);
}

#[test]
fn unknown_keys_and_invalid_values_name_the_key() {
    let rule = |extra: &str| format!("[[secret_rules]]\n{extra}\n");
    let full = "id = \"a\"\ndescription = \"d\"\nregex = 'x+'";
    let cases: Vec<(String, &str)> = vec![
        ("colour = 1".into(), "colour"),
        ("fail_on = \"info\"".into(), "fail_on"),
        ("fail_on = 1".into(), "fail_on"),
        ("min_readme_lines = -1".into(), "min_readme_lines"),
        ("min_readme_lines = \"3\"".into(), "min_readme_lines"),
        ("history = \"yes\"".into(), "history"),
        ("disable = \"readme\"".into(), "disable"),
        ("disable = [\"metadata\"]".into(), "disable"),
        ("allow = [1]".into(), "allow"),
        ("allow = [\"[unclosed\"]".into(), "allow"),
        ("secret_rules = 1".into(), "secret_rules"),
        (rule(&format!("{full}\nseverity = 1")), "severity"),
        (rule("description = \"d\"\nregex = 'x'"), "id"),
        (rule("id = \"a\"\nregex = 'x'"), "description"),
        (rule("id = \"a\"\ndescription = \"d\""), "regex"),
        (rule("id = \"a b\"\ndescription = \"d\"\nregex = 'x'"), "id"),
        (
            rule("id = \"private-key\"\ndescription = \"d\"\nregex = 'x'"),
            "id",
        ),
        (
            rule("id = \"a\"\ndescription = \"\\u001b\"\nregex = 'x'"),
            "description",
        ),
        (
            rule("id = \"a\"\ndescription = \"d\"\nregex = '('"),
            "regex",
        ),
        (
            rule("id = \"a\"\ndescription = \"d\"\nregex = 'x*'"),
            "regex",
        ),
        (rule(&format!("{full}\nvalue_group = 1")), "value_group"),
    ];
    let repo = clean_repo();
    for (config, key) in cases {
        write(repo.path(), CONFIG, &config);

        let (code, stdout, stderr) = check(repo.path(), &[]);

        assert_eq!(code, 2, "{config:?}: {stdout}{stderr}");
        assert!(stderr.contains(CONFIG), "{config:?}: {stderr}");
        assert!(stderr.contains(&format!("'{key}'")), "{config:?}: {stderr}");
    }
}

#[cfg(unix)]
#[test]
fn a_config_that_is_a_symlink_is_refused_without_echoing_its_target() {
    let outside = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(outside.path(), "private-words = [").unwrap();
    let repo = clean_repo();
    std::os::unix::fs::symlink(outside.path(), repo.path().join(CONFIG)).unwrap();

    let (code, _, stderr) = check(repo.path(), &[]);

    assert_eq!(code, 2, "{stderr}");
    assert!(!stderr.contains("private-words"), "{stderr}");
}

#[test]
fn owner_mode_does_not_accept_the_check_only_flags() {
    for flag in ["--history", "--no-config"] {
        cli().args(["--owner", "someone", flag]).assert().code(2);
    }
}
