//! Throwaway git repositories and CLI helpers shared by the integration tests.
#![allow(dead_code)]

use std::path::Path;
use std::process::Command as Process;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

pub const MIT_TEXT: &str = "MIT License\n\nCopyright (c) 2026 Test\n\n\
    Permission is hereby granted, free of charge, to any person obtaining a copy\n";

pub fn good_readme() -> String {
    let mut text = String::from("# Demo\n\n## Usage\n\nRun `demo`.\n");
    for i in 0..8 {
        text.push_str(&format!("More detail {i}.\n"));
    }
    text
}

// Fake credentials are assembled at runtime so no file holds a secret-looking literal.
pub fn fake_aws_key() -> String {
    ["AKIA", "ABCDEFGHIJKLMNOP"].concat()
}

pub fn other_aws_key() -> String {
    ["AKIA", "QRSTUVWXYZ234567"].concat()
}

pub fn git_output(dir: &Path, args: &[&str]) -> String {
    let output = Process::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=test", "-c", "user.email=test@example.com"])
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git is installed");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

pub fn write(dir: &Path, name: &str, content: impl AsRef<[u8]>) {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

pub fn commit_all(dir: &Path, message: &str) -> String {
    git_output(dir, &["add", "--all", "--force", "."]);
    git_output(dir, &["commit", "-q", "-m", message]);
    git_output(dir, &["rev-parse", "HEAD"])
}

/// A committed repository that passes every check.
pub fn clean_repo() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    git_output(dir.path(), &["init", "-q", "-b", "main"]);
    write(dir.path(), "README.md", good_readme());
    write(dir.path(), "LICENSE", MIT_TEXT);
    write(dir.path(), ".gitignore", "target\n");
    commit_all(dir.path(), "init");
    dir
}

pub fn cli() -> Command {
    Command::cargo_bin("repo-hygiene").unwrap()
}

/// Runs `check <dir> <args>` and returns (exit code, stdout, stderr).
pub fn check(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let output = cli().arg("check").arg(dir).args(args).output().unwrap();
    (
        output.status.code().expect("exit code"),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

pub fn findings(report: &Value, check: &str) -> Vec<Value> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == check)
        .unwrap_or_else(|| panic!("no check '{check}'"))["findings"]
        .as_array()
        .unwrap()
        .clone()
}
