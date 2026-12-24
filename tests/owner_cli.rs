#![cfg(feature = "github")]

mod support;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

/// The binary reads the real clock, so tests that need fresh repositories pass a huge `--stale-days`.
const NEVER_STALE: &str = "100000";

fn cli(api_url: &str) -> Command {
    let mut cmd = Command::cargo_bin("repo-hygiene").unwrap();
    cmd.env("GITHUB_API_URL", api_url)
        .env_remove("GITHUB_TOKEN");
    cmd
}

#[test]
fn owner_audit_with_errors_exits_1_and_prints_the_table() {
    let server = support::serve("mixed");
    cli(&server.url)
        .args(["--owner", "fixture-owner", "--stale-days", NEVER_STALE])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("REPO"))
        .stdout(predicate::str::contains("✗ beta"))
        .stdout(predicate::str::contains(
            "Summary: 2 errors, 4 warnings, 2 skipped",
        ));
}

#[test]
fn owner_audit_json_is_machine_readable() {
    let server = support::serve("mixed");
    let output = cli(&server.url)
        .args([
            "--owner",
            "fixture-owner",
            "--format",
            "json",
            "--stale-days",
            NEVER_STALE,
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["mode"], "owner");
    assert_eq!(value["summary"]["repos"], 5);
}

#[test]
fn clean_owner_exits_0_even_with_fail_on_warn() {
    let server = support::serve("clean");
    cli(&server.url)
        .args([
            "--owner",
            "fixture-owner",
            "--fail-on",
            "warn",
            "--stale-days",
            NEVER_STALE,
        ])
        .assert()
        .code(0);
}

#[test]
fn unknown_owner_exits_2_with_a_clear_message() {
    let server = support::serve("owner_missing");
    cli(&server.url)
        .args(["--owner", "fixture-owner"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "error: GitHub user or organization 'fixture-owner' not found",
        ));
}

#[test]
fn rate_limit_exits_2_with_a_clear_message() {
    let server = support::serve("rate_limited");
    cli(&server.url)
        .args(["--owner", "fixture-owner"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("rate limit exceeded"));
}

#[test]
fn unreachable_api_exits_2() {
    cli("http://127.0.0.1:1")
        .args(["--owner", "fixture-owner"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("could not reach GitHub"));
}

#[test]
fn the_token_is_sent_as_a_header_and_never_printed() {
    let server = support::serve("clean");
    let sentinel = "sentinel-value-for-header";
    let output = cli(&server.url)
        .env("GITHUB_TOKEN", sentinel)
        .args([
            "--owner",
            "fixture-owner",
            "--format",
            "json",
            "--stale-days",
            NEVER_STALE,
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(sentinel));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(sentinel));
    let requests = server.requests.lock().unwrap();
    assert!(!requests.is_empty());
    assert!(requests.iter().all(|headers| {
        headers
            .iter()
            .any(|h| h == &format!("authorization: bearer {sentinel}"))
    }));
}

#[test]
fn check_reads_github_metadata_from_the_configured_api() {
    let server = support::serve("single_repo");
    let dir = tempfile::tempdir().unwrap();
    cli(&server.url)
        .env("GITHUB_TOKEN", "sentinel-value-for-header")
        .args(["check", "--github", "fixture-owner/bare"])
        .arg(dir.path())
        .assert()
        .stdout(predicate::str::contains(
            "fixture-owner/bare has no description",
        ))
        .stdout(predicate::str::contains("fixture-owner/bare has no topics"));
    let requests = server.requests.lock().unwrap();
    assert!(
        requests[0]
            .iter()
            .any(|h| h == "authorization: bearer sentinel-value-for-header")
    );
}

#[test]
fn owner_flags_without_owner_exit_2() {
    Command::cargo_bin("repo-hygiene")
        .unwrap()
        .args(["--stale-days", "10"])
        .assert()
        .code(2);
}

#[test]
fn no_subcommand_and_no_owner_exit_2() {
    Command::cargo_bin("repo-hygiene")
        .unwrap()
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--owner"));
}

#[test]
fn invalid_login_exits_2() {
    Command::cargo_bin("repo-hygiene")
        .unwrap()
        .args(["--owner", "a/b"])
        .assert()
        .code(2);
}
