mod support;

use repo_hygiene::checks::Severity;
use repo_hygiene::github_api::{DEFAULT_API_URL, GithubClient};
use repo_hygiene::owner::{AuditOptions, OwnerReport, RepoAudit, Status, audit_owner};
use repo_hygiene::report::Render;
use support::Fixtures;

const OWNER: &str = "fixture-owner";
/// 2026-12-03T00:00:00Z
const NOW: i64 = 1_796_256_000;

fn options() -> AuditOptions {
    AuditOptions {
        now: NOW,
        stale_days: 365,
        min_readme_lines: 10,
        include_forks: false,
    }
}

fn run(scenario: &str, options: &AuditOptions) -> anyhow::Result<OwnerReport> {
    let client = GithubClient::new(Fixtures::load(scenario, DEFAULT_API_URL), DEFAULT_API_URL);
    audit_owner(&client, OWNER, options)
}

fn mixed() -> OwnerReport {
    run("mixed", &options()).unwrap()
}

fn repo<'a>(report: &'a OwnerReport, name: &str) -> &'a RepoAudit {
    report
        .repos
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("no repo {name}"))
}

fn status(report: &OwnerReport, repo_name: &str, check: &str) -> Status {
    repo(report, repo_name)
        .checks
        .iter()
        .find(|c| c.name == check)
        .unwrap_or_else(|| panic!("no check {check}"))
        .status
}

fn message(report: &OwnerReport, repo_name: &str, check: &str) -> String {
    repo(report, repo_name)
        .checks
        .iter()
        .find(|c| c.name == check)
        .unwrap()
        .message
        .clone()
}

#[test]
fn follows_link_headers_across_pages_and_skips_forks() {
    let report = mixed();
    let names: Vec<&str> = report.repos.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["alpha", "beta", "gamma", "delta", "epsilon"]);
}

#[test]
fn include_forks_adds_the_fork_from_the_second_page() {
    let report = run(
        "mixed",
        &AuditOptions {
            include_forks: true,
            ..options()
        },
    )
    .unwrap();
    assert_eq!(report.repos.len(), 6);
    assert!(repo(&report, "zeta").fork);
}

#[test]
fn a_healthy_repository_passes_every_check() {
    let report = mixed();
    for check in &repo(&report, "alpha").checks {
        assert_eq!(
            check.status,
            Status::Pass,
            "{}: {}",
            check.name,
            check.message
        );
    }
}

#[test]
fn missing_readme_is_an_error() {
    let report = mixed();
    assert_eq!(status(&report, "beta", "readme"), Status::Error);
}

#[test]
fn thin_readme_is_a_warning_with_the_line_count() {
    let report = mixed();
    assert_eq!(status(&report, "gamma", "readme"), Status::Warning);
    assert!(message(&report, "gamma", "readme").contains("3 lines"));
}

#[test]
fn readme_threshold_follows_the_option() {
    let report = run(
        "mixed",
        &AuditOptions {
            min_readme_lines: 12,
            ..options()
        },
    )
    .unwrap();
    assert_eq!(status(&report, "alpha", "readme"), Status::Pass);
    assert_eq!(status(&report, "delta", "readme"), Status::Warning);
}

#[test]
fn missing_license_is_an_error_and_unrecognised_text_a_warning() {
    let report = mixed();
    assert_eq!(status(&report, "beta", "license"), Status::Error);
    assert_eq!(status(&report, "gamma", "license"), Status::Warning);
    assert_eq!(message(&report, "alpha", "license"), "detected MIT");
}

#[test]
fn missing_description_and_topics_warn_once() {
    let report = mixed();
    assert_eq!(status(&report, "beta", "metadata"), Status::Warning);
    assert_eq!(
        message(&report, "beta", "metadata"),
        "no description and topics"
    );
}

#[test]
fn ruleset_classic_protection_and_none_are_told_apart() {
    let report = mixed();
    assert!(message(&report, "alpha", "protection").contains("ruleset"));
    assert!(message(&report, "delta", "protection").contains("branch protection"));
    assert_eq!(status(&report, "beta", "protection"), Status::Warning);
}

#[test]
fn forbidden_protection_lookup_is_skipped_with_a_reason_not_a_failure() {
    let report = mixed();
    assert_eq!(status(&report, "gamma", "protection"), Status::Skipped);
    assert!(message(&report, "gamma", "protection").contains("denied access"));
    assert_eq!(report.summary.skipped, 2);
}

#[test]
fn archived_is_info_and_exempt_from_the_stale_check() {
    let report = mixed();
    assert_eq!(status(&report, "gamma", "archived"), Status::Info);
    assert_eq!(status(&report, "gamma", "stale"), Status::Skipped);
    assert_eq!(status(&report, "alpha", "archived"), Status::Pass);
}

#[test]
fn a_push_exactly_stale_days_ago_is_fresh_and_one_second_older_is_stale() {
    let report = mixed();
    assert_eq!(status(&report, "delta", "stale"), Status::Pass);
    assert_eq!(status(&report, "epsilon", "stale"), Status::Warning);
    assert!(message(&report, "epsilon", "stale").contains("365 days ago"));
}

#[test]
fn stale_days_option_moves_the_boundary() {
    let report = run(
        "mixed",
        &AuditOptions {
            stale_days: 400,
            ..options()
        },
    )
    .unwrap();
    assert_eq!(status(&report, "epsilon", "stale"), Status::Pass);
}

#[test]
fn summary_counts_errors_warnings_and_skips() {
    let report = mixed();
    assert_eq!(report.summary.repos, 5);
    assert_eq!(report.summary.errors, 2);
    assert_eq!(report.summary.warnings, 5);
    assert_eq!(report.summary.skipped, 2);
}

#[test]
fn exit_threshold_ignores_skipped_and_follows_fail_on() {
    let report = mixed();
    assert!(report.has_findings_at_or_above(Severity::Error));

    let clean = run("clean", &options()).unwrap();
    assert!(!clean.has_findings_at_or_above(Severity::Warning));

    let warnings_only = run("mixed", &options())
        .map(|mut r| {
            r.repos.retain(|x| x.name == "epsilon");
            r
        })
        .unwrap();
    assert!(!warnings_only.has_findings_at_or_above(Severity::Error));
    assert!(warnings_only.has_findings_at_or_above(Severity::Warning));
}

#[test]
fn an_owner_without_repositories_reports_nothing_to_audit() {
    let report = run("empty", &options()).unwrap();
    assert_eq!(report.summary.repos, 0);
    assert!(report.to_text().contains("No repositories to audit."));
}

#[test]
fn unknown_owner_is_an_error_naming_the_owner() {
    let err = run("owner_missing", &options()).unwrap_err().to_string();
    assert!(err.contains("'fixture-owner' not found"), "{err}");
}

#[test]
fn rate_limit_is_a_clear_error_with_the_reset_time() {
    let err = run("rate_limited", &options()).unwrap_err().to_string();
    assert!(err.contains("rate limit exceeded"), "{err}");
    assert!(err.contains("resets at 2026-12-03T01:00:00Z"), "{err}");
    assert!(err.contains("GITHUB_TOKEN"), "{err}");
}

#[test]
fn server_errors_name_the_status() {
    let err = run("server_error", &options()).unwrap_err().to_string();
    assert!(err.contains("HTTP 500"), "{err}");
}

#[test]
fn pagination_links_to_other_hosts_are_not_followed() {
    let err = run("foreign_link", &options()).unwrap_err().to_string();
    assert!(err.contains("pagination link outside"), "{err}");
}

#[test]
fn pagination_links_to_look_alike_hosts_are_not_followed() {
    let err = run("lookalike_link", &options()).unwrap_err().to_string();
    assert!(err.contains("pagination link outside"), "{err}");
}

#[test]
fn text_table_has_a_row_per_repo_details_and_a_summary() {
    let text = mixed().to_text();
    assert!(text.starts_with("repo-hygiene: fixture-owner (5 repositories, stale after 365 days)"));
    assert!(text.contains("REPO     README  LICENSE  METADATA  PROTECTION  ARCHIVED  STALE"));
    assert!(text.contains("alpha    ✓       ✓        ✓         ✓           ✓         ✓"));
    assert!(text.contains("✗ beta"));
    assert!(text.contains("- gamma    protection"));
    assert!(text.ends_with("Summary: 2 errors, 5 warnings, 2 skipped\n"));
}

#[test]
fn json_follows_the_documented_schema() {
    let value: serde_json::Value = serde_json::from_str(&mixed().to_json()).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["mode"], "owner");
    assert_eq!(value["owner"], "fixture-owner");
    assert_eq!(value["stale_days"], 365);
    assert_eq!(value["summary"]["repos"], 5);
    assert_eq!(value["summary"]["errors"], 2);
    let beta = &value["repos"][1];
    assert_eq!(beta["name"], "beta");
    assert_eq!(beta["url"], "https://github.com/fixture-owner/beta");
    assert_eq!(beta["default_branch"], "main");
    assert_eq!(beta["archived"], false);
    assert_eq!(beta["fork"], false);
    assert_eq!(beta["checks"][0]["name"], "readme");
    assert_eq!(beta["checks"][0]["status"], "error");
    assert_eq!(beta["checks"][3]["status"], "warning");
    assert_eq!(value["repos"][2]["checks"][3]["status"], "skipped");
}
