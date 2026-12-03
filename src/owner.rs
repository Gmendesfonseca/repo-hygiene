//! Audits every public repository of one GitHub owner through the API only.

use std::fmt::Write as _;

use anyhow::Result;
use serde::Serialize;

use crate::checks::Severity;
use crate::github_api::{ApiRepo, GithubApi, Protection};
use crate::timeutil::parse_utc;

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_STALE_DAYS: u32 = 365;

const SECONDS_PER_DAY: i64 = 86_400;

pub struct AuditOptions {
    /// Current time in Unix seconds. Injected so the stale check is testable.
    pub now: i64,
    pub stale_days: u32,
    pub min_readme_lines: usize,
    pub include_forks: bool,
}

/// Ordered so that a repository's worst result is the maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Info,
    /// The check could not run; never counts as a failure.
    Skipped,
    Warning,
    Error,
}

#[derive(Debug, Serialize)]
pub struct CheckResult {
    pub name: &'static str,
    pub status: Status,
    pub message: String,
}

impl CheckResult {
    fn new(name: &'static str, status: Status, message: impl Into<String>) -> Self {
        Self {
            name,
            status,
            message: message.into(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RepoAudit {
    pub name: String,
    pub url: String,
    pub default_branch: Option<String>,
    pub archived: bool,
    pub fork: bool,
    pub pushed_at: Option<String>,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Serialize)]
pub struct OwnerSummary {
    pub repos: usize,
    pub errors: usize,
    pub warnings: usize,
    pub skipped: usize,
}

#[derive(Debug, Serialize)]
pub struct OwnerReport {
    pub schema_version: u32,
    pub mode: &'static str,
    pub owner: String,
    pub stale_days: u32,
    pub summary: OwnerSummary,
    pub repos: Vec<RepoAudit>,
}

pub fn audit_owner(
    api: &dyn GithubApi,
    owner: &str,
    options: &AuditOptions,
) -> Result<OwnerReport> {
    let mut repos = Vec::new();
    for repo in api.list_public_repos(owner)? {
        if repo.fork && !options.include_forks {
            continue;
        }
        repos.push(audit_repo(api, owner, &repo, options)?);
    }
    let count = |status| {
        repos
            .iter()
            .flat_map(|r| &r.checks)
            .filter(|c| c.status == status)
            .count()
    };
    Ok(OwnerReport {
        schema_version: SCHEMA_VERSION,
        mode: "owner",
        owner: owner.to_string(),
        stale_days: options.stale_days,
        summary: OwnerSummary {
            repos: repos.len(),
            errors: count(Status::Error),
            warnings: count(Status::Warning),
            skipped: count(Status::Skipped),
        },
        repos,
    })
}

fn audit_repo(
    api: &dyn GithubApi,
    owner: &str,
    repo: &ApiRepo,
    options: &AuditOptions,
) -> Result<RepoAudit> {
    let checks = vec![
        readme_check(api, owner, repo, options.min_readme_lines)?,
        license_check(repo),
        metadata_check(repo),
        protection_check(api, owner, repo)?,
        archived_check(repo),
        stale_check(repo, options),
    ];
    Ok(RepoAudit {
        name: repo.name.clone(),
        url: repo.html_url.clone(),
        default_branch: repo.default_branch.clone(),
        archived: repo.archived,
        fork: repo.fork,
        pushed_at: repo.pushed_at.clone(),
        checks,
    })
}

fn readme_check(
    api: &dyn GithubApi,
    owner: &str,
    repo: &ApiRepo,
    min_lines: usize,
) -> Result<CheckResult> {
    Ok(match api.readme(owner, &repo.name)? {
        None => CheckResult::new("readme", Status::Error, "no README found"),
        Some(text) => {
            let lines = text.lines().count();
            if lines < min_lines {
                CheckResult::new(
                    "readme",
                    Status::Warning,
                    format!("README has {lines} lines, expected at least {min_lines}"),
                )
            } else {
                CheckResult::new("readme", Status::Pass, format!("README has {lines} lines"))
            }
        }
    })
}

fn license_check(repo: &ApiRepo) -> CheckResult {
    match &repo.license {
        None => CheckResult::new("license", Status::Error, "no license detected"),
        Some(license) => match license.spdx_id.as_deref() {
            Some(id) if id != "NOASSERTION" => {
                CheckResult::new("license", Status::Pass, format!("detected {id}"))
            }
            _ => CheckResult::new(
                "license",
                Status::Warning,
                "license file present but its SPDX id was not recognised",
            ),
        },
    }
}

fn metadata_check(repo: &ApiRepo) -> CheckResult {
    let has_description = repo
        .description
        .as_deref()
        .is_some_and(|d| !d.trim().is_empty());
    let mut missing = Vec::new();
    if !has_description {
        missing.push("description");
    }
    if repo.topics.is_empty() {
        missing.push("topics");
    }
    if missing.is_empty() {
        CheckResult::new(
            "metadata",
            Status::Pass,
            format!("description and {} topics", repo.topics.len()),
        )
    } else {
        CheckResult::new(
            "metadata",
            Status::Warning,
            format!("no {}", missing.join(" and ")),
        )
    }
}

fn protection_check(api: &dyn GithubApi, owner: &str, repo: &ApiRepo) -> Result<CheckResult> {
    let Some(branch) = repo.default_branch.as_deref() else {
        return Ok(CheckResult::new(
            "protection",
            Status::Skipped,
            "no default branch",
        ));
    };
    Ok(match api.branch_protection(owner, &repo.name, branch)? {
        Protection::Protected(how) => CheckResult::new(
            "protection",
            Status::Pass,
            format!("{branch} is protected by {how}"),
        ),
        Protection::Unprotected => CheckResult::new(
            "protection",
            Status::Warning,
            format!("default branch {branch} is not protected"),
        ),
        Protection::Unknown(reason) => CheckResult::new("protection", Status::Skipped, reason),
    })
}

fn archived_check(repo: &ApiRepo) -> CheckResult {
    if repo.archived {
        CheckResult::new("archived", Status::Info, "repository is archived")
    } else {
        CheckResult::new("archived", Status::Pass, "not archived")
    }
}

/// Stale means strictly more than `stale_days` whole days since the last push,
/// so a push exactly `stale_days` ago is still fresh.
fn stale_check(repo: &ApiRepo, options: &AuditOptions) -> CheckResult {
    if repo.archived {
        return CheckResult::new(
            "stale",
            Status::Skipped,
            "archived repositories are frozen on purpose",
        );
    }
    let Some(raw) = repo.pushed_at.as_deref() else {
        return CheckResult::new("stale", Status::Skipped, "no push recorded");
    };
    let Some(pushed) = parse_utc(raw) else {
        return CheckResult::new(
            "stale",
            Status::Skipped,
            format!("unreadable push date '{raw}'"),
        );
    };
    let idle = options.now - pushed;
    let days = idle.div_euclid(SECONDS_PER_DAY);
    if idle > i64::from(options.stale_days) * SECONDS_PER_DAY {
        CheckResult::new(
            "stale",
            Status::Warning,
            format!("last push {days} days ago, limit is {}", options.stale_days),
        )
    } else {
        CheckResult::new("stale", Status::Pass, format!("last push {days} days ago"))
    }
}

impl OwnerReport {
    pub fn has_findings_at_or_above(&self, threshold: Severity) -> bool {
        let lowest = match threshold {
            Severity::Error => Status::Error,
            Severity::Warning => Status::Warning,
            Severity::Info => Status::Info,
        };
        self.repos
            .iter()
            .flat_map(|r| &r.checks)
            .any(|c| c.status >= lowest && c.status != Status::Skipped)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serializes to JSON")
    }

    pub fn to_text(&self) -> String {
        let mut out = format!(
            "repo-hygiene: {} ({} {}, stale after {} days)\n\n",
            self.owner,
            self.summary.repos,
            plural(self.summary.repos, "repository", "repositories"),
            self.stale_days
        );
        if self.repos.is_empty() {
            out.push_str("No repositories to audit.\n");
            return out;
        }

        let name_width = self
            .repos
            .iter()
            .map(|r| r.name.chars().count())
            .max()
            .unwrap_or(0)
            .max(4);
        let columns: Vec<&str> = self.repos[0].checks.iter().map(|c| c.name).collect();
        let _ = write!(out, "{:<name_width$}", "REPO");
        for column in &columns {
            let _ = write!(out, "  {}", column.to_uppercase());
        }
        out.push('\n');
        for repo in &self.repos {
            let _ = write!(out, "{:<name_width$}", repo.name);
            for (check, column) in repo.checks.iter().zip(&columns) {
                let _ = write!(
                    out,
                    "  {:<width$}",
                    symbol(check.status),
                    width = column.len()
                );
            }
            out.push('\n');
        }
        out.push_str("\nLegend: ✓ pass  i info  ⚠ warning  ✗ error  - skipped\n");

        let details: Vec<(&RepoAudit, &CheckResult)> = self
            .repos
            .iter()
            .flat_map(|r| r.checks.iter().map(move |c| (r, c)))
            .filter(|(_, c)| c.status != Status::Pass)
            .collect();
        if !details.is_empty() {
            out.push_str("\nDetails\n");
            for (repo, check) in details {
                let _ = writeln!(
                    out,
                    "{} {:<name_width$}  {:<10} {}",
                    symbol(check.status),
                    repo.name,
                    check.name,
                    check.message
                );
            }
        }

        let _ = write!(
            out,
            "\nSummary: {} {}, {} {}, {} skipped\n",
            self.summary.errors,
            plural(self.summary.errors, "error", "errors"),
            self.summary.warnings,
            plural(self.summary.warnings, "warning", "warnings"),
            self.summary.skipped,
        );
        out
    }
}

fn symbol(status: Status) -> &'static str {
    match status {
        Status::Pass => "✓",
        Status::Info => "i",
        Status::Skipped => "-",
        Status::Warning => "⚠",
        Status::Error => "✗",
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 { one } else { many }.to_string()
}
