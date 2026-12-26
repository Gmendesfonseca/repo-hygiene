//! Audits a git repository's public-readiness.

pub mod checks;
pub mod config;
pub mod context;
mod git;
pub mod github_api;
mod history;
pub mod owner;
pub mod report;
pub mod sarif;
pub mod timeutil;

use anyhow::Result;

use checks::gitignore::GitignoreCheck;
use checks::license::LicenseCheck;
use checks::metadata::MetadataCheck;
use checks::readme::ReadmeCheck;
use checks::secrets::{Allowlist, Rule, SecretsCheck};
use checks::{Check, Finding};
use config::CONFIG_FILE;
use context::Context;

/// Findings computed ahead of the report, under a check's name.
struct Ready(&'static str, Vec<Finding>);

impl Check for Ready {
    fn name(&self) -> &'static str {
        self.0
    }

    fn run(&self, _ctx: &Context) -> Vec<Finding> {
        self.1.clone()
    }
}

/// What a single-repository audit runs and how.
pub struct Options {
    pub min_readme_lines: usize,
    /// Also read every blob reachable from any ref in the secrets check.
    pub history: bool,
    /// Names of built-in checks a config file turned off.
    pub disabled: Vec<String>,
    /// Allow-file lines from a config file.
    pub allow: Vec<String>,
    pub secret_rules: Vec<Rule>,
}

/// The built-in checks, plus the metadata check when one is supplied.
pub fn build_checks(
    ctx: &Context,
    options: Options,
    metadata: Option<MetadataCheck>,
) -> Result<Vec<Box<dyn Check>>> {
    let allowlist = Allowlist::load(&ctx.root, &options.allow)?;
    let secrets = SecretsCheck::new(allowlist).with_rules(options.secret_rules);
    let disabled = |name: &str| options.disabled.iter().any(|d| d == name);
    let secrets: Box<dyn Check> = if options.history && !disabled("secrets") {
        Box::new(Ready("secrets", secrets.run_with_history(ctx)?))
    } else {
        Box::new(secrets)
    };
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(ReadmeCheck::new(options.min_readme_lines)),
        Box::new(LicenseCheck),
        Box::new(GitignoreCheck),
        secrets,
    ];
    for check in &mut checks {
        if disabled(check.name()) {
            let note = Finding::info(format!("turned off by {CONFIG_FILE}"));
            *check = Box::new(Ready(check.name(), vec![note]));
        }
    }
    checks.extend(metadata.map(|check| Box::new(check) as Box<dyn Check>));
    Ok(checks)
}
