//! Audits a git repository's public-readiness.

pub mod checks;
pub mod context;
mod git;
pub mod github_api;
mod history;
pub mod owner;
pub mod report;
pub mod timeutil;

use anyhow::Result;

use checks::gitignore::GitignoreCheck;
use checks::license::LicenseCheck;
use checks::metadata::MetadataCheck;
use checks::readme::ReadmeCheck;
use checks::secrets::{Allowlist, SecretsCheck};
use checks::{Check, Finding};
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

/// The built-in checks, plus the metadata check when one is supplied. With
/// `history` the secrets check also reads every blob reachable from any ref.
pub fn build_checks(
    ctx: &Context,
    min_readme_lines: usize,
    history: bool,
    metadata: Option<MetadataCheck>,
) -> Result<Vec<Box<dyn Check>>> {
    let secrets = SecretsCheck::new(Allowlist::load(&ctx.root)?);
    let secrets: Box<dyn Check> = if history {
        Box::new(Ready("secrets", secrets.run_with_history(ctx)?))
    } else {
        Box::new(secrets)
    };
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(ReadmeCheck::new(min_readme_lines)),
        Box::new(LicenseCheck),
        Box::new(GitignoreCheck),
        secrets,
    ];
    checks.extend(metadata.map(|check| Box::new(check) as Box<dyn Check>));
    Ok(checks)
}
