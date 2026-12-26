//! Audits a git repository's public-readiness.

pub mod checks;
pub mod context;
mod git;
pub mod github_api;
pub mod owner;
pub mod report;
pub mod timeutil;

use anyhow::Result;

use checks::Check;
use checks::gitignore::GitignoreCheck;
use checks::license::LicenseCheck;
use checks::metadata::MetadataCheck;
use checks::readme::ReadmeCheck;
use checks::secrets::{Allowlist, SecretsCheck};
use context::Context;

/// The built-in checks, plus the metadata check when one is supplied.
pub fn build_checks(
    ctx: &Context,
    min_readme_lines: usize,
    metadata: Option<MetadataCheck>,
) -> Result<Vec<Box<dyn Check>>> {
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(ReadmeCheck::new(min_readme_lines)),
        Box::new(LicenseCheck),
        Box::new(GitignoreCheck),
        Box::new(SecretsCheck::new(Allowlist::load(&ctx.root)?)),
    ];
    checks.extend(metadata.map(|check| Box::new(check) as Box<dyn Check>));
    Ok(checks)
}
