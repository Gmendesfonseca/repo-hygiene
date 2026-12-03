//! Audits a git repository's public-readiness.

pub mod checks;
pub mod context;
pub mod github_api;
pub mod owner;
pub mod report;
pub mod timeutil;

use anyhow::Result;

use checks::Check;
use checks::gitignore::GitignoreCheck;
use checks::license::LicenseCheck;
use checks::metadata::{MetadataCheck, MetadataSource};
use checks::readme::ReadmeCheck;
use checks::secrets::{Allowlist, SecretsCheck};
use context::Context;

/// The built-in checks, plus the metadata check when a source is supplied.
pub fn build_checks(
    ctx: &Context,
    min_readme_lines: usize,
    metadata: Option<(String, Box<dyn MetadataSource>)>,
) -> Result<Vec<Box<dyn Check>>> {
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(ReadmeCheck::new(min_readme_lines)),
        Box::new(LicenseCheck),
        Box::new(GitignoreCheck),
        Box::new(SecretsCheck::new(Allowlist::load(&ctx.root)?)),
    ];
    if let Some((repo, source)) = metadata {
        checks.push(Box::new(MetadataCheck::new(repo, source)));
    }
    Ok(checks)
}
