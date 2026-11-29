use std::collections::BTreeSet;

use super::{Check, Finding};
use crate::context::Context;

const BUILD_DIRS: [&str; 3] = ["node_modules", "target", "dist"];

pub struct GitignoreCheck;

impl Check for GitignoreCheck {
    fn name(&self) -> &'static str {
        "gitignore"
    }

    fn run(&self, ctx: &Context) -> Vec<Finding> {
        let mut findings = Vec::new();
        if ctx.find_root_file(|name| name == ".gitignore").is_none() {
            findings.push(Finding::warning("no .gitignore at the repository root"));
        }

        let verb = if ctx.from_git { "tracked" } else { "present" };
        let mut seen_dirs = BTreeSet::new();
        for file in &ctx.files {
            if let Some(dir) = build_dir_of(file) {
                if seen_dirs.insert(dir.clone()) {
                    findings.push(
                        Finding::error(format!("{dir}/ is {verb}; it should be ignored"))
                            .in_file(dir)
                            .rule("build-dir"),
                    );
                }
            } else if is_env_file(file) {
                findings.push(
                    Finding::error(format!("environment file is {verb}"))
                        .in_file(file)
                        .rule("env-file"),
                );
            }
        }

        if findings.is_empty() {
            findings.push(Finding::info(
                ".gitignore present, no build output or env files tracked",
            ));
        }
        findings
    }
}

/// Returns the path up to and including the first build directory component, if any.
fn build_dir_of(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let position = parts[..parts.len() - 1]
        .iter()
        .position(|part| BUILD_DIRS.contains(part))?;
    Some(parts[..=position].join("/"))
}

/// `.env` and `.env.<anything>`, except the conventional placeholder files.
pub fn is_env_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let is_env = name == ".env" || name.starts_with(".env.");
    let is_template = [".example", ".sample", ".template"]
        .iter()
        .any(|suffix| name.ends_with(suffix));
    is_env && !is_template
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::Severity;
    use crate::context::test_support::fixture;

    #[test]
    fn clean_repo_reports_info_only() {
        let (_dir, ctx) = fixture(&[(".gitignore", "target\n"), ("src/main.rs", "")]);

        let findings = GitignoreCheck.run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn missing_gitignore_is_a_warning() {
        let (_dir, ctx) = fixture(&[("src/main.rs", "")]);

        let findings = GitignoreCheck.run(&ctx);

        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn build_directories_are_reported_once_each() {
        let (_dir, ctx) = fixture(&[
            (".gitignore", ""),
            ("node_modules/a/index.js", ""),
            ("node_modules/b/index.js", ""),
            ("pkg/dist/out.js", ""),
            ("target/debug/app", ""),
        ]);

        let files: Vec<_> = GitignoreCheck
            .run(&ctx)
            .into_iter()
            .map(|f| f.file.unwrap())
            .collect();

        assert_eq!(files, vec!["node_modules", "pkg/dist", "target"]);
    }

    #[test]
    fn env_files_are_errors_but_templates_are_fine() {
        assert!(is_env_file(".env"));
        assert!(is_env_file("config/.env.production"));
        assert!(!is_env_file(".env.example"));
        assert!(!is_env_file("environment.rs"));
    }

    #[test]
    fn a_file_named_like_a_build_dir_is_not_a_directory() {
        assert_eq!(build_dir_of("target"), None);
        assert_eq!(build_dir_of("src/target.rs"), None);
    }
}
