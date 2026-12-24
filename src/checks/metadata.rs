use anyhow::{Result, bail};

use super::{Check, Finding};
use crate::context::Context;
use crate::github_api::{GithubApi, GithubClient, Transport};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoMetadata {
    pub description: Option<String>,
    pub topics: Vec<String>,
}

/// Where repository metadata comes from. Tests use a fake; the CLI uses the GitHub API.
pub trait MetadataSource {
    fn fetch(&self, repo: &str) -> Result<RepoMetadata>;
}

impl<T: Transport> MetadataSource for GithubClient<T> {
    fn fetch(&self, repo: &str) -> Result<RepoMetadata> {
        let slug = parse_slug(repo)?;
        let (owner, name) = slug.split_once('/').expect("a slug has a '/'");
        let found = self.repo(owner, name)?;
        Ok(RepoMetadata {
            description: found.description,
            topics: found.topics,
        })
    }
}

/// Which of the fields that introduce a repository are empty.
pub fn missing_fields(description: Option<&str>, topics: &[String]) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if description.is_none_or(|d| d.trim().is_empty()) {
        missing.push("description");
    }
    if topics.is_empty() {
        missing.push("topics");
    }
    missing
}

/// Accepts `owner/repo` made of letters, digits, `.`, `_` and `-`.
pub fn parse_slug(input: &str) -> Result<String> {
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    match input.split_once('/') {
        Some((owner, repo)) if valid_part(owner) && valid_part(repo) => Ok(input.to_string()),
        _ => bail!("expected owner/repo, got '{input}'"),
    }
}

pub struct MetadataCheck {
    repo: String,
    source: Box<dyn MetadataSource>,
}

impl MetadataCheck {
    pub fn new(repo: String, source: Box<dyn MetadataSource>) -> Self {
        Self { repo, source }
    }
}

impl Check for MetadataCheck {
    fn name(&self) -> &'static str {
        "metadata"
    }

    fn run(&self, _ctx: &Context) -> Vec<Finding> {
        let metadata = match self.source.fetch(&self.repo) {
            Ok(metadata) => metadata,
            Err(err) => {
                return vec![Finding::warning(format!(
                    "could not read metadata for {}: {err}",
                    self.repo
                ))];
            }
        };

        let mut findings: Vec<Finding> =
            missing_fields(metadata.description.as_deref(), &metadata.topics)
                .into_iter()
                .map(|field| Finding::warning(format!("{} has no {field}", self.repo)))
                .collect();
        if findings.is_empty() {
            findings.push(Finding::info(format!(
                "{} has a description and {} topics",
                self.repo,
                metadata.topics.len()
            )));
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::Severity;
    use crate::context::test_support::fixture;
    use anyhow::anyhow;

    struct Fake(Result<RepoMetadata, String>);

    impl MetadataSource for Fake {
        fn fetch(&self, _repo: &str) -> Result<RepoMetadata> {
            self.0.clone().map_err(|e| anyhow!(e))
        }
    }

    fn run(result: Result<RepoMetadata, String>) -> Vec<Finding> {
        let (_dir, ctx) = fixture(&[]);
        MetadataCheck::new("me/demo".into(), Box::new(Fake(result))).run(&ctx)
    }

    fn metadata(description: Option<&str>, topics: &[&str]) -> Result<RepoMetadata, String> {
        Ok(RepoMetadata {
            description: description.map(String::from),
            topics: topics.iter().map(|t| t.to_string()).collect(),
        })
    }

    #[test]
    fn complete_metadata_is_info() {
        let findings = run(metadata(Some("A tool"), &["rust", "cli"]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn blank_description_and_no_topics_give_two_warnings() {
        let findings = run(metadata(Some("  "), &[]));
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.severity == Severity::Warning));
        assert!(findings[0].message.contains("description"));
        assert!(findings[1].message.contains("topics"));
    }

    #[test]
    fn missing_description_alone_warns_once() {
        let findings = run(metadata(None, &["rust"]));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn fetch_failure_is_a_warning_not_a_crash() {
        let findings = run(Err("offline".into()));
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].message.contains("offline"));
    }

    #[test]
    fn slug_validation() {
        assert!(parse_slug("owner/repo.name-1").is_ok());
        assert!(parse_slug("owner").is_err());
        assert!(parse_slug("a/b/c").is_err());
        assert!(parse_slug("a/../b").is_err());
        assert!(parse_slug("/repo").is_err());
        assert!(parse_slug("owner/..").is_err());
    }
}
