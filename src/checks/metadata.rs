use anyhow::{Result, bail};

use super::{Check, Finding};
use crate::context::Context;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoMetadata {
    pub description: Option<String>,
    pub topics: Vec<String>,
}

/// Where repository metadata comes from. Tests use a fake; the CLI uses the GitHub API.
pub trait MetadataSource {
    fn fetch(&self, repo: &str) -> Result<RepoMetadata>;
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

        let mut findings = Vec::new();
        let has_description = metadata
            .description
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty());
        if !has_description {
            findings.push(Finding::warning(format!(
                "{} has no description",
                self.repo
            )));
        }
        if metadata.topics.is_empty() {
            findings.push(Finding::warning(format!("{} has no topics", self.repo)));
        }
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

#[cfg(feature = "github")]
pub use github::GithubSource;

#[cfg(feature = "github")]
mod github {
    use anyhow::{Context as _, Result};
    use serde::Deserialize;

    use super::{MetadataSource, RepoMetadata, parse_slug};

    #[derive(Deserialize)]
    struct ApiRepo {
        description: Option<String>,
        #[serde(default)]
        topics: Vec<String>,
    }

    pub struct GithubSource {
        token: Option<String>,
    }

    impl GithubSource {
        /// Reads `GITHUB_TOKEN` from the environment; the token is only ever sent as a header.
        pub fn from_env() -> Self {
            Self {
                token: std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.is_empty()),
            }
        }
    }

    impl MetadataSource for GithubSource {
        fn fetch(&self, repo: &str) -> Result<RepoMetadata> {
            let slug = parse_slug(repo)?;
            let mut request = ureq::get(format!("https://api.github.com/repos/{slug}"))
                .header("User-Agent", "repo-hygiene")
                .header("Accept", "application/vnd.github+json");
            if let Some(token) = &self.token {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
            let body = request
                .call()
                .context("GitHub API request failed")?
                .body_mut()
                .read_to_string()
                .context("reading GitHub API response")?;
            let parsed: ApiRepo =
                serde_json::from_str(&body).context("parsing GitHub API response")?;
            Ok(RepoMetadata {
                description: parsed.description,
                topics: parsed.topics,
            })
        }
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
