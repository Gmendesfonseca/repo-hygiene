mod support;

use repo_hygiene::checks::metadata::{MetadataSource, RepoMetadata};
use repo_hygiene::github_api::{DEFAULT_API_URL, GithubClient};
use support::Fixtures;

fn fetch(repo: &str) -> anyhow::Result<RepoMetadata> {
    GithubClient::new(
        Fixtures::load("single_repo", DEFAULT_API_URL),
        DEFAULT_API_URL,
    )
    .fetch(repo)
}

#[test]
fn reads_description_and_topics_of_one_repository() {
    let metadata = fetch("fixture-owner/complete").unwrap();
    assert_eq!(
        metadata.description.as_deref(),
        Some("A described repository")
    );
    assert_eq!(metadata.topics, ["rust", "cli"]);
}

#[test]
fn an_unknown_repository_is_an_error_naming_the_status() {
    let err = fetch("fixture-owner/gone").unwrap_err().to_string();
    assert!(err.contains("HTTP 404"), "{err}");
}

#[test]
fn rate_limit_is_reported_as_such() {
    let err = fetch("fixture-owner/limited").unwrap_err().to_string();
    assert!(err.contains("rate limit exceeded"), "{err}");
}
