//! Read-only GitHub REST client used by the owner audit.
//!
//! Two layers: [`Transport`] performs one HTTP GET, [`GithubClient`] turns the
//! responses into typed data (pagination, 404 handling, rate limits). Tests
//! replace the transport with recorded responses, so nothing here needs a network.

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;

use crate::timeutil::format_utc;

pub const DEFAULT_API_URL: &str = "https://api.github.com";

const JSON_ACCEPT: &str = "application/vnd.github+json";
const RAW_ACCEPT: &str = "application/vnd.github.raw+json";
const MAX_PAGES: usize = 200;

pub struct Response {
    pub status: u16,
    pub body: String,
    pub link: Option<String>,
    pub rate_limit_remaining: Option<u64>,
    /// Unix seconds at which the rate limit window resets.
    pub rate_limit_reset: Option<i64>,
}

pub trait Transport {
    /// Performs a GET. HTTP error statuses are returned, not raised; only
    /// failures to talk to the server at all are errors.
    fn get(&self, url: &str, accept: &str) -> Result<Response>;
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiLicense {
    pub spdx_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApiRepo {
    pub name: String,
    pub html_url: String,
    pub description: Option<String>,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub fork: bool,
    #[serde(default)]
    pub archived: bool,
    pub default_branch: Option<String>,
    pub pushed_at: Option<String>,
    pub license: Option<ApiLicense>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    Protected(&'static str),
    Unprotected,
    /// The API would not say, for example for lack of permission.
    Unknown(String),
}

pub trait GithubApi {
    fn list_public_repos(&self, owner: &str) -> Result<Vec<ApiRepo>>;
    fn repo(&self, owner: &str, repo: &str) -> Result<ApiRepo>;
    /// `None` when the repository has no README.
    fn readme(&self, owner: &str, repo: &str) -> Result<Option<String>>;
    fn branch_protection(&self, owner: &str, repo: &str, branch: &str) -> Result<Protection>;
}

pub struct GithubClient<T> {
    transport: T,
    base: String,
}

impl<T: Transport> GithubClient<T> {
    pub fn new(transport: T, base: impl Into<String>) -> Self {
        Self {
            transport,
            base: base.into().trim_end_matches('/').to_string(),
        }
    }

    fn get(&self, url: &str, accept: &str) -> Result<Response> {
        let response = self.transport.get(url, accept)?;
        if is_rate_limited(&response) {
            bail!("{}", rate_limit_message(&response));
        }
        Ok(response)
    }

    fn unexpected(&self, url: &str, response: &Response) -> anyhow::Error {
        anyhow::anyhow!(
            "GitHub API returned HTTP {} for {url}{}",
            response.status,
            api_message(response)
                .map(|m| format!(": {m}"))
                .unwrap_or_default()
        )
    }
}

impl<T: Transport> GithubApi for GithubClient<T> {
    fn list_public_repos(&self, owner: &str) -> Result<Vec<ApiRepo>> {
        let mut url = format!(
            "{}/users/{owner}/repos?type=owner&sort=full_name&per_page=100",
            self.base
        );
        let mut repos = Vec::new();
        for _ in 0..MAX_PAGES {
            let response = self.get(&url, JSON_ACCEPT)?;
            match response.status {
                200 => {}
                404 => bail!("GitHub user or organization '{owner}' not found"),
                _ => return Err(self.unexpected(&url, &response)),
            }
            let page: Vec<ApiRepo> = serde_json::from_str(&response.body)
                .context("parsing the repository list from GitHub")?;
            repos.extend(page);
            let Some(next) = response.link.as_deref().and_then(next_link) else {
                return Ok(repos);
            };
            if !is_under_base(&next, &self.base) {
                bail!("GitHub returned a pagination link outside {}", self.base);
            }
            url = next;
        }
        bail!("more than {MAX_PAGES} pages of repositories, giving up")
    }

    fn repo(&self, owner: &str, repo: &str) -> Result<ApiRepo> {
        let url = format!("{}/repos/{owner}/{repo}", self.base);
        let response = self.get(&url, JSON_ACCEPT)?;
        if response.status != 200 {
            return Err(self.unexpected(&url, &response));
        }
        serde_json::from_str(&response.body).context("parsing the repository from GitHub")
    }

    fn readme(&self, owner: &str, repo: &str) -> Result<Option<String>> {
        let url = format!("{}/repos/{owner}/{repo}/readme", self.base);
        let response = self.get(&url, RAW_ACCEPT)?;
        match response.status {
            200 => Ok(Some(response.body)),
            404 => Ok(None),
            _ => Err(self.unexpected(&url, &response)),
        }
    }

    fn branch_protection(&self, owner: &str, repo: &str, branch: &str) -> Result<Protection> {
        let rules_url = format!("{}/repos/{owner}/{repo}/rules/branches/{branch}", self.base);
        let rules = self.get(&rules_url, JSON_ACCEPT)?;
        if rules.status == 200 && has_rules(&rules.body) {
            return Ok(Protection::Protected("a ruleset"));
        }

        let url = format!(
            "{}/repos/{owner}/{repo}/branches/{branch}/protection",
            self.base
        );
        let response = self.get(&url, JSON_ACCEPT)?;
        let not_protected = api_message(&response).is_some_and(|m| m.contains("not protected"));
        match response.status {
            200 => Ok(Protection::Protected("branch protection")),
            404 if not_protected => Ok(Protection::Unprotected),
            401 | 403 | 404 => Ok(Protection::Unknown(format!(
                "GitHub denied access to the protection settings (HTTP {})",
                response.status
            ))),
            _ => Err(self.unexpected(&url, &response)),
        }
    }
}

/// Whether `url` points at the API rooted at `base`. A bare prefix is not
/// enough: `api.github.com.evil.example` starts with `api.github.com`, so the
/// prefix has to end where a path or query begins.
fn is_under_base(url: &str, base: &str) -> bool {
    url.strip_prefix(base.trim_end_matches('/'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?']))
}

fn has_rules(body: &str) -> bool {
    serde_json::from_str::<Vec<serde_json::Value>>(body).is_ok_and(|rules| !rules.is_empty())
}

fn api_message(response: &Response) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(&response.body).ok()?;
    value.get("message")?.as_str().map(str::to_string)
}

fn is_rate_limited(response: &Response) -> bool {
    match response.status {
        429 => true,
        403 => {
            response.rate_limit_remaining == Some(0)
                || api_message(response).is_some_and(|m| m.to_lowercase().contains("rate limit"))
        }
        _ => false,
    }
}

fn rate_limit_message(response: &Response) -> String {
    let reset = response
        .rate_limit_reset
        .map(|at| format!(", resets at {}", format_utc(at)))
        .unwrap_or_default();
    format!("GitHub API rate limit exceeded{reset}; set GITHUB_TOKEN to raise the limit")
}

fn next_link(header: &str) -> Option<String> {
    header.split(',').find_map(|entry| {
        let (target, params) = entry.split_once(';')?;
        let is_next = params
            .split(';')
            .any(|param| param.trim().replace(' ', "") == "rel=\"next\"");
        let url = target.trim().strip_prefix('<')?.strip_suffix('>')?;
        is_next.then(|| url.to_string())
    })
}

/// Accepts a GitHub login: letters, digits, `-` and `_`, up to 39 characters.
pub fn parse_login(input: &str) -> Result<String> {
    let valid = !input.is_empty()
        && input.len() <= 39
        && input
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if valid {
        Ok(input.to_string())
    } else {
        bail!("expected a GitHub login (letters, digits, '-' or '_'), got '{input}'")
    }
}

#[cfg(feature = "github")]
pub use http::{HttpTransport, api_url_from_env};

#[cfg(feature = "github")]
mod http {
    use std::time::Duration;

    use anyhow::{Context as _, Result};

    use super::{DEFAULT_API_URL, Response, Transport, is_under_base};

    /// `GITHUB_API_URL` when set (GitHub Enterprise, or a local server in tests).
    pub fn api_url_from_env() -> String {
        std::env::var("GITHUB_API_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| DEFAULT_API_URL.to_string())
    }

    pub struct HttpTransport {
        agent: ureq::Agent,
        base: String,
        token: Option<String>,
    }

    impl HttpTransport {
        /// Reads `GITHUB_TOKEN` from the environment. The token is only sent
        /// to URLs under `base` and never printed.
        pub fn from_env(base: &str) -> Self {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(30)))
                .build()
                .into();
            Self {
                agent,
                base: base.to_string(),
                token: std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.is_empty()),
            }
        }
    }

    impl Transport for HttpTransport {
        fn get(&self, url: &str, accept: &str) -> Result<Response> {
            let mut request = self
                .agent
                .get(url)
                .header("User-Agent", "repo-hygiene")
                .header("Accept", accept)
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let (Some(token), true) = (&self.token, is_under_base(url, &self.base)) {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
            let mut response = request
                .call()
                .with_context(|| format!("could not reach GitHub at {url}"))?;
            let header = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let link = header("link");
            let rate_limit_remaining = header("x-ratelimit-remaining").and_then(|v| v.parse().ok());
            let rate_limit_reset = header("x-ratelimit-reset").and_then(|v| v.parse().ok());
            let status = response.status().as_u16();
            let body = response
                .body_mut()
                .read_to_string()
                .context("reading the GitHub API response")?;
            Ok(Response {
                status,
                body,
                link,
                rate_limit_remaining,
                rate_limit_reset,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::thread;

        use super::*;

        /// Whether a transport configured for `/api/v3` sent the token to `path`.
        fn sends_token_to(path: &str) -> bool {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let headers: Vec<String> = BufReader::new(&stream)
                    .lines()
                    .map(|line| line.unwrap().to_lowercase())
                    .take_while(|line| !line.is_empty())
                    .collect();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
                headers
            });
            let transport = HttpTransport {
                agent: ureq::Agent::new_with_defaults(),
                base: format!("{origin}/api/v3"),
                token: Some("sentinel".to_string()),
            };
            transport
                .get(&format!("{origin}{path}"), "application/json")
                .unwrap();
            let headers = server.join().unwrap();
            headers.iter().any(|h| h.starts_with("authorization:"))
        }

        #[test]
        fn token_goes_only_to_urls_under_the_api_base() {
            assert!(sends_token_to("/api/v3/repos/o/r"));
            assert!(!sends_token_to("/api/v3evil/repos/o/r"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_link_is_picked_from_a_multi_entry_header() {
        let header = r#"<https://api.github.com/x?page=1>; rel="prev", <https://api.github.com/x?page=3>; rel="next", <https://api.github.com/x?page=9>; rel="last""#;
        assert_eq!(
            next_link(header).as_deref(),
            Some("https://api.github.com/x?page=3")
        );
        assert_eq!(next_link(r#"<https://a/x?page=1>; rel="prev""#), None);
        assert_eq!(next_link(""), None);
    }

    #[test]
    fn only_urls_under_the_api_base_are_accepted() {
        let public = DEFAULT_API_URL;
        assert!(is_under_base("https://api.github.com/x?page=2", public));
        assert!(is_under_base("https://api.github.com?page=2", public));
        assert!(!is_under_base(
            "https://api.github.com.evil.example/x",
            public
        ));
        assert!(!is_under_base(
            "https://api.github.com@evil.example/",
            public
        ));
        assert!(!is_under_base("https://api.github.com:8443/x", public));
        assert!(!is_under_base("http://api.github.com/x", public));

        for base in ["https://ghe.example/api/v3", "https://ghe.example/api/v3/"] {
            assert!(is_under_base("https://ghe.example/api/v3/users", base));
            assert!(!is_under_base("https://ghe.example/api/v3evil", base));
            assert!(!is_under_base("https://ghe.example/api", base));
        }
    }

    #[test]
    fn login_validation() {
        assert!(parse_login("Gmendesfonseca").is_ok());
        assert!(parse_login("my_org-1").is_ok());
        assert!(parse_login("").is_err());
        assert!(parse_login("a/b").is_err());
        assert!(parse_login("a?x=1").is_err());
        assert!(parse_login(&"a".repeat(40)).is_err());
    }
}
