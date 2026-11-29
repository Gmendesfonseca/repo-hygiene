use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;

use super::gitignore::is_env_file;
use super::{Check, Finding};
use crate::context::Context;

pub const ALLOWLIST_FILE: &str = ".repo-hygiene-allow";
const MAX_FILE_BYTES: u64 = 1024 * 1024;

struct Rule {
    id: &'static str,
    description: &'static str,
    pattern: Regex,
    /// Capture group holding the secret value (0 is the whole match).
    value_group: usize,
}

fn rules() -> Vec<Rule> {
    let rule = |id, description, pattern: &str, value_group| Rule {
        id,
        description,
        pattern: Regex::new(pattern).expect("valid regex"),
        value_group,
    };
    vec![
        rule(
            "aws-access-key-id",
            "AWS access key id",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            0,
        ),
        rule(
            "aws-secret-assignment",
            "AWS secret access key assignment",
            r#"(?i)aws_?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})"#,
            1,
        ),
        rule(
            "github-token",
            "GitHub token",
            r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
            0,
        ),
        rule(
            "slack-token",
            "Slack token",
            r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
            0,
        ),
        rule(
            "private-key",
            "private key header",
            r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----",
            0,
        ),
        rule(
            "generic-secret",
            "hard-coded credential",
            r#"(?i)\b(?:password|passwd|secret|token)\b["']?\s*[:=]\s*["']([^"'\s$<{%]{12,})["']"#,
            1,
        ),
    ]
}

/// Shows at most the first 4 characters of a value, and only when it is long
/// enough that those 4 do not give much away.
pub fn redact(value: &str) -> String {
    if value.chars().count() >= 12 {
        let prefix: String = value.chars().take(4).collect();
        format!("{prefix}****")
    } else {
        "****".to_string()
    }
}

/// Path globs from `.repo-hygiene-allow`. A pattern without `/` matches at any depth.
pub struct Allowlist {
    set: GlobSet,
}

impl Allowlist {
    pub fn parse(text: &str) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let pattern = if line.contains('/') {
                line.trim_start_matches('/').to_string()
            } else {
                format!("**/{line}")
            };
            let glob = Glob::new(&pattern).with_context(|| format!("invalid glob '{line}'"))?;
            builder.add(glob);
        }
        Ok(Self {
            set: builder.build()?,
        })
    }

    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(ALLOWLIST_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("in {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::parse(""),
            Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn is_allowed(&self, path: &str) -> bool {
        self.set.is_match(path)
    }
}

pub struct SecretsCheck {
    rules: Vec<Rule>,
    allowlist: Allowlist,
}

impl SecretsCheck {
    pub fn new(allowlist: Allowlist) -> Self {
        Self {
            rules: rules(),
            allowlist,
        }
    }

    fn scan_text(&self, file: &str, text: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let is_env = is_env_file(file);
        for (index, line) in text.lines().enumerate() {
            let line_number = index + 1;
            for rule in &self.rules {
                for captures in rule.pattern.captures_iter(line) {
                    let value = captures.get(rule.value_group).map_or("", |m| m.as_str());
                    findings.push(finding(file, line_number, rule.id, rule.description, value));
                }
            }
            if is_env && let Some(value) = env_value(line) {
                findings.push(finding(
                    file,
                    line_number,
                    "env-file-value",
                    "value in an environment file",
                    value,
                ));
            }
        }
        findings
    }
}

fn finding(file: &str, line: usize, rule: &str, description: &str, value: &str) -> Finding {
    Finding::error(format!("{description}: {}", redact(value)))
        .in_file(file)
        .at_line(line)
        .rule(rule)
}

/// The value of a `KEY=value` line, when there is one.
fn env_value(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let line = line.strip_prefix("export ").unwrap_or(line);
    let (_, value) = line.split_once('=')?;
    let value = value.trim().trim_matches(['"', '\'']);
    (!value.is_empty()).then_some(value)
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|byte| *byte == 0)
}

impl Check for SecretsCheck {
    fn name(&self) -> &'static str {
        "secrets"
    }

    fn run(&self, ctx: &Context) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut scanned = 0;
        for file in &ctx.files {
            if self.allowlist.is_allowed(file) {
                continue;
            }
            let path = ctx.root.join(file);
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if is_binary(&bytes) {
                continue;
            }
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            scanned += 1;
            findings.extend(self.scan_text(file, &text));
        }
        if findings.is_empty() {
            findings.push(Finding::info(format!(
                "no secrets found in {scanned} text files"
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

    // Fake credentials are assembled at runtime so this file holds no secret-looking literal.
    fn fake_aws_key() -> String {
        ["AKIA", "ABCDEFGHIJKLMNOP"].concat()
    }

    fn fake_github_token() -> String {
        ["ghp", "_", &"a1B2".repeat(9)].concat()
    }

    fn check() -> SecretsCheck {
        SecretsCheck::new(Allowlist::parse("").unwrap())
    }

    fn rules_hit(text: &str, file: &str) -> Vec<String> {
        check()
            .scan_text(file, text)
            .into_iter()
            .filter_map(|f| f.rule)
            .collect()
    }

    #[test]
    fn detects_aws_access_key_id() {
        let text = format!("key = {}\n", fake_aws_key());
        assert_eq!(rules_hit(&text, "a.txt"), vec!["aws-access-key-id"]);
    }

    #[test]
    fn detects_aws_secret_assignment() {
        let value = "Ab1/".repeat(10);
        let text = format!("aws_secret_access_key = \"{value}\"");
        assert_eq!(rules_hit(&text, "a.txt"), vec!["aws-secret-assignment"]);
    }

    #[test]
    fn detects_github_tokens() {
        let classic = format!("t: {}", fake_github_token());
        let fine_grained = format!("t: {}", ["github", "_pat_", &"x9".repeat(15)].concat());
        assert_eq!(rules_hit(&classic, "a.txt"), vec!["github-token"]);
        assert_eq!(rules_hit(&fine_grained, "a.txt"), vec!["github-token"]);
    }

    #[test]
    fn detects_slack_token() {
        let text = format!("{}-12345678-abcdefgh", ["xo", "xb"].concat());
        assert_eq!(rules_hit(&text, "a.txt"), vec!["slack-token"]);
    }

    #[test]
    fn detects_private_key_header() {
        let text = ["-----BEGIN RSA ", "PRIVATE KEY-----"].concat();
        assert_eq!(rules_hit(&text, "a.pem"), vec!["private-key"]);
    }

    #[test]
    fn detects_generic_assignment_only_for_long_literal_values() {
        let long = format!("password = \"{}\"", "q7Zk".repeat(4));
        assert_eq!(rules_hit(&long, "a.py"), vec!["generic-secret"]);
        assert!(rules_hit("password = \"short\"", "a.py").is_empty());
        assert!(rules_hit("password = \"${DB_PASSWORD_FROM_ENV}\"", "a.py").is_empty());
    }

    #[test]
    fn env_files_report_values_but_not_comments_or_empty_values() {
        let text = "# comment\nEMPTY=\nHOST=localhost\nexport KEY='abc'\n";
        let hits = check().scan_text(".env", text);

        let lines: Vec<_> = hits.iter().map(|f| f.line.unwrap()).collect();
        assert_eq!(lines, vec![3, 4]);
        assert!(
            hits.iter()
                .all(|f| f.rule.as_deref() == Some("env-file-value"))
        );
    }

    #[test]
    fn env_example_is_not_scanned_as_env_file() {
        assert!(rules_hit("HOST=localhost\n", ".env.example").is_empty());
    }

    #[test]
    fn redaction_never_shows_more_than_four_characters() {
        assert_eq!(redact("AKIAABCDEFGHIJKLMNOP"), "AKIA****");
        assert_eq!(redact("short"), "****");
        assert_eq!(redact(""), "****");
    }

    #[test]
    fn findings_never_contain_the_full_secret() {
        let key = fake_aws_key();
        let (_dir, ctx) = fixture(&[("config.txt", &format!("x\nkey={key}\n"))]);

        let findings = check().run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(2));
        assert_eq!(findings[0].file.as_deref(), Some("config.txt"));
        assert!(!findings[0].message.contains(&key));
        assert!(findings[0].message.contains("AKIA****"));
    }

    #[test]
    fn binary_and_oversized_files_are_skipped() {
        let key = fake_aws_key();
        let mut binary = key.clone().into_bytes();
        binary.push(0);
        let (dir, _) = fixture(&[]);
        fs::write(dir.path().join("blob.bin"), binary).unwrap();
        let big = format!("{}\n{key}\n", "x".repeat(MAX_FILE_BYTES as usize));
        fs::write(dir.path().join("big.txt"), big).unwrap();
        let ctx = Context::new(dir.path()).unwrap();

        let findings = check().run(&ctx);

        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn allowlist_skips_matching_paths_at_any_depth() {
        let key = fake_aws_key();
        let content = format!("k={key}");
        let (_dir, ctx) = fixture(&[
            ("fixtures/a.txt", &content),
            ("src/b.txt", &content),
            ("c.txt", &content),
        ]);
        let allow = Allowlist::parse("# fixtures\nfixtures/**\nc.txt\n").unwrap();

        let findings = SecretsCheck::new(allow).run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file.as_deref(), Some("src/b.txt"));
    }

    #[test]
    fn invalid_allowlist_glob_is_an_error() {
        assert!(Allowlist::parse("[unclosed").is_err());
    }

    #[test]
    fn clean_files_give_one_info_finding() {
        let (_dir, ctx) = fixture(&[("a.txt", "hello")]);

        let findings = check().run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
    }
}
