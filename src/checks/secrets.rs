use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;

use super::gitignore::is_env_file;
use super::{Check, Finding};
use crate::context::Context;
use crate::history::{self, Blob};

pub const ALLOWLIST_FILE: &str = ".repo-hygiene-allow";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const HISTORY_PREFIX: &str = "history:";
/// How much of a commit id findings show.
const SHORT_COMMIT: usize = 12;

/// Ids that findings of other kinds use.
const RESERVED_IDS: [&str; 10] = [
    "readme",
    "license",
    "gitignore",
    "secrets",
    "metadata",
    "build-dir",
    "env-file",
    "env-file-value",
    "history-incomplete",
    "",
];

#[derive(Clone)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pattern: Regex,
    /// Capture group holding the secret value (0 is the whole match).
    value_group: usize,
}

impl Rule {
    /// A rule from a config file. Errors name the offending key.
    pub(crate) fn custom(
        id: &str,
        description: &str,
        pattern: &str,
        value_group: usize,
    ) -> Result<Self> {
        let id_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        let taken = RESERVED_IDS.contains(&id) || builtin_rules().iter().any(|r| r.id == id);
        if taken || !id.chars().all(id_char) {
            bail!("'id' must be letters, digits, '-', '_' or '.', and not a built-in id");
        }
        if description.trim().is_empty() || description.contains(char::is_control) {
            bail!("'description' must be one line of text");
        }
        let Ok(pattern) = Regex::new(pattern) else {
            bail!("'regex' is not a valid regular expression");
        };
        if pattern.is_match("") {
            bail!("'regex' must not match an empty string");
        }
        if value_group >= pattern.captures_len() {
            bail!("'value_group' is not a capture group of 'regex'");
        }
        Ok(Self {
            id: id.to_string(),
            description: description.to_string(),
            pattern,
            value_group,
        })
    }
}

pub(crate) fn builtin_rules() -> Vec<Rule> {
    let rule = |id: &str, description: &str, pattern: &str, value_group| Rule {
        id: id.to_string(),
        description: description.to_string(),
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
///
/// A `history:<commit>:<path>` line silences only what that commit introduced at
/// exactly that path.
pub struct Allowlist {
    set: GlobSet,
    history: Vec<(String, String)>,
}

impl Allowlist {
    pub fn parse(text: &str) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        let mut history = Vec::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(entry) = line.strip_prefix(HISTORY_PREFIX) {
                history.push(history_entry(entry).with_context(|| {
                    format!("invalid entry '{line}', expected history:<commit>:<path>")
                })?);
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
            history,
        })
    }

    /// The repository's allow file, plus `extra` lines of the same format.
    pub fn load(root: &Path, extra: &[String]) -> Result<Self> {
        let path = root.join(ALLOWLIST_FILE);
        let mut text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
        };
        for line in extra {
            text.push('\n');
            text.push_str(line);
        }
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn is_allowed(&self, path: &str) -> bool {
        self.set.is_match(path)
    }

    fn is_allowed_in_history(&self, blob: &Blob) -> bool {
        self.is_allowed(blob.path)
            || blob.commit.is_some_and(|commit| {
                self.history
                    .iter()
                    .any(|(id, path)| path == blob.path && commit.starts_with(id.as_str()))
            })
    }
}

fn history_entry(entry: &str) -> Option<(String, String)> {
    let (commit, path) = entry.split_once(':')?;
    let is_id = commit.len() >= 7 && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
    (is_id && !path.is_empty()).then(|| (commit.to_ascii_lowercase(), path.to_string()))
}

struct Match<'a> {
    line: usize,
    rule: &'a str,
    description: &'a str,
    value: &'a str,
}

impl Match<'_> {
    fn finding(&self, file: &str) -> Finding {
        Finding::error(format!("{}: {}", self.description, redact(self.value)))
            .in_file(file)
            .at_line(self.line)
            .rule(self.rule)
    }

    /// What makes two matches the same secret.
    fn secret(&self) -> (String, String) {
        (self.rule.to_string(), self.value.to_string())
    }
}

pub struct SecretsCheck {
    rules: Vec<Rule>,
    allowlist: Allowlist,
}

impl SecretsCheck {
    pub fn new(allowlist: Allowlist) -> Self {
        Self {
            rules: builtin_rules(),
            allowlist,
        }
    }

    pub fn with_rules(mut self, extra: Vec<Rule>) -> Self {
        self.rules.extend(extra);
        self
    }

    fn matches<'a>(&'a self, file: &str, text: &'a str) -> Vec<Match<'a>> {
        let mut matches = Vec::new();
        let is_env = is_env_file(file);
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            for rule in &self.rules {
                for captures in rule.pattern.captures_iter(line) {
                    matches.push(Match {
                        line: number,
                        rule: &rule.id,
                        description: &rule.description,
                        value: captures.get(rule.value_group).map_or("", |m| m.as_str()),
                    });
                }
            }
            if is_env && let Some(value) = env_value(line) {
                matches.push(Match {
                    line: number,
                    rule: "env-file-value",
                    description: "value in an environment file",
                    value,
                });
            }
        }
        matches
    }

    /// The findings in the current files, the number of files read, and the
    /// secrets those findings are about.
    fn scan_files(&self, ctx: &Context) -> (Vec<Finding>, usize, HashSet<(String, String)>) {
        let mut findings = Vec::new();
        let mut scanned = 0;
        let mut secrets = HashSet::new();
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
            let Some(text) = fs::read(&path).ok().and_then(decode) else {
                continue;
            };
            scanned += 1;
            for found in self.matches(file, &text) {
                secrets.insert(found.secret());
                findings.push(found.finding(file));
            }
        }
        (findings, scanned, secrets)
    }

    /// Like `run`, and also scans every blob in history. A secret is reported
    /// once, and not at all when the current files already report it.
    pub fn run_with_history(&self, ctx: &Context) -> Result<Vec<Finding>> {
        let (mut findings, scanned, mut seen) = self.scan_files(ctx);
        let mut blobs = 0;
        let gaps = history::scan(
            &ctx.root,
            MAX_FILE_BYTES,
            |blob| !self.allowlist.is_allowed_in_history(blob),
            |blob, bytes| {
                let Some(text) = decode(bytes) else {
                    return;
                };
                blobs += 1;
                for found in self.matches(blob.path, &text) {
                    if seen.insert(found.secret()) {
                        findings.push(historical(&found, blob));
                    }
                }
            },
        )?;
        if findings.is_empty() {
            findings.push(Finding::info(format!(
                "no secrets found in {scanned} text files or {blobs} blobs of history"
            )));
        }
        let incomplete = |reason: String| {
            Finding::warning(format!("history is incomplete: {reason}")).rule("history-incomplete")
        };
        if gaps.shallow {
            findings.push(incomplete(
                "this is a shallow clone, fetch everything with `git fetch --unshallow`".into(),
            ));
        }
        if gaps.missing_objects > 0 {
            findings.push(incomplete(format!(
                "{} objects are not in this partial clone",
                gaps.missing_objects
            )));
        }
        Ok(findings)
    }
}

fn historical(found: &Match, blob: &Blob) -> Finding {
    let mut finding = found.finding(blob.path);
    match blob.commit {
        Some(commit) => {
            let short = &commit[..commit.len().min(SHORT_COMMIT)];
            finding.message = format!("{} (in history since commit {short})", finding.message);
            finding.commit = Some(short.to_string());
        }
        None => finding
            .message
            .push_str(" (in history, outside any commit)"),
    }
    if blob.path.is_empty() {
        finding.file = None;
    }
    finding
}

/// The text of a file, unless it looks binary or is not UTF-8.
fn decode(bytes: Vec<u8>) -> Option<String> {
    if is_binary(&bytes) {
        return None;
    }
    String::from_utf8(bytes).ok()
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
        let (mut findings, scanned, _) = self.scan_files(ctx);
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
            .matches(file, text)
            .into_iter()
            .map(|m| m.rule.to_string())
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
        let check = check();
        let hits = check.matches(".env", text);

        let lines: Vec<_> = hits.iter().map(|m| m.line).collect();
        assert_eq!(lines, vec![3, 4]);
        assert!(hits.iter().all(|m| m.rule == "env-file-value"));
    }

    #[test]
    fn env_example_is_not_scanned_as_env_file() {
        assert!(rules_hit("HOST=localhost\n", ".env.example").is_empty());
    }

    #[test]
    fn redaction_never_shows_more_than_four_characters() {
        assert_eq!(redact(&fake_aws_key()), "AKIA****");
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
