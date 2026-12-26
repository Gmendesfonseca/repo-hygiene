//! The optional `.repo-hygiene.toml`. It belongs to the audited repository, so
//! everything in it is untrusted and callers must say when it is applied.

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use toml::{Table, Value};

use crate::checks::Severity;
use crate::checks::secrets::{Allowlist, Rule};
use crate::report::{plural, printable};

pub const CONFIG_FILE: &str = ".repo-hygiene.toml";
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_SECRET_RULES: usize = 50;
/// The checks `disable` accepts. `metadata` only runs when asked for.
const OPTIONAL_CHECKS: [&str; 4] = ["readme", "license", "gitignore", "secrets"];

#[derive(Default)]
pub struct Config {
    pub fail_on: Option<Severity>,
    pub min_readme_lines: Option<usize>,
    pub history: Option<bool>,
    pub disabled: Vec<String>,
    pub allow: Vec<String>,
    pub secret_rules: Vec<Rule>,
}

impl Config {
    /// `None` when the repository has no config file.
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let path = root.join(CONFIG_FILE);
        let context = || format!("in {}", path.display());
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).with_context(context),
        };
        // A link could point anywhere, and parse errors quote what they read.
        if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES {
            bail!(
                "{} must be a regular file of at most {MAX_CONFIG_BYTES} bytes",
                path.display()
            );
        }
        let text = fs::read_to_string(&path).with_context(context)?;
        Self::parse(&text).map(Some).with_context(context)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let table: Table = toml::from_str(text).map_err(|err| {
            let line = err
                .span()
                .map_or(1, |span| 1 + text[..span.start].matches('\n').count());
            anyhow!("line {line}: {}", printable(err.message()))
        })?;
        let mut config = Self::default();
        for (key, value) in &table {
            match key.as_str() {
                "fail_on" => {
                    config.fail_on = Some(match value.as_str() {
                        Some("warn") => Severity::Warning,
                        Some("error") => Severity::Error,
                        _ => return Err(invalid(key, "\"warn\" or \"error\"")),
                    });
                }
                "min_readme_lines" => {
                    config.min_readme_lines =
                        Some(as_count(value).ok_or_else(|| invalid(key, "a number, 0 or more"))?);
                }
                "history" => {
                    config.history = Some(
                        value
                            .as_bool()
                            .ok_or_else(|| invalid(key, "true or false"))?,
                    );
                }
                "disable" => {
                    config.disabled = strings(value)
                        .filter(|names| {
                            names
                                .iter()
                                .all(|name| OPTIONAL_CHECKS.contains(&name.as_str()))
                        })
                        .ok_or_else(|| {
                            invalid(key, &format!("a list of {}", OPTIONAL_CHECKS.join(", ")))
                        })?;
                }
                "allow" => {
                    config.allow = strings(value)
                        .filter(|globs| {
                            globs.iter().all(|glob| {
                                !glob.contains(char::is_control) && Allowlist::parse(glob).is_ok()
                            })
                        })
                        .ok_or_else(|| invalid(key, "a list of valid globs"))?;
                }
                "secret_rules" => config.secret_rules = secret_rules(value)?,
                _ => bail!("unknown key '{}'", printable(key)),
            }
        }
        Ok(config)
    }

    /// What the file changes, for telling the person running the audit.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.disabled.is_empty() {
            parts.push(format!("turns off {}", self.disabled.join(", ")));
        }
        let count = |count: usize, one, many| format!("{count} {}", plural(count, one, many));
        if !self.allow.is_empty() {
            parts.push(count(self.allow.len(), "allow glob", "allow globs"));
        }
        if !self.secret_rules.is_empty() {
            let rules = self.secret_rules.len();
            parts.push(count(rules, "secret rule", "secret rules"));
        }
        let settings = [
            ("fail_on", self.fail_on.is_some()),
            ("min_readme_lines", self.min_readme_lines.is_some()),
            ("history", self.history.is_some()),
        ];
        parts.extend(
            settings
                .iter()
                .filter(|(_, set)| *set)
                .map(|(key, _)| format!("sets {key}")),
        );
        if parts.is_empty() {
            "it changes nothing".to_string()
        } else {
            parts.join("; ")
        }
    }
}

fn invalid(key: &str, expected: &str) -> anyhow::Error {
    anyhow!("invalid value for '{key}', expected {expected}")
}

fn as_count(value: &Value) -> Option<usize> {
    value.as_integer().and_then(|n| usize::try_from(n).ok())
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect()
}

fn secret_rules(value: &Value) -> Result<Vec<Rule>> {
    let expected = || {
        invalid(
            "secret_rules",
            &format!("at most {MAX_SECRET_RULES} [[secret_rules]] tables"),
        )
    };
    let items = value
        .as_array()
        .filter(|items| items.len() <= MAX_SECRET_RULES)
        .ok_or_else(expected)?;
    let mut rules: Vec<Rule> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let table = item.as_table().ok_or_else(expected)?;
        let rule = secret_rule(table).with_context(|| format!("in secret_rules[{index}]"))?;
        if rules.iter().any(|other| other.id == rule.id) {
            bail!("in secret_rules[{index}]: 'id' is used twice");
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn secret_rule(table: &Table) -> Result<Rule> {
    const KEYS: [&str; 4] = ["id", "description", "regex", "value_group"];
    if let Some(key) = table.keys().find(|key| !KEYS.contains(&key.as_str())) {
        bail!("unknown key '{}'", printable(key));
    }
    let text = |key: &str| {
        table
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(key, "a string (required)"))
    };
    let value_group = match table.get("value_group") {
        Some(value) => {
            as_count(value).ok_or_else(|| invalid("value_group", "a number, 0 or more"))?
        }
        None => 0,
    };
    Rule::custom(
        text("id")?,
        text("description")?,
        text("regex")?,
        value_group,
    )
}
