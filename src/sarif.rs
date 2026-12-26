//! SARIF 2.1.0 for a single-repository report, shaped for GitHub code scanning.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::checks::Severity;
use crate::checks::secrets::{Rule, builtin_rules};
use crate::report::Report;

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const HOME: &str = "https://github.com/Gmendesfonseca/repo-hygiene";

struct Descriptor {
    id: String,
    description: String,
    level: Severity,
    security: bool,
}

/// Every rule id a result can carry.
fn catalog(extra: &[Rule]) -> Vec<Descriptor> {
    use Severity::{Error, Warning};

    let fixed = [
        ("readme", "The README is present and complete", Error, false),
        (
            "license",
            "A recognised license file is present",
            Error,
            false,
        ),
        ("gitignore", "A .gitignore is present", Warning, false),
        (
            "metadata",
            "The GitHub repository has a description and topics",
            Warning,
            false,
        ),
        ("build-dir", "Build output is not tracked", Error, false),
        ("env-file", "Environment files are not tracked", Error, true),
        (
            "env-file-value",
            "Value in an environment file",
            Error,
            true,
        ),
        (
            "history-incomplete",
            "All of the git history was scanned",
            Warning,
            false,
        ),
    ];
    let secret = |rule: &Rule| Descriptor {
        id: rule.id.clone(),
        description: rule.description.clone(),
        level: Error,
        security: true,
    };
    fixed
        .into_iter()
        .map(|(id, description, level, security)| Descriptor {
            id: id.to_string(),
            description: description.to_string(),
            level,
            security,
        })
        .chain(builtin_rules().iter().map(secret))
        .chain(extra.iter().map(secret))
        .collect()
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "note",
        Severity::Warning => "warning",
        Severity::Error => "error",
    }
}

/// `extra` are the secret rules that came from a config file.
pub fn to_sarif(report: &Report, extra: &[Rule]) -> String {
    let rules = catalog(extra);
    let mut occurrences: HashMap<String, usize> = HashMap::new();
    let mut results = Vec::new();
    for check in &report.checks {
        for finding in &check.findings {
            // Info findings are passing checks, not alerts.
            if finding.severity == Severity::Info {
                continue;
            }
            let id = finding.rule.as_deref().unwrap_or(&check.name);
            let Some(index) = rules.iter().position(|rule| rule.id == id) else {
                continue;
            };
            // Code scanning needs a location even for what is missing.
            let file = finding
                .file
                .as_deref()
                .unwrap_or(match check.name.as_str() {
                    "license" => "LICENSE",
                    "gitignore" => ".gitignore",
                    _ => "README.md",
                });
            let fingerprint = fingerprint(id, file, &finding.message);
            let occurrence = occurrences.entry(fingerprint.clone()).or_default();
            *occurrence += 1;
            results.push(json!({
                "ruleId": id,
                "ruleIndex": index,
                "level": level(finding.severity),
                "message": { "text": finding.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri(file) },
                        "region": { "startLine": finding.line.unwrap_or(1) },
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": format!("{fingerprint}:{occurrence}"),
                },
            }));
        }
    }
    let rules: Vec<Value> = rules
        .iter()
        .map(|rule| {
            let mut value = json!({
                "id": rule.id,
                "shortDescription": { "text": rule.description },
                "defaultConfiguration": { "level": level(rule.level) },
            });
            if rule.security {
                value["properties"] = json!({ "tags": ["security"] });
            }
            value
        })
        .collect();
    let log = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": HOME,
                "rules": rules,
            }},
            "results": results,
        }],
    });
    serde_json::to_string_pretty(&log).expect("a JSON value serializes")
}

/// A relative URI reference. `:` is encoded too, or a first segment holding one
/// would read as a scheme.
fn uri(path: &str) -> String {
    path.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// Identifies a result across runs. It leaves out line numbers, counts and
/// commit ids, which change while the problem stays the same. It is made only of
/// what the report shows, so it says nothing about a secret.
fn fingerprint(rule: &str, file: &str, message: &str) -> String {
    let stable = message.split(" (in history").next().unwrap_or(message);
    let stable = stable.bytes().filter(|byte| !byte.is_ascii_digit());
    let bytes = rule
        .bytes()
        .chain([0])
        .chain(file.bytes())
        .chain([0])
        .chain(stable);
    // FNV-1a: the value has to stay the same between builds.
    let hash = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}
