use std::fmt::Write as _;

use serde::Serialize;

use crate::checks::{Check, Finding, Severity};
use crate::context::Context;

pub const SCHEMA_VERSION: u32 = 1;

/// What the CLI needs from a report, whichever mode produced it.
pub trait Render: Serialize {
    fn to_text(&self) -> String;

    /// True when anything is at or above `threshold`.
    fn has_findings_at_or_above(&self, threshold: Severity) -> bool;

    fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serializes to JSON")
    }
}

#[derive(Debug, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub errors: usize,
    pub warnings: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub path: String,
    /// The config file that was applied, if any.
    pub config: Option<String>,
    pub summary: Summary,
    pub checks: Vec<CheckResult>,
}

impl Report {
    pub fn run(path: &str, ctx: &Context, checks: &[Box<dyn Check>]) -> Self {
        let results: Vec<CheckResult> = checks
            .iter()
            .map(|check| CheckResult {
                name: check.name().to_string(),
                findings: check.run(ctx),
            })
            .collect();
        let count = |severity| {
            results
                .iter()
                .flat_map(|r| &r.findings)
                .filter(|f| f.severity == severity)
                .count()
        };
        Self {
            schema_version: SCHEMA_VERSION,
            path: path.to_string(),
            config: None,
            summary: Summary {
                errors: count(Severity::Error),
                warnings: count(Severity::Warning),
            },
            checks: results,
        }
    }
}

impl Render for Report {
    fn has_findings_at_or_above(&self, threshold: Severity) -> bool {
        self.checks
            .iter()
            .flat_map(|c| &c.findings)
            .any(|f| f.severity >= threshold)
    }

    fn to_text(&self) -> String {
        let mut out = format!("repo-hygiene: {}\n\n", printable(&self.path));
        for check in &self.checks {
            for finding in &check.findings {
                let symbol = match finding.severity {
                    Severity::Info => "✓",
                    Severity::Warning => "⚠",
                    Severity::Error => "✗",
                };
                let detail = format!("{}{}", location(finding), finding.message);
                let _ = writeln!(out, "{symbol} {:<10} {}", check.name, printable(&detail));
            }
        }
        let _ = write!(
            out,
            "\nSummary: {} {}, {} {}\n",
            self.summary.errors,
            plural(self.summary.errors, "error", "errors"),
            self.summary.warnings,
            plural(self.summary.warnings, "warning", "warnings"),
        );
        out
    }
}

fn location(finding: &Finding) -> String {
    match (&finding.file, finding.line) {
        (Some(file), Some(line)) => format!("{file}:{line} "),
        (Some(file), None) => format!("{file}: "),
        _ => String::new(),
    }
}

/// Escapes characters that could drive a terminal or reorder the line. File
/// names come from the audited repository.
pub(crate) fn printable(text: &str) -> String {
    let unsafe_char =
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if unsafe_char(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn plural<'a>(count: usize, one: &'a str, many: &'a str) -> &'a str {
    if count == 1 { one } else { many }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::test_support::fixture;

    struct Fixed(&'static str, Vec<Finding>);

    impl Check for Fixed {
        fn name(&self) -> &'static str {
            self.0
        }
        fn run(&self, _ctx: &Context) -> Vec<Finding> {
            self.1.clone()
        }
    }

    fn sample_report() -> Report {
        let (_dir, ctx) = fixture(&[]);
        let checks: Vec<Box<dyn Check>> = vec![
            Box::new(Fixed(
                "readme",
                vec![Finding::info("fine").in_file("README.md")],
            )),
            Box::new(Fixed("gitignore", vec![Finding::warning("missing")])),
            Box::new(Fixed(
                "secrets",
                vec![Finding::error("leak").in_file("a.txt").at_line(3).rule("r")],
            )),
        ];
        Report::run("demo", &ctx, &checks)
    }

    #[test]
    fn counts_errors_and_warnings_only() {
        let report = sample_report();
        assert_eq!(report.summary.errors, 1);
        assert_eq!(report.summary.warnings, 1);
    }

    #[test]
    fn threshold_comparison() {
        let report = sample_report();
        assert!(report.has_findings_at_or_above(Severity::Error));

        let (_dir, ctx) = fixture(&[]);
        let warn_only: Vec<Box<dyn Check>> =
            vec![Box::new(Fixed("x", vec![Finding::warning("w")]))];
        let report = Report::run("d", &ctx, &warn_only);
        assert!(!report.has_findings_at_or_above(Severity::Error));
        assert!(report.has_findings_at_or_above(Severity::Warning));
    }

    #[test]
    fn text_output_has_symbols_locations_and_summary() {
        let text = sample_report().to_text();
        assert!(text.contains("✓ readme"));
        assert!(text.contains("README.md: fine"));
        assert!(text.contains("⚠ gitignore"));
        assert!(text.contains("✗ secrets    a.txt:3 leak"));
        assert!(text.contains("Summary: 1 error, 1 warning\n"));
    }

    #[test]
    fn json_output_follows_the_documented_schema() {
        let value: serde_json::Value = serde_json::from_str(&sample_report().to_json()).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["summary"]["errors"], 1);
        let finding = &value["checks"][2]["findings"][0];
        assert_eq!(finding["severity"], "error");
        assert_eq!(finding["line"], 3);
        assert_eq!(finding["rule"], "r");
        assert!(value["checks"][1]["findings"][0]["file"].is_null());
    }
}
