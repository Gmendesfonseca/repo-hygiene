use regex::Regex;

use super::{Check, Finding};
use crate::context::Context;

pub const DEFAULT_MIN_LINES: usize = 10;

pub struct ReadmeCheck {
    min_lines: usize,
}

impl ReadmeCheck {
    pub fn new(min_lines: usize) -> Self {
        Self { min_lines }
    }
}

impl Check for ReadmeCheck {
    fn name(&self) -> &'static str {
        "readme"
    }

    fn run(&self, ctx: &Context) -> Vec<Finding> {
        let Some(file) = ctx.find_root_file(is_readme_name) else {
            return vec![Finding::error("no README found at the repository root")];
        };
        let content = match ctx.read_to_string(&file) {
            Ok(content) => content,
            Err(err) => {
                return vec![
                    Finding::warning(format!("README could not be read: {err}")).in_file(file),
                ];
            }
        };

        let mut findings = Vec::new();
        let line_count = content.lines().count();
        if line_count < self.min_lines {
            findings.push(
                Finding::warning(format!(
                    "README has {line_count} lines, expected at least {}",
                    self.min_lines
                ))
                .in_file(&file),
            );
        }
        if !has_title(&content) {
            findings.push(Finding::warning("README has no title heading").in_file(&file));
        }
        if !has_usage_section(&content) {
            findings.push(
                Finding::warning("README has no usage, run or install section").in_file(&file),
            );
        }
        if findings.is_empty() {
            findings.push(
                Finding::info(format!(
                    "{line_count} lines, title and usage section present"
                ))
                .in_file(&file),
            );
        }
        findings
    }
}

fn is_readme_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    stem.eq_ignore_ascii_case("readme")
}

/// A Markdown `# Title` line, or a setext title (a line underlined with `===`).
fn has_title(content: &str) -> bool {
    let lines: Vec<&str> = content.lines().collect();
    lines.iter().enumerate().any(|(i, line)| {
        let atx = line.starts_with("# ") && line.trim().len() > 2;
        let setext = !line.trim().is_empty()
            && lines
                .get(i + 1)
                .is_some_and(|next| !next.is_empty() && next.chars().all(|c| c == '='));
        atx || setext
    })
}

fn has_usage_section(content: &str) -> bool {
    let heading =
        Regex::new(r"(?i)^#{1,6}\s.*\b(usage|run|running|install|installation|getting started)\b")
            .expect("valid regex");
    content.lines().any(|line| heading.is_match(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::Severity;
    use crate::context::test_support::fixture;

    fn good_readme() -> String {
        let mut text = String::from("# Demo\n\n## Usage\n\nRun it.\n");
        for i in 0..8 {
            text.push_str(&format!("line {i}\n"));
        }
        text
    }

    #[test]
    fn missing_readme_is_an_error() {
        let (_dir, ctx) = fixture(&[("main.rs", "")]);

        let findings = ReadmeCheck::new(10).run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Error);
    }

    #[test]
    fn complete_readme_only_reports_info() {
        let (_dir, ctx) = fixture(&[("README.md", &good_readme())]);

        let findings = ReadmeCheck::new(10).run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn thin_readme_warns_about_length() {
        let (_dir, ctx) = fixture(&[("README.md", "# Demo\n\n## Usage\n")]);

        let findings = ReadmeCheck::new(10).run(&ctx);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].message.contains("3 lines"));
    }

    #[test]
    fn minimum_is_configurable() {
        let (_dir, ctx) = fixture(&[("README.md", "# Demo\n\n## Usage\n")]);

        let findings = ReadmeCheck::new(3).run(&ctx);

        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn missing_title_and_usage_each_warn() {
        let text = "intro\n".repeat(12);
        let (_dir, ctx) = fixture(&[("README.md", &text)]);

        let messages: Vec<String> = ReadmeCheck::new(10)
            .run(&ctx)
            .into_iter()
            .map(|f| f.message)
            .collect();

        assert_eq!(messages.len(), 2);
        assert!(messages[0].contains("title"));
        assert!(messages[1].contains("usage"));
    }

    #[test]
    fn setext_title_and_install_heading_are_accepted() {
        let mut text = String::from("Demo\n====\n\n## How to install\n");
        text.push_str(&"filler\n".repeat(8));
        let (_dir, ctx) = fixture(&[("readme.rst", &text)]);

        let findings = ReadmeCheck::new(10).run(&ctx);

        assert_eq!(findings[0].severity, Severity::Info);
    }
}
