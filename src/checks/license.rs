use super::{Check, Finding};
use crate::context::Context;

pub struct LicenseCheck;

impl Check for LicenseCheck {
    fn name(&self) -> &'static str {
        "license"
    }

    fn run(&self, ctx: &Context) -> Vec<Finding> {
        let Some(file) = ctx.find_root_file(is_license_name) else {
            return vec![Finding::error("no LICENSE or COPYING file found")];
        };
        let text = match ctx.read_to_string(&file) {
            Ok(text) => text,
            Err(err) => {
                return vec![
                    Finding::warning(format!("license file could not be read: {err:#}"))
                        .in_file(file),
                ];
            }
        };
        match detect_spdx(&text) {
            Some(id) => vec![Finding::info(format!("detected {id}")).in_file(file)],
            None => vec![
                Finding::warning("license file present but its SPDX id was not recognised")
                    .in_file(file),
            ],
        }
    }
}

fn is_license_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    matches!(stem.as_str(), "license" | "licence" | "copying")
}

/// Recognises a few common licenses from characteristic phrases.
/// This is a heuristic, not a full SPDX matcher.
pub fn detect_spdx(text: &str) -> Option<&'static str> {
    let text = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let has = |phrase: &str| text.contains(phrase);

    if has("permission is hereby granted, free of charge") {
        Some("MIT")
    } else if has("apache license") && has("version 2.0") {
        Some("Apache-2.0")
    } else if has("gnu general public license") && has("version 3") {
        Some("GPL-3.0")
    } else if has("redistribution and use in source and binary forms") && has("neither the name") {
        Some("BSD-3-Clause")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::Severity;
    use crate::context::test_support::fixture;

    const MIT: &str = "MIT License\n\nPermission is hereby granted,\nfree of charge, to any person";
    const APACHE: &str = "Apache License\nVersion 2.0, January 2004";
    const GPL: &str = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007";
    const BSD3: &str = "Redistribution and use in source and binary forms, with or without\n\
        modification, are permitted. Neither the name of the copyright holder";

    #[test]
    fn detects_known_licenses() {
        assert_eq!(detect_spdx(MIT), Some("MIT"));
        assert_eq!(detect_spdx(APACHE), Some("Apache-2.0"));
        assert_eq!(detect_spdx(GPL), Some("GPL-3.0"));
        assert_eq!(detect_spdx(BSD3), Some("BSD-3-Clause"));
        assert_eq!(detect_spdx("all rights reserved"), None);
    }

    #[test]
    fn missing_license_is_an_error() {
        let (_dir, ctx) = fixture(&[("README.md", "# x")]);

        let findings = LicenseCheck.run(&ctx);

        assert_eq!(findings[0].severity, Severity::Error);
    }

    #[test]
    fn copying_file_counts_and_reports_the_id() {
        let (_dir, ctx) = fixture(&[("COPYING", GPL)]);

        let findings = LicenseCheck.run(&ctx);

        assert_eq!(findings[0].severity, Severity::Info);
        assert!(findings[0].message.contains("GPL-3.0"));
        assert_eq!(findings[0].file.as_deref(), Some("COPYING"));
    }

    #[test]
    fn unreadable_license_says_so() {
        let (dir, _) = fixture(&[]);
        std::fs::write(dir.path().join("LICENSE"), [0xff, 0xfe]).unwrap();
        let ctx = Context::new(dir.path()).unwrap();

        let findings = LicenseCheck.run(&ctx);

        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(
            findings[0].message.contains("could not be read"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn unknown_text_is_a_warning() {
        let (_dir, ctx) = fixture(&[("LICENSE.md", "do what you like")]);

        let findings = LicenseCheck.run(&ctx);

        assert_eq!(findings[0].severity, Severity::Warning);
    }
}
