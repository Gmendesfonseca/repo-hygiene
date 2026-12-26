//! Runs `git` on a repository whose content, settings included, is untrusted.

use std::path::Path;
use std::process::Command;

pub(crate) fn command(root: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        // Both settings name a program that git would run.
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        // A missing object must not be fetched: transports can run programs.
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_NO_LAZY_FETCH", "1");
    command
}
