mod common;

use common::*;

#[cfg(unix)]
#[test]
fn repository_config_cannot_make_git_run_a_program() {
    use std::os::unix::fs::PermissionsExt;

    let repo = clean_repo();
    let marker = repo.path().join(".git/ran");
    let hook = repo.path().join(".git/monitor");
    std::fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    git_output(
        repo.path(),
        &["config", "core.fsmonitor", hook.to_str().unwrap()],
    );

    check(repo.path(), &[]);
    assert!(!marker.exists(), "a repository setting executed a program");
}
