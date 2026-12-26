mod common;

use common::*;
use serde_json::Value;

fn sarif(dir: &std::path::Path, args: &[&str]) -> (i32, String, Value) {
    let mut all = vec!["--format", "sarif"];
    all.extend_from_slice(args);
    let (code, stdout, stderr) = check(dir, &all);
    let value = serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("no SARIF: {stderr}"));
    (code, stdout, value)
}

fn results(log: &Value) -> Vec<Value> {
    log["runs"][0]["results"].as_array().unwrap().clone()
}

#[test]
fn the_log_has_the_fields_code_scanning_requires() {
    let repo = clean_repo();
    let key = fake_aws_key();
    write(repo.path(), "dir name/é#?%:.txt", format!("x\n{key}\n"));
    std::fs::remove_file(repo.path().join("LICENSE")).unwrap();
    commit_all(repo.path(), "add");

    let (code, stdout, log) = sarif(repo.path(), &[]);

    assert_eq!(code, 1);
    assert!(!stdout.contains(&key));
    assert_eq!(log["version"], "2.1.0");
    assert!(log["$schema"].as_str().unwrap().contains("sarif"));
    assert_eq!(log["runs"].as_array().unwrap().len(), 1);
    let driver = &log["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "repo-hygiene");
    let rules = driver["rules"].as_array().unwrap();
    for rule in rules {
        assert!(!rule["id"].as_str().unwrap().is_empty());
        assert!(
            !rule["shortDescription"]["text"]
                .as_str()
                .unwrap()
                .is_empty()
        );
    }
    let mut ids: Vec<_> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    let count = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), count, "rule ids are unique");

    let results = results(&log);
    // Passing checks are not results.
    assert_eq!(results.len(), 2, "{results:?}");
    for result in &results {
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[index]["id"], result["ruleId"]);
        assert!(["error", "warning"].contains(&result["level"].as_str().unwrap()));
        assert!(!result["message"]["text"].as_str().unwrap().is_empty());
        let location = &result["locations"][0]["physicalLocation"];
        assert!(
            !location["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .is_empty()
        );
        assert!(location["region"]["startLine"].as_u64().unwrap() >= 1);
        assert!(result["partialFingerprints"]["primaryLocationLineHash"].is_string());
    }
    let secret = results
        .iter()
        .find(|r| r["ruleId"] == "aws-access-key-id")
        .unwrap();
    let location = &secret["locations"][0]["physicalLocation"];
    assert_eq!(
        location["artifactLocation"]["uri"],
        "dir%20name/%C3%A9%23%3F%25%3A.txt"
    );
    assert_eq!(location["region"]["startLine"], 2);
    let license = results.iter().find(|r| r["ruleId"] == "license").unwrap();
    assert_eq!(
        license["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "LICENSE"
    );
}

#[test]
fn fingerprints_survive_moving_lines_and_tell_twins_apart() {
    let repo = clean_repo();
    let key = fake_aws_key();
    write(repo.path(), "a.txt", format!("{key}\n{key}\n"));
    write(repo.path(), "README.md", "# Demo\n\n## Usage\n");
    commit_all(repo.path(), "add");
    let prints = |log: &Value| -> Vec<String> {
        results(log)
            .iter()
            .map(|r| r["partialFingerprints"]["primaryLocationLineHash"].to_string())
            .collect()
    };
    let before = prints(&sarif(repo.path(), &[]).2);

    write(repo.path(), "a.txt", format!("new\n\n{key}\n{key}\n"));
    write(repo.path(), "README.md", "# Demo\n\n## Usage\nmore\n");
    commit_all(repo.path(), "shift");
    let after = prints(&sarif(repo.path(), &[]).2);

    assert_eq!(before, after);
    let mut unique = before.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 3, "{before:?}");
}

#[test]
fn history_findings_and_custom_rules_are_included() {
    let repo = clean_repo();
    write(repo.path(), "a.txt", "acme-12345678\n");
    write(
        repo.path(),
        ".repo-hygiene.toml",
        "[[secret_rules]]\nid = \"acme\"\ndescription = \"Acme id\"\nregex = 'acme-[0-9]+'\n",
    );
    commit_all(repo.path(), "add");
    std::fs::remove_file(repo.path().join("a.txt")).unwrap();
    commit_all(repo.path(), "remove");

    let (code, stdout, log) = sarif(repo.path(), &["--history"]);

    assert_eq!(code, 1);
    assert!(!stdout.contains("acme-12345678"));
    let results = results(&log);
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0]["ruleId"], "acme");
    let rules = log["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["id"] == "acme" && r["shortDescription"]["text"] == "Acme id")
    );
}

#[test]
fn a_clean_repository_has_no_results_and_exits_0() {
    let repo = clean_repo();

    let (code, _, log) = sarif(repo.path(), &[]);

    assert_eq!(code, 0);
    assert!(results(&log).is_empty());
}

#[test]
fn owner_mode_rejects_sarif_with_a_clear_message() {
    let output = cli()
        .args(["--owner", "someone", "--format", "sarif"])
        .env("GITHUB_API_URL", "http://127.0.0.1:9")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--format sarif") && stderr.contains("check"),
        "{stderr}"
    );
}
