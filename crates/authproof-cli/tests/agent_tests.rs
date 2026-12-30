//! Tests for agent setup snippets and the on-disk CLI cache.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;

use serde_json::Value;
use tempfile::tempdir;

use common::{BASELINE_FILE, VULN_FIXTURE, authoof, code, copy_corpus_files, run, stderr, stdout};

#[test]
fn setup_agent_emits_claude_code_cursor_and_hook_snippets() {
    let temp = tempdir().unwrap();
    copy_corpus_files(temp.path(), VULN_FIXTURE);
    let canonical = fs::canonicalize(temp.path()).unwrap();
    let root = canonical.to_string_lossy();

    let output = run(authoof().arg("setup-agent").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert_eq!(stderr(&output), "");
    let setup: Value = serde_json::from_str(&stdout(&output)).unwrap();

    assert_eq!(setup["claude_code"]["file"], ".mcp.json");
    assert_eq!(
        setup["claude_code"]["config"]["mcpServers"]["authoof"],
        serde_json::json!({
            "command": "authoof",
            "args": ["mcp", "--root", root.as_ref()]
        })
    );
    assert_eq!(setup["cursor"]["file"], ".cursor/mcp.json");
    assert_eq!(
        setup["cursor"]["config"]["mcpServers"]["authoof"],
        setup["claude_code"]["config"]["mcpServers"]["authoof"]
    );

    let hook = &setup["claude_code_post_tool_use_hook"];
    assert_eq!(hook["file"], ".claude/settings.json");
    let matchers = hook["config"]["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(matchers.len(), 1);
    assert_eq!(matchers[0]["matcher"], "Edit|Write|MultiEdit");
    let command = matchers[0]["hooks"][0]["command"].as_str().unwrap();
    assert_eq!(matchers[0]["hooks"][0]["type"], "command");
    assert_eq!(command, format!("authoof check '{root}' --cache"));
}

#[test]
fn check_with_cache_writes_and_reuses_disk_cache() {
    let temp = tempdir().unwrap();
    copy_corpus_files(temp.path(), VULN_FIXTURE);
    let cache_path = temp.path().join(".authoof-cache.json");
    assert!(!cache_path.exists());

    let first = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--cache")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&first), 1, "stderr: {}", stderr(&first));
    let report: Value = serde_json::from_str(&stdout(&first)).unwrap();
    assert_eq!(report["summary"]["violations"], 1);
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["summary"]["cache"]["hits"], 0);
    assert_eq!(report["summary"]["cache"]["misses"], 1);
    assert!(report["summary"]["parse_ms"].is_u64());
    assert!(report["summary"]["verify_ms"].is_u64());
    let cache: Value = serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
    assert_eq!(cache["version"], 1);
    let entries = cache["entries"].as_object().unwrap();
    assert_eq!(entries.len(), 1);
    let key = entries.keys().next().unwrap();
    assert_eq!(key.len(), 64);
    assert_eq!(
        entries[key]["outcome"]["outcome"],
        serde_json::json!("proven_violation")
    );
    let cache_bytes = fs::read(&cache_path).unwrap();

    let second = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--cache")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&second), 1, "stderr: {}", stderr(&second));
    let second_report: Value = serde_json::from_str(&stdout(&second)).unwrap();
    assert_eq!(second_report["verdicts"], report["verdicts"]);
    assert_eq!(
        second_report["summary"]["violations"],
        report["summary"]["violations"]
    );
    assert_eq!(
        second_report["summary"]["total"],
        report["summary"]["total"]
    );
    assert_eq!(second_report["summary"]["cache"]["hits"], 1);
    assert_eq!(second_report["summary"]["cache"]["misses"], 0);
    assert_eq!(fs::read(&cache_path).unwrap(), cache_bytes);

    let human = run(authoof().arg("check").arg(temp.path()).arg("--cache"));
    assert_eq!(code(&human), 1, "stderr: {}", stderr(&human));
    assert!(
        stdout(&human).contains("Cache: 1 hit(s), 0 miss(es)"),
        "{}",
        stdout(&human)
    );

    // Editing the endpoint IR invalidates the on-disk entry and re-verifies.
    let app_path = temp.path().join("app.py");
    let source = fs::read_to_string(&app_path).unwrap();
    fs::write(&app_path, source.replace("get_invoice", "fetch_invoice")).unwrap();
    let third = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--cache")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&third), 1, "stderr: {}", stderr(&third));
    let updated: Value = serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
    assert_eq!(updated["entries"].as_object().unwrap().len(), 2);
    let third_report: Value = serde_json::from_str(&stdout(&third)).unwrap();
    assert_eq!(third_report["summary"]["cache"]["hits"], 0);
    assert_eq!(third_report["summary"]["cache"]["misses"], 1);
    assert!(!temp.path().join(BASELINE_FILE).exists());
}
