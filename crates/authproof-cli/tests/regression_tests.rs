//! Integration tests for pytest regression-test generation.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;

use common::{SAFE_FIXTURE, VULN_FIXTURE, authoof, code, corpus_dir, run, stderr, stdout};

const SNAPSHOT: &str = include_str!("snapshots/test_authoof_regressions.py");
const VULN_09: &str = "vuln_09_update_missing_owner_and_org_filter";

fn compile_python(path: &Path) {
    let output = match Command::new("python3")
        .arg("-m")
        .arg("py_compile")
        .arg(path)
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == ErrorKind::NotFound => return,
        Err(error) => panic!("failed to execute python3: {error}"),
    };
    assert!(
        output.status.success(),
        "py_compile failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn emit_tests_matches_snapshot_from_counter_example() {
    let temp = tempdir().unwrap();
    let output_dir = temp.path().join("nested/generated");
    let output = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--emit-tests")
        .arg(&output_dir)
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&output), 1);
    assert!(stderr(&output).contains("Wrote regression tests to"));
    let report: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["summary"]["violations"], 1);

    let path = output_dir.join("test_authoof_regressions.py");
    let generated = fs::read_to_string(&path).unwrap();
    assert_eq!(generated, SNAPSHOT);
    for needle in [
        "test_get_api_invoices_invoice_id_tenant_isolation",
        "Summary:",
        "Source: app.py:52",
        "Endpoint: GET /api/invoices/{invoice_id}",
        "Handler: get_invoice",
        "Rule: tenant-isolation",
        "Z3 counter-example:",
        "\"user_authenticated\": true",
        "\"user_role\": \"member\"",
        "\"user_org_id\": 1",
        "\"resource_org_id\": 2",
        "attacker_org_id = 1",
        "victim_org_id = 2",
        "role = \"member\"",
        "authenticated = True",
        "client.request(\"GET\", \"/api/invoices/1\")",
        "assert response.status_code in (403, 404)",
    ] {
        assert!(generated.contains(needle), "missing `{needle}`");
    }
    compile_python(&path);
}

#[test]
fn emit_tests_for_safe_workspace_generates_no_tests() {
    let temp = tempdir().unwrap();
    let output_dir = temp.path().join("tests");
    let output = run(authoof()
        .arg("check")
        .arg(corpus_dir(SAFE_FIXTURE))
        .arg("--emit-tests")
        .arg(&output_dir));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(stderr(&output).contains("Wrote regression tests to"));

    let path = output_dir.join("test_authoof_regressions.py");
    let generated = fs::read_to_string(&path).unwrap();
    assert!(
        generated.contains("# No proven violations: there are no regression tests to generate.")
    );
    assert!(!generated.contains("def test_"));
    compile_python(&path);
}

#[test]
fn emit_tests_synthesizes_update_request_body_from_fastapi_route() {
    let temp = tempdir().unwrap();
    let output = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_09))
        .arg("--emit-tests")
        .arg(temp.path()));
    assert_eq!(code(&output), 1);

    let generated = fs::read_to_string(temp.path().join("test_authoof_regressions.py")).unwrap();
    assert!(generated.contains("request_body_org_id = 1"));
    assert!(generated.contains(
        "request_body = _build_request_body(app_module, \"PUT\", \"/api/invoices/{invoice_id}\", request_body_org_id)"
    ));
    assert!(generated.contains("client.request(\"PUT\", \"/api/invoices/1\", json=request_body)"));
    compile_python(&temp.path().join("test_authoof_regressions.py"));
}

#[test]
fn emit_tests_destination_error_exits_two() {
    let temp = tempdir().unwrap();
    let not_a_directory = temp.path().join("existing-file");
    fs::write(&not_a_directory, "sentinel").unwrap();
    let output = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--emit-tests")
        .arg(&not_a_directory));
    assert_eq!(code(&output), 2);
    assert!(stderr(&output).contains("failed to create test output directory"));
    assert!(stderr(&output).contains("--emit-tests"));
}
