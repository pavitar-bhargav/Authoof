//! Integration tests for the `authoof` command-line interface.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::path::Path;

use authproof_ir::PolicySpec;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

use common::{
    BASELINE_FILE, SAFE_FIXTURE, VULN_FIXTURE, authoof, code, copy_corpus_files,
    copy_corpus_source, corpus_dir, git, init_git_repo, run, stderr, stdout,
};

#[test]
fn init_drafts_valid_commented_policy_and_refuses_overwrite() {
    let temp = tempdir().unwrap();
    copy_corpus_source(temp.path(), VULN_FIXTURE);

    let output = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Detected 2 table(s): invoices, users"));
    assert!(out.contains("Detected 1 route(s):"));
    assert!(out.contains("GET /api/invoices/{invoice_id} [guards: authenticated]"));
    assert!(out.contains("Detected 2 role(s): admin, member"));
    assert!(out.contains("Next: authoof check"));

    let config_path = temp.path().join("authoof.yaml");
    let draft = fs::read_to_string(&config_path).unwrap();
    assert!(draft.contains("# authoof.yaml"));
    assert!(draft.contains("# Route authorization"));
    assert!(draft.contains("tenant_column: 'org_id'"));
    let policy = PolicySpec::from_str(&draft).expect("draft must validate");
    assert_eq!(policy.version, 1);
    assert!(policy.roles.iter().any(|role| role == "member"));
    assert!(
        policy
            .tenant_tables
            .iter()
            .any(|table| table.table == "invoices" && table.tenant_column == "org_id")
    );
    assert!(policy.route_rules.iter().any(|rule| {
        rule.path == "/api/invoices/*"
            && rule.methods == [authproof_ir::HttpMethod::Get]
            && rule.required_roles.iter().any(|role| role == "member")
            && !rule.allow_public
    }));

    fs::write(&config_path, "sentinel: true\n").unwrap();
    let refused = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&refused), 2);
    assert!(stderr(&refused).contains("already exists"));
    assert!(stderr(&refused).contains("--force"));
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "sentinel: true\n"
    );

    let forced = run(authoof().arg("init").arg(temp.path()).arg("--force"));
    assert_eq!(code(&forced), 0, "stderr: {}", stderr(&forced));
    let rewritten = fs::read_to_string(&config_path).unwrap();
    assert!(rewritten.contains("# authoof.yaml"));
    assert!(!rewritten.contains("sentinel"));
}

#[test]
fn init_refuses_to_overwrite_legacy_authproof_yaml() {
    let temp = tempdir().unwrap();
    copy_corpus_source(temp.path(), VULN_FIXTURE);
    let legacy = temp.path().join("authproof.yaml");
    fs::write(&legacy, "legacy: true\n").unwrap();

    let refused = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&refused), 2);
    let error = stderr(&refused);
    assert!(error.contains("authproof.yaml"), "stderr: {error}");
    assert!(error.contains("--force"), "stderr: {error}");
    assert_eq!(fs::read_to_string(&legacy).unwrap(), "legacy: true\n");
    assert!(!temp.path().join("authoof.yaml").exists());

    let forced = run(authoof().arg("init").arg(temp.path()).arg("--force"));
    assert_eq!(code(&forced), 0, "stderr: {}", stderr(&forced));
    assert!(temp.path().join("authoof.yaml").exists());
    assert_eq!(fs::read_to_string(&legacy).unwrap(), "legacy: true\n");
}

#[test]
fn check_exit_codes_and_human_diagnostics() {
    let safe = run(authoof().arg("check").arg(corpus_dir(SAFE_FIXTURE)));
    assert_eq!(code(&safe), 0, "stderr: {}", stderr(&safe));
    let safe_out = stdout(&safe);
    assert!(
        safe_out.contains("Proven Safe (UNSAT): 1 | Violations (SAT): 0 | Unmodeled: 0 | Time:")
    );
    assert!(!safe_out.contains("counter-example"));
    assert!(!safe_out.contains('×'));

    let vulnerable = run(authoof().arg("check").arg(corpus_dir(VULN_FIXTURE)));
    assert_eq!(code(&vulnerable), 1);
    assert_eq!(stderr(&vulnerable), "");
    let out = stdout(&vulnerable);
    assert!(out.contains("tenant-isolation"));
    assert!(out.contains("[app.py:52:1]"));
    assert!(out.contains("counter-example: user: role=member, org_id="));
    assert!(out.contains("-> accesses invoices row with org_id="));
    assert!(out.contains("help: Scope the query by the tenant column"));
    assert!(out.contains("Proven Safe (UNSAT): 0 | Violations (SAT): 1 | Unmodeled: 0 | Time:"));
}

#[test]
fn runtime_and_configuration_errors_exit_two() {
    let temp = tempdir().unwrap();
    let missing = temp.path().join("does-not-exist");
    let output = run(authoof().arg("check").arg(&missing));
    assert_eq!(code(&output), 2);
    assert_eq!(stdout(&output), "");
    assert!(stderr(&output).contains("project path"));
    assert!(stderr(&output).contains("is not a directory"));

    let init_missing = run(authoof().arg("init").arg(&missing));
    assert_eq!(code(&init_missing), 2);
    assert!(stderr(&init_missing).contains("project path"));
    assert!(stderr(&init_missing).contains("is not a directory"));

    let source_only = tempdir().unwrap();
    copy_corpus_source(source_only.path(), VULN_FIXTURE);
    let no_config = run(authoof().arg("check").arg(source_only.path()));
    assert_eq!(code(&no_config), 2);
    assert!(stderr(&no_config).contains("failed to read configuration"));
    assert!(stderr(&no_config).contains("authoof init"));

    let zero_timeout = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--timeout-ms")
        .arg("0"));
    assert_eq!(code(&zero_timeout), 2);
    assert!(stderr(&zero_timeout).contains("greater than zero"));

    let missing_baseline = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--baseline")
        .arg(temp.path().join("missing-baseline.json")));
    assert_eq!(code(&missing_baseline), 2);
    assert!(stderr(&missing_baseline).contains("failed to read baseline"));
}

#[test]
fn baseline_suppresses_debt_and_fails_on_new_violations() {
    let temp = tempdir().unwrap();
    copy_corpus_files(temp.path(), VULN_FIXTURE);

    let baseline = run(authoof().arg("baseline").arg(temp.path()));
    assert_eq!(code(&baseline), 0, "stderr: {}", stderr(&baseline));
    assert!(stdout(&baseline).contains("Wrote 1 violation fingerprint(s)"));
    let baseline_path = temp.path().join(BASELINE_FILE);
    let baseline_json: Value =
        serde_json::from_str(&fs::read_to_string(&baseline_path).unwrap()).unwrap();
    assert_eq!(baseline_json["version"], json!(1));
    let entries = baseline_json["fingerprints"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["file"], "app.py");
    assert_eq!(entries[0]["endpoint_id"], "GET /api/invoices/{invoice_id}");
    assert_eq!(entries[0]["rule_id"], "tenant-isolation");
    let expected = hex::encode(Sha256::digest(
        "app.pyGET /api/invoices/{invoice_id}tenant-isolation",
    ));
    assert_eq!(entries[0]["fingerprint"], expected);

    let baselined = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--baseline")
        .arg(&baseline_path));
    assert_eq!(code(&baselined), 0, "stderr: {}", stderr(&baselined));
    let out = stdout(&baselined);
    assert!(out.contains("Violations (SAT): 1"));
    assert!(out.contains("Baselined: 1"));
    assert!(!out.contains("violates `tenant-isolation`"));
    assert!(!out.contains('×'));

    let sarif = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--baseline")
        .arg(&baseline_path)
        .arg("--format")
        .arg("sarif"));
    assert_eq!(code(&sarif), 0);
    let sarif_json: Value = serde_json::from_str(&stdout(&sarif)).unwrap();
    assert_eq!(
        sarif_json["runs"][0]["results"].as_array().unwrap().len(),
        0
    );

    let app_path = temp.path().join("app.py");
    let source = fs::read_to_string(&app_path).unwrap();
    fs::write(
        &app_path,
        format!(
            "{source}\n\
             \n\
             @app.get(\"/api/invoices/export\")\n\
             def export_invoices(\n\
             \x20   db: Session = Depends(get_db),\n\
             \x20   user: User = Depends(get_current_user),\n\
             ):\n\
             \x20   return db.execute(select(Invoice).where(Invoice.status == \"open\")).scalars().all()\n"
        ),
    )
    .unwrap();

    let with_new = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--baseline")
        .arg(&baseline_path));
    assert_eq!(code(&with_new), 1);
    let out = stdout(&with_new);
    assert!(out.contains("GET /api/invoices/export"));
    assert!(out.contains("Violations (SAT): 2"));
    assert!(out.contains("Baselined: 1"));
    assert!(out.contains("violates `tenant-isolation`"));
}

#[test]
fn json_output_is_structured_and_complete() {
    let output = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&output), 1);
    let json: Value = serde_json::from_str(&stdout(&output)).expect("valid JSON");
    assert_eq!(json["version"], json!(1));
    assert_eq!(json["tool"]["name"], "authoof");
    let summary = &json["summary"];
    assert_eq!(summary["proven_safe"], json!(0));
    assert_eq!(summary["violations"], json!(1));
    assert_eq!(summary["unmodeled"], json!(0));
    assert_eq!(summary["baselined"], json!(0));
    assert_eq!(summary["new_violations"], json!(1));
    assert_eq!(summary["total"], json!(1));
    assert_eq!(summary["coverage_percent"], json!(100.0));
    assert!(summary["duration_ms"].is_u64());

    let verdicts = json["verdicts"].as_array().unwrap();
    assert_eq!(verdicts.len(), 1);
    let verdict = &verdicts[0];
    assert_eq!(verdict["endpoint_id"], "GET /api/invoices/{invoice_id}");
    assert_eq!(verdict["method"], "GET");
    assert_eq!(verdict["path"], "/api/invoices/{invoice_id}");
    assert_eq!(verdict["handler"], "get_invoice");
    assert_eq!(verdict["file"], "app.py");
    assert_eq!(verdict["line"], json!(52));
    assert_eq!(verdict["column"], json!(1));
    assert_eq!(verdict["outcome"], "proven_violation");
    assert_eq!(verdict["rule_id"], "tenant-isolation");
    assert_eq!(verdict["baselined"], json!(false));
    assert_eq!(verdict["guards"], json!(["authenticated"]));
    assert_eq!(verdict["tables"], json!(["invoices"]));

    let counter = &verdict["counter_example"];
    assert_eq!(counter["user_authenticated"], json!(true));
    assert_eq!(counter["user_role"], "member");
    let user_org = counter["user_org_id"].as_i64().unwrap();
    let resource_org = counter["resource_org_id"].as_i64().unwrap();
    assert_ne!(user_org, resource_org);
    let counter_text = verdict["counter_example_text"].as_str().unwrap();
    assert!(counter_text.contains("user: role=member"));
    assert!(counter_text.contains("accesses invoices row with org_id="));
    assert!(
        verdict["remediation"]
            .as_str()
            .unwrap()
            .contains("Scope the query")
    );
    assert!(
        verdict["smt_trace"]
            .as_str()
            .unwrap()
            .contains("(check-sat)")
    );
    assert!(verdict["unmodeled_reason"].is_null());

    let safe = run(authoof()
        .arg("check")
        .arg(corpus_dir(SAFE_FIXTURE))
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&safe), 0);
    let safe_json: Value = serde_json::from_str(&stdout(&safe)).unwrap();
    assert_eq!(safe_json["summary"]["proven_safe"], json!(1));
    assert_eq!(safe_json["summary"]["violations"], json!(0));
    assert_eq!(safe_json["verdicts"][0]["outcome"], "proven_safe");
    assert!(safe_json["verdicts"][0]["rule_id"].is_null());
    assert!(safe_json["verdicts"][0]["counter_example"].is_null());
}

#[test]
fn sarif_output_is_valid_2_1_0() {
    let output = run(authoof()
        .arg("check")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--format")
        .arg("sarif"));
    assert_eq!(code(&output), 1);
    let json: Value = serde_json::from_str(&stdout(&output)).expect("valid SARIF JSON");
    assert_eq!(json["version"], "2.1.0");
    assert!(json["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let runs = json["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "authoof");
    let rules = driver["rules"].as_array().unwrap();
    for expected in [
        "authentication",
        "role-enforcement",
        "tenant-isolation",
        "rls-required",
        "rls-bypass",
        "rls-permissive",
        "unmodeled",
    ] {
        let rule = rules
            .iter()
            .find(|rule| rule["id"] == expected)
            .unwrap_or_else(|| panic!("missing SARIF rule {expected}"));
        assert!(rule["name"].is_string());
        assert!(rule["shortDescription"]["text"].is_string());
        assert!(rule["fullDescription"]["text"].is_string());
        assert!(rule["defaultConfiguration"]["level"].is_string());
    }

    let results = runs[0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    let result = &results[0];
    assert_eq!(result["ruleId"], "tenant-isolation");
    assert_eq!(result["level"], "error");
    let rule_index = usize::try_from(result["ruleIndex"].as_u64().unwrap()).unwrap();
    assert_eq!(rules[rule_index]["id"], "tenant-isolation");
    let message = result["message"]["text"].as_str().unwrap();
    assert!(message.contains("Counter-example:"));
    assert!(message.contains("user: role=member"));
    assert!(message.contains("Remediation:"));

    let physical = &result["locations"][0]["physicalLocation"];
    assert_eq!(physical["artifactLocation"]["uri"], "app.py");
    assert_eq!(physical["region"]["startLine"], json!(52));
    assert_eq!(physical["region"]["startColumn"], json!(1));
    let fingerprint = result["partialFingerprints"]["authoof/v1"]
        .as_str()
        .unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert_eq!(
        result["properties"]["endpoint"],
        "GET /api/invoices/{invoice_id}"
    );
    assert_eq!(result["properties"]["guards"], "authenticated");
    assert_eq!(result["properties"]["tables"], json!(["invoices"]));
}

#[test]
fn report_writes_self_contained_html_matrix() {
    let temp = tempdir().unwrap();
    let out_path = temp.path().join("artifacts/report.html");
    let output = run(authoof()
        .arg("report")
        .arg(corpus_dir(VULN_FIXTURE))
        .arg("--out")
        .arg(&out_path));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("Wrote permissions report"));
    let html = fs::read_to_string(&out_path).unwrap();
    assert!(html.len() > 2000);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.trim_end().ends_with("</html>"));
    for needle in [
        "<style>",
        "</style>",
        "<script>",
        "</script>",
        "id=\"permissions-table\"",
        "id=\"filter-search\"",
        "id=\"filter-verdict\"",
        "Proven Safe",
        "Violations",
        "Unmodeled",
        "Coverage",
        "100.0%",
        "/api/invoices/{invoice_id}",
        "<span class=\"method\">GET</span>",
        "authenticated",
        "invoices",
        "app.py:52",
        "Z3 counter-example &amp; remediation",
        "SMT-LIB2 trace",
        "<details",
    ] {
        assert!(html.contains(needle), "report missing {needle}");
    }
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("<link"));
    assert!(!html.contains("<script src"));
    assert_eq!(
        html.matches("<details").count(),
        html.matches("</details>").count()
    );
    assert!(html.matches("<details").count() >= 2);
}

#[test]
fn strict_unmodeled_dump_smt_and_dynamic_sql() {
    let temp = tempdir().unwrap();
    copy_corpus_files(temp.path(), VULN_FIXTURE);
    let app_path = temp.path().join("app.py");
    let source = fs::read_to_string(&app_path).unwrap();
    let source = source.replace("create_engine, select", "create_engine, select, text");
    let source = source.replace(
        "db.execute(select(Invoice).where(Invoice.id == invoice_id))",
        "db.execute(text(f\"SELECT * FROM invoices WHERE id = {invoice_id}\"))",
    );
    assert!(source.contains("text(f"));
    fs::write(&app_path, source).unwrap();

    let output = run(authoof().arg("check").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("could not be modeled soundly"));
    assert!(out.contains("dynamic raw SQL"));
    assert!(out.contains("Unmodeled: 1"));
    assert!(out.contains("help:"));

    let strict = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--strict-unmodeled"));
    assert_eq!(code(&strict), 1);
    assert!(stdout(&strict).contains("Unmodeled: 1"));

    let json_output = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&json_output), 0);
    let json: Value = serde_json::from_str(&stdout(&json_output)).unwrap();
    assert_eq!(json["summary"]["unmodeled"], json!(1));
    assert_eq!(json["verdicts"][0]["outcome"], "unmodeled");
    assert!(json["verdicts"][0]["rule_id"].is_null());
    assert!(
        json["verdicts"][0]["unmodeled_reason"]
            .as_str()
            .unwrap()
            .contains("dynamic raw SQL")
    );
    assert!(json["verdicts"][0]["remediation"].is_string());

    let smt_dir = temp.path().join("smt");
    let dump = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--dump-smt")
        .arg(&smt_dir)
        .arg("--timeout-ms")
        .arg("1234"));
    assert_eq!(code(&dump), 0, "stderr: {}", stderr(&dump));
    let mut scripts: Vec<_> = fs::read_dir(&smt_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "smt2")
        })
        .collect();
    scripts.sort();
    assert_ne!(scripts.len(), 0);
    for script in scripts {
        let content = fs::read_to_string(script).unwrap();
        assert!(content.contains("(check-sat)"));
        assert!(content.contains("(set-option :timeout 1234)"));
    }
}

fn write_diff_repo(dir: &Path) {
    fs::copy(
        corpus_dir(SAFE_FIXTURE).join("app.py"),
        dir.join("invoices.py"),
    )
    .unwrap();
    let billing = fs::read_to_string(corpus_dir(VULN_FIXTURE).join("app.py"))
        .unwrap()
        .replace("/api/invoices/{invoice_id}", "/api/billing/{invoice_id}");
    assert!(billing.contains("/api/billing/{invoice_id}"));
    fs::write(dir.join("billing.py"), billing).unwrap();
    fs::copy(
        corpus_dir(VULN_FIXTURE).join("schema.sql"),
        dir.join("schema.sql"),
    )
    .unwrap();
    fs::write(
        dir.join("authoof.yaml"),
        "version: 1\n\
         roles:\n\
         \x20 - member\n\
         \x20 - admin\n\
         admin_role: admin\n\
         tenant_tables:\n\
         \x20 - table: invoices\n\
         \x20   tenant_column: org_id\n\
         \x20   owner_column: owner_id\n\
         \x20   require_rls: false\n\
         route_rules:\n\
         \x20 - path: /api/invoices/*\n\
         \x20   methods: [GET]\n\
         \x20   required_roles: [member, admin]\n\
         \x20 - path: /api/billing/*\n\
         \x20   methods: [GET]\n\
         \x20   required_roles: [member, admin]\n\
         custom_invariants: []\n",
    )
    .unwrap();
    init_git_repo(dir);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "base"]);
}

#[test]
fn diff_checks_only_endpoints_affected_by_changed_files() {
    let temp = tempdir().unwrap();
    write_diff_repo(temp.path());

    let billing_path = temp.path().join("billing.py");
    let billing = fs::read_to_string(&billing_path).unwrap();
    fs::write(&billing_path, format!("{billing}\n# billing touched\n")).unwrap();
    let output = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--diff")
        .arg("HEAD")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let json: Value = serde_json::from_str(&stdout(&output)).unwrap();
    let verdicts = json["verdicts"].as_array().unwrap();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0]["path"], "/api/billing/{invoice_id}");
    assert_eq!(verdicts[0]["outcome"], "proven_violation");
    fs::write(&billing_path, billing).unwrap();

    let invoices_path = temp.path().join("invoices.py");
    let invoices = fs::read_to_string(&invoices_path).unwrap();
    fs::write(&invoices_path, format!("{invoices}\n# invoices touched\n")).unwrap();
    let output = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--diff")
        .arg("HEAD")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let json: Value = serde_json::from_str(&stdout(&output)).unwrap();
    let verdicts = json["verdicts"].as_array().unwrap();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0]["path"], "/api/invoices/{invoice_id}");
    assert_eq!(verdicts[0]["outcome"], "proven_safe");
    fs::write(&invoices_path, invoices).unwrap();

    let config_path = temp.path().join("authoof.yaml");
    let config = fs::read_to_string(&config_path).unwrap();
    fs::write(&config_path, format!("{config}\n# policy touched\n")).unwrap();
    let output = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--diff")
        .arg("HEAD")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&output), 1);
    let json: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(json["verdicts"].as_array().unwrap().len(), 2);
    assert_eq!(json["summary"]["total"], json!(2));

    let invalid_ref = run(authoof().arg("check").arg(temp.path()).arg("--diff=-bad"));
    assert_eq!(code(&invalid_ref), 2);
    assert!(stderr(&invalid_ref).contains("invalid git ref"));
}

#[test]
fn config_defaults_to_authoof_yaml_with_legacy_fallback() {
    let legacy = tempdir().unwrap();
    copy_corpus_files(legacy.path(), VULN_FIXTURE);
    assert!(legacy.path().join("authproof.yaml").exists());
    assert!(!legacy.path().join("authoof.yaml").exists());
    let fallback = run(authoof().arg("check").arg(legacy.path()));
    assert_eq!(code(&fallback), 1, "stderr: {}", stderr(&fallback));
    assert!(stdout(&fallback).contains("tenant-isolation"));

    let preferred = tempdir().unwrap();
    copy_corpus_source(preferred.path(), SAFE_FIXTURE);
    fs::copy(
        corpus_dir(SAFE_FIXTURE).join("authproof.yaml"),
        preferred.path().join("authoof.yaml"),
    )
    .unwrap();
    let chosen = run(authoof().arg("check").arg(preferred.path()));
    assert_eq!(code(&chosen), 0, "stderr: {}", stderr(&chosen));
    assert!(stdout(&chosen).contains("Proven Safe (UNSAT): 1"));
}

#[test]
fn baseline_rejects_unknown_fields() {
    let temp = tempdir().unwrap();
    copy_corpus_files(temp.path(), VULN_FIXTURE);
    let baseline_path = temp.path().join(BASELINE_FILE);
    fs::write(
        &baseline_path,
        r#"{"version":1,"fingerprints":[],"unexpected":true}"#,
    )
    .unwrap();
    let output = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--baseline")
        .arg(&baseline_path));
    assert_eq!(code(&output), 2);
    assert!(
        stderr(&output).contains("unknown field `unexpected`"),
        "stderr: {}",
        stderr(&output)
    );

    fs::write(
        &baseline_path,
        r#"{"version":1,"fingerprints":[{"fingerprint":"abc","file":"app.py","endpoint_id":"GET /x","rule_id":"tenant-isolation","extra":1}]}"#,
    )
    .unwrap();
    let nested = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--baseline")
        .arg(&baseline_path));
    assert_eq!(code(&nested), 2);
    assert!(
        stderr(&nested).contains("unknown field `extra`"),
        "stderr: {}",
        stderr(&nested)
    );
}

#[test]
fn broken_stdout_pipe_does_not_panic_or_write_stderr() {
    use std::process::Stdio;

    let mut child = authoof()
        .arg("check")
        .arg(corpus_dir(SAFE_FIXTURE))
        .arg("--format")
        .arg("json")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert_eq!(stderr(&output), "");
}
