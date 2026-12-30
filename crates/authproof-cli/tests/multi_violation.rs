//! Regression tests for reporting every violated rule on an endpoint (COR-09).

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::path::Path;

use serde_json::Value;
use tempfile::tempdir;

use common::{authoof, code, run, stderr, stdout};

const POLICY: &str = "\
version: 1
roles:
  - member
  - admin
admin_role: admin
tenant_tables:
  - table: invoices
    tenant_column: org_id
    owner_column: owner_id
    require_rls: false
route_rules:
  - path: /api/invoices/*
    methods: [GET]
    required_roles: [member, admin]
";

const APP: &str = "\
from fastapi import Depends, FastAPI
from sqlalchemy import Column, Integer, String, create_engine, select
from sqlalchemy.orm import Session, declarative_base, sessionmaker

Base = declarative_base()
engine = create_engine(\"postgresql+psycopg://app_user:secret@localhost/app\")
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Invoice(Base):
    __tablename__ = \"invoices\"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
    status = Column(String, nullable=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


app = FastAPI()


@app.get(\"/api/invoices/{invoice_id}\")
def get_invoice(invoice_id: int, db: Session = Depends(get_db)):
    invoice = db.execute(select(Invoice).where(Invoice.id == invoice_id)).scalar_one_or_none()
    if invoice is None:
        raise ValueError(\"missing\")
    return invoice
";

const SCHEMA: &str = "\
CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    status TEXT NOT NULL
);
";

fn project() -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("app.py"), APP).unwrap();
    fs::write(dir.path().join("schema.sql"), SCHEMA).unwrap();
    fs::write(dir.path().join("authoof.yaml"), POLICY).unwrap();
    dir
}

fn check(root: &Path, extra: &[&str]) -> std::process::Output {
    let mut command = authoof();
    command.arg("check").arg(root);
    for arg in extra {
        command.arg(arg);
    }
    run(&mut command)
}

#[test]
fn json_reports_every_violated_rule() {
    let dir = project();
    let output = check(dir.path(), &["--format", "json"]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).unwrap();
    let verdicts = report["verdicts"].as_array().unwrap();
    assert_eq!(verdicts.len(), 1);
    let verdict = &verdicts[0];
    assert_eq!(verdict["outcome"], "proven_violation");
    assert_eq!(verdict["rule_id"], "authentication");
    let additional = verdict["additional_violations"].as_array().unwrap();
    let rules: Vec<&str> = additional
        .iter()
        .map(|violation| violation["rule_id"].as_str().unwrap())
        .collect();
    assert!(
        rules.contains(&"tenant-isolation"),
        "tenant-isolation must not be masked by authentication: {rules:?}"
    );
    for violation in additional {
        assert!(violation["summary"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(violation["counter_example"].is_object());
        assert!(
            violation["counter_example_text"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(
            violation["remediation"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(
            violation["smt_trace"]
                .as_str()
                .is_some_and(|s| s.contains("(check-sat)"))
        );
    }
}

#[test]
fn human_and_sarif_emit_each_violated_rule() {
    let dir = project();
    let human = check(dir.path(), &[]);
    assert_eq!(code(&human), 1, "stderr: {}", stderr(&human));
    let human = stdout(&human);
    assert!(human.contains("violates `authentication`"), "{human}");
    assert!(human.contains("violates `tenant-isolation`"), "{human}");

    let sarif = check(dir.path(), &["--format", "sarif"]);
    assert_eq!(code(&sarif), 1, "stderr: {}", stderr(&sarif));
    let document: Value = serde_json::from_str(&stdout(&sarif)).unwrap();
    let results = document["runs"][0]["results"].as_array().unwrap();
    let rule_ids: Vec<&str> = results
        .iter()
        .map(|result| result["ruleId"].as_str().unwrap())
        .collect();
    assert!(rule_ids.contains(&"authentication"), "{rule_ids:?}");
    assert!(rule_ids.contains(&"tenant-isolation"), "{rule_ids:?}");
    let fingerprints: Vec<&str> = results
        .iter()
        .map(|result| {
            result["partialFingerprints"]["authoof/v1"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(
        fingerprints.len(),
        fingerprints
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        "each violation must have a distinct fingerprint: {fingerprints:?}"
    );
}

#[test]
fn baseline_suppresses_only_when_every_violation_is_recorded() {
    let dir = project();
    let baseline = run(authoof().arg("baseline").arg(dir.path()));
    assert_eq!(code(&baseline), 0, "stderr: {}", stderr(&baseline));
    let recorded: Value = serde_json::from_str(
        &fs::read_to_string(dir.path().join(".authoof-baseline.json")).unwrap(),
    )
    .unwrap();
    let rules: Vec<&str> = recorded["fingerprints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"authentication"), "{rules:?}");
    assert!(rules.contains(&"tenant-isolation"), "{rules:?}");

    let baseline_path = dir.path().join(".authoof-baseline.json");
    let baseline_arg = baseline_path.to_str().unwrap();
    let suppressed = check(dir.path(), &["--baseline", baseline_arg]);
    assert_eq!(code(&suppressed), 0, "stderr: {}", stderr(&suppressed));

    let mut partial = recorded.clone();
    partial["fingerprints"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["rule_id"] == "authentication");
    fs::write(
        dir.path().join(".authoof-baseline.json"),
        serde_json::to_string_pretty(&partial).unwrap(),
    )
    .unwrap();
    let output = check(
        dir.path(),
        &["--format", "json", "--baseline", baseline_arg],
    );
    assert_eq!(code(&output), 1, "a new unbaselined violation must fail");
    let report: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["verdicts"][0]["baselined"], false);
    assert_eq!(report["summary"]["new_violations"], 1);
}

#[test]
fn emitted_tests_cover_every_violated_rule() {
    let dir = project();
    let tests = dir.path().join("generated");
    let output = check(dir.path(), &["--emit-tests", tests.to_str().unwrap()]);
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let generated = fs::read_to_string(tests.join("test_authoof_regressions.py")).unwrap();
    assert!(generated.contains("authentication"), "{generated}");
    assert!(generated.contains("tenant-isolation"), "{generated}");
    assert!(generated.contains("def test_"), "{generated}");
}

#[test]
fn duplicate_same_rule_checks_produce_one_sarif_result_and_json_violation() {
    let dir = project();
    let app_path = dir.path().join("app.py");
    let app = fs::read_to_string(&app_path).unwrap();
    let needle = "    return invoice\n";
    assert!(app.contains(needle));
    let duplicated = app.replace(
        needle,
        "    other = db.execute(select(Invoice).where(Invoice.id == invoice_id)).scalar_one_or_none()\n    return invoice\n",
    );
    fs::write(&app_path, duplicated).unwrap();

    let json_output = check(dir.path(), &["--format", "json"]);
    assert_eq!(code(&json_output), 1, "stderr: {}", stderr(&json_output));
    let report: Value = serde_json::from_str(&stdout(&json_output)).unwrap();
    let verdict = &report["verdicts"][0];
    let mut rules: Vec<&str> = vec![verdict["rule_id"].as_str().unwrap()];
    rules.extend(
        verdict["additional_violations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|violation| violation["rule_id"].as_str().unwrap()),
    );
    let unique_rules: std::collections::HashSet<_> = rules.iter().copied().collect();
    assert_eq!(
        rules.len(),
        unique_rules.len(),
        "duplicate same-rule findings leaked into JSON: {rules:?}"
    );
    assert!(unique_rules.contains("tenant-isolation"), "{rules:?}");

    let sarif_output = check(dir.path(), &["--format", "sarif"]);
    assert_eq!(code(&sarif_output), 1, "stderr: {}", stderr(&sarif_output));
    let sarif: Value = serde_json::from_str(&stdout(&sarif_output)).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let fingerprints: Vec<&str> = results
        .iter()
        .map(|result| {
            result["partialFingerprints"]["authoof/v1"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(
        fingerprints.len(),
        fingerprints
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        "SARIF fingerprints must be unique: {fingerprints:?}"
    );
    let rule_ids: Vec<&str> = results
        .iter()
        .map(|result| result["ruleId"].as_str().unwrap())
        .collect();
    assert_eq!(
        rule_ids
            .iter()
            .filter(|rule| **rule == "tenant-isolation")
            .count(),
        1,
        "tenant-isolation must appear once: {rule_ids:?}"
    );
}
