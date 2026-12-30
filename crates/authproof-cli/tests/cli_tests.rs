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

fn write_project_file(root: &Path, relative: &str, contents: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

#[test]
fn init_drafts_cross_file_prefix_and_guards_for_multi_file_app() {
    let temp = tempdir().unwrap();
    write_project_file(temp.path(), "app/__init__.py", "");
    write_project_file(temp.path(), "app/routers/__init__.py", "");
    write_project_file(
        temp.path(),
        "app/deps.py",
        "\
from fastapi import Depends


def require_member(user: dict = Depends(lambda: None)):
    if user[\"role\"] != \"member\":
        raise PermissionError(\"member required\")
    return user
",
    );
    write_project_file(
        temp.path(),
        "app/routers/invoices.py",
        "\
from fastapi import APIRouter, Depends
from app.deps import require_member

router = APIRouter(prefix=\"/invoices\", dependencies=[Depends(require_member)])


@router.get(\"/{invoice_id}\")
def get_invoice(invoice_id: int):
    return {\"id\": invoice_id}
",
    );
    write_project_file(
        temp.path(),
        "app/main.py",
        "\
from fastapi import FastAPI
from app.routers.invoices import router as invoices_router

app = FastAPI()
app.include_router(invoices_router, prefix=\"/api\")
",
    );

    let output = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("GET /api/invoices/{invoice_id} [guards: role: member]"),
        "init must resolve cross-file prefixes and guards: {out}"
    );
    assert!(
        !out.contains("placeholder"),
        "discovered roles must not use a placeholder: {out}"
    );

    let draft = fs::read_to_string(temp.path().join("authoof.yaml")).unwrap();
    let policy = PolicySpec::from_str(&draft).expect("draft must validate");
    assert_eq!(policy.roles, vec!["member"]);
    let rule = policy
        .route_rules
        .iter()
        .find(|rule| rule.path == "/api/invoices/*")
        .expect("draft must include resolved route rule");
    assert_eq!(rule.methods, [authproof_ir::HttpMethod::Get]);
    assert_eq!(rule.required_roles, vec!["member"]);

    let checked = run(authoof().arg("check").arg(temp.path()));
    assert_eq!(code(&checked), 0, "stderr: {}", stderr(&checked));
}

#[test]
fn check_explains_cross_file_diagnostics_without_raw_unknown_or_ansi() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    write_project_file(root, "app/__init__.py", "");
    write_project_file(root, "app/routers/__init__.py", "");
    write_project_file(
        root,
        "authoof.yaml",
        "\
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
  - path: /api/*
    methods: [GET]
    required_roles: [member, admin]
",
    );
    write_project_file(
        root,
        "schema.sql",
        "\
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL
);
",
    );
    write_project_file(
        root,
        "app/models.py",
        "\
from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    __tablename__ = \"users\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    role = Column(String, nullable=False)


class Invoice(Base):
    __tablename__ = \"invoices\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
",
    );
    write_project_file(
        root,
        "app/deps.py",
        "\
from fastapi import Header, HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.models import User

engine = create_engine(\"postgresql+psycopg://app_user:secret@localhost/app\")
SessionLocal = sessionmaker(bind=engine, autoflush=False)
TOKENS = {
    \"member-token\": User(id=1, org_id=10, role=\"member\"),
    \"admin-token\": User(id=2, org_id=10, role=\"admin\"),
}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(authorization: str = Header(...)) -> User:
    user = TOKENS.get(authorization.removeprefix(\"Bearer \"))
    if user is None:
        raise HTTPException(status_code=401, detail=\"Invalid token\")
    return user
",
    );
    write_project_file(
        root,
        "app/routers/invoices.py",
        "\
from fastapi import APIRouter, Depends
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.deps import get_current_user, get_db
from app.models import Invoice, User

router = APIRouter(prefix=\"/invoices\")


@router.get(\"/{invoice_id}\")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice).where(Invoice.id == invoice_id)).all()


@router.get(\"/export\")
def export_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    statement = f\"SELECT * FROM invoices WHERE org_id = {user.org_id}\"
    return db.execute(text(statement)).all()
",
    );
    write_project_file(
        root,
        "app/main.py",
        "\
from fastapi import Depends, FastAPI

from app.deps import get_current_user
from app.routers.invoices import router as invoices_router

app = FastAPI()
app.include_router(
    invoices_router,
    prefix=\"/api\",
    dependencies=[Depends(get_current_user)],
)
",
    );

    let output = run(authoof().arg("check").arg(root));
    assert_eq!(code(&output), 1, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("GET /api/invoices/{invoice_id} violates `tenant-isolation`"),
        "resolved route id must appear in diagnostics: {out}"
    );
    assert!(
        out.contains("app/routers/invoices.py"),
        "diagnostic source span must point at the router file: {out}"
    );
    assert!(
        out.contains("GET /api/invoices/export could not be modeled soundly"),
        "dynamic endpoint must be reported with its resolved route: {out}"
    );
    assert!(
        out.contains("raw dynamic SQL with an unresolved table reference"),
        "dynamic SQL diagnostic must not expose a placeholder table: {out}"
    );
    assert!(
        !out.contains("access to `unknown`"),
        "human output must not render raw `unknown` placeholders: {out}"
    );
    assert!(
        !out.contains("\u{1b}["),
        "human output must not depend on ANSI color: {out}"
    );
    assert!(
        out.lines()
            .last()
            .unwrap_or_default()
            .contains("Proven Safe (UNSAT): 0 | Violations (SAT): 1 | Unmodeled: 1"),
        "linear summary line must remain present: {out}"
    );
}

#[test]
fn init_does_not_fabricate_member_role_without_discovered_roles() {
    let temp = tempdir().unwrap();
    write_project_file(
        temp.path(),
        "app.py",
        "\
from fastapi import Depends, FastAPI

app = FastAPI()


def get_current_user():
    return {}


@app.get(\"/health\")
def health(user: dict = Depends(get_current_user)):
    return {\"ok\": True}
",
    );

    let output = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("No role names discovered") && out.contains("authenticated"),
        "init must disclose the placeholder role: {out}"
    );

    let draft = fs::read_to_string(temp.path().join("authoof.yaml")).unwrap();
    let policy = PolicySpec::from_str(&draft).expect("draft must validate");
    assert_eq!(policy.roles, vec!["authenticated"]);
    assert!(
        !draft.contains("member"),
        "draft must not fabricate a member role: {draft}"
    );
    let rule = &policy.route_rules[0];
    assert_eq!(rule.path, "/health");
    assert_eq!(rule.required_roles, vec!["authenticated"]);

    let checked = run(authoof().arg("check").arg(temp.path()));
    assert_eq!(code(&checked), 0, "stderr: {}", stderr(&checked));
}

#[test]
fn init_skips_unmodeled_routes_and_reports_dynamic_mounting() {
    let temp = tempdir().unwrap();
    write_project_file(
        temp.path(),
        "app.py",
        "\
from fastapi import APIRouter, FastAPI

app = FastAPI()
router = APIRouter(prefix=\"/invoices\")


@router.get(\"/{invoice_id}\")
def get_invoice(invoice_id: int):
    return {\"id\": invoice_id}


def active_router():
    return router


app.include_router(active_router())
",
    );

    let output = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("include_router target is not a simple identifier"),
        "init must report unresolved router mounting: {out}"
    );
    assert!(
        out.contains("could not be fully modeled") && out.contains("GET /invoices/{invoice_id}"),
        "init must report skipped unmodeled routes: {out}"
    );

    let draft = fs::read_to_string(temp.path().join("authoof.yaml")).unwrap();
    let policy = PolicySpec::from_str(&draft).expect("draft must validate");
    assert!(
        policy.route_rules.is_empty(),
        "unmodeled routes must not be drafted as authoritative rules: {draft}"
    );
    assert!(
        draft.contains("# Skipped GET /invoices/{invoice_id}"),
        "draft must record the skipped route and reason: {draft}"
    );
    assert!(
        draft.contains("include_router target is not a simple identifier"),
        "draft must preserve the unmodeled reason: {draft}"
    );
}

#[test]
fn check_flags_imperative_and_websocket_routes_as_unmodeled() {
    let temp = tempdir().unwrap();
    write_project_file(
        temp.path(),
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()


def list_all():
    return {}


app.add_api_route(\"/api/all\", list_all, methods=[\"GET\"])


@app.websocket(\"/ws/tenant\")
async def tenant_ws(websocket):
    return None
",
    );
    write_project_file(
        temp.path(),
        "authoof.yaml",
        "version: 1\n\
         roles:\n\
         \x20 - admin\n\
         admin_role: admin\n\
         tenant_tables: []\n\
         route_rules: []\n",
    );

    let output = run(authoof().arg("check").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("Unmodeled: 2"),
        "imperative and websocket routes must not be silently ignored: {out}"
    );
    assert!(
        out.contains("GET /api/all"),
        "missing imperative route: {out}"
    );
    assert!(
        out.contains("ANY /ws/tenant"),
        "missing websocket route: {out}"
    );
    assert!(
        out.contains("add_api_route"),
        "missing imperative reason: {out}"
    );
    assert!(out.contains("websocket"), "missing websocket reason: {out}");

    let strict = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--strict-unmodeled"));
    assert_eq!(code(&strict), 1);

    let json_output = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&json_output), 0);
    let json: Value = serde_json::from_str(&stdout(&json_output)).unwrap();
    assert_eq!(json["summary"]["unmodeled"], json!(2));
    let verdicts = json["verdicts"].as_array().unwrap();
    assert_eq!(verdicts.len(), 2);
    assert!(
        verdicts
            .iter()
            .all(|verdict| verdict["outcome"] == "unmodeled")
    );
}

#[test]
fn init_skips_imperative_and_websocket_routes() {
    let temp = tempdir().unwrap();
    write_project_file(
        temp.path(),
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()


def list_all():
    return {}


app.add_api_route(\"/api/all\", list_all, methods=[\"GET\"])


@app.websocket(\"/ws/tenant\")
async def tenant_ws(websocket):
    return None
",
    );
    let output = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("could not be fully modeled"),
        "init must report unmodeled routes: {out}"
    );
    let draft = fs::read_to_string(temp.path().join("authoof.yaml")).unwrap();
    let policy = PolicySpec::from_str(&draft).expect("draft must validate");
    assert!(
        policy.route_rules.is_empty(),
        "unmodeled routes must not be drafted as authoritative rules: {draft}"
    );
    assert!(draft.contains("# Skipped GET /api/all"), "{draft}");
    assert!(draft.contains("# Skipped ANY /ws/tenant"), "{draft}");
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
    assert!(
        stdout(&baseline).contains("--baseline"),
        "baseline output must show how to use the written baseline"
    );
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
        "<label for=\"filter-search\">Filter</label>",
        "<label for=\"filter-verdict\">Verdict</label>",
        "id=\"filter-count\"",
        "aria-live=\"polite\"",
        "role=\"status\"",
        "<th scope=\"row\">",
        "scope=\"col\"",
        ":focus-visible",
        "prefers-reduced-motion",
        "<caption class=\"visually-hidden\">",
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
fn diff_verifies_all_endpoints_when_unscoped_source_changes() {
    let temp = tempdir().unwrap();
    write_diff_repo(temp.path());

    fs::write(temp.path().join("README.md"), "# docs only\n").unwrap();
    let docs = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--diff")
        .arg("HEAD")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&docs), 0, "stderr: {}", stderr(&docs));
    let json: Value = serde_json::from_str(&stdout(&docs)).unwrap();
    assert_eq!(json["summary"]["total"], json!(0));

    fs::remove_file(temp.path().join("README.md")).unwrap();
    fs::write(temp.path().join("shared_models.py"), "VALUE = 1\n").unwrap();
    let python_change = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--diff")
        .arg("HEAD")
        .arg("--format")
        .arg("json"));
    assert_eq!(
        code(&python_change),
        1,
        "stderr: {}",
        stderr(&python_change)
    );
    let json: Value = serde_json::from_str(&stdout(&python_change)).unwrap();
    assert_eq!(json["summary"]["total"], json!(2));
    assert!(json["verdicts"].as_array().unwrap().iter().any(|verdict| {
        verdict["path"] == "/api/invoices/{invoice_id}" && verdict["outcome"] == "proven_safe"
    }));

    fs::remove_file(temp.path().join("shared_models.py")).unwrap();
    fs::create_dir_all(temp.path().join("migrations")).unwrap();
    fs::write(
        temp.path().join("migrations/002_followup.sql"),
        "CREATE INDEX idx_invoices_org_id ON invoices (org_id);\n",
    )
    .unwrap();
    let sql_change = run(authoof()
        .arg("check")
        .arg(temp.path())
        .arg("--diff")
        .arg("HEAD")
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&sql_change), 1, "stderr: {}", stderr(&sql_change));
    let json: Value = serde_json::from_str(&stdout(&sql_change)).unwrap();
    assert_eq!(json["summary"]["total"], json!(2));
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

#[test]
fn init_hints_detected_rls_gucs_without_trusting_them() {
    let temp = tempdir().unwrap();
    copy_corpus_source(temp.path(), "safe_07_postgres_rls_enforced");

    let output = run(authoof().arg("init").arg(temp.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("RLS policies reference session GUC(s): app.org_id"),
        "init must surface detected RLS GUCs: {out}"
    );
    assert!(
        out.contains("trusted_session_gucs"),
        "init must name the policy field that resolves the GUC: {out}"
    );

    let draft = fs::read_to_string(temp.path().join("authoof.yaml")).unwrap();
    assert!(draft.contains("# RLS policies reference session GUC(s): app.org_id"));
    assert!(draft.contains("# trusted_session_gucs:"));
    assert!(draft.contains("#   - 'app.org_id'"));
    assert!(
        !draft.contains("\ntrusted_session_gucs:"),
        "init must not auto-trust detected RLS GUCs: {draft}"
    );
    let policy = PolicySpec::from_str(&draft).expect("draft must validate");
    assert!(
        policy.trusted_session_gucs.is_empty(),
        "draft must leave trusted_session_gucs empty for explicit user opt-in"
    );
}

#[test]
fn empty_workspace_warns_and_bad_configs_have_actionable_help() {
    let empty = tempdir().unwrap();
    fs::write(
        empty.path().join("authoof.yaml"),
        "version: 1\nroles: [member, admin]\nadmin_role: admin\n",
    )
    .unwrap();
    let output = run(authoof().arg("check").arg(empty.path()));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let warning = stderr(&output);
    assert!(
        warning.contains("no FastAPI endpoints were discovered")
            && warning.contains("authoof init"),
        "empty workspace must not look like a silent clean pass: {warning}"
    );
    assert!(stdout(&output).contains("Proven Safe (UNSAT): 0"));
    let json = run(authoof()
        .arg("check")
        .arg(empty.path())
        .arg("--format")
        .arg("json"));
    assert_eq!(code(&json), 0);
    assert!(stderr(&json).contains("no FastAPI endpoints were discovered"));
    let parsed: Value = serde_json::from_str(&stdout(&json)).unwrap();
    assert_eq!(parsed["summary"]["total"], json!(0));

    let bad = tempdir().unwrap();
    copy_corpus_source(bad.path(), SAFE_FIXTURE);
    fs::write(bad.path().join("authoof.yaml"), "version: [not-valid\n").unwrap();
    let invalid = run(authoof().arg("check").arg(bad.path()));
    assert_eq!(code(&invalid), 2);
    let message = stderr(&invalid);
    assert!(
        message.contains("invalid configuration"),
        "stderr: {message}"
    );
    assert!(
        message.contains("Fix the YAML syntax") && message.contains("authoof init"),
        "invalid config help must be actionable: {message}"
    );

    let missing = run(authoof()
        .arg("check")
        .arg(corpus_dir(SAFE_FIXTURE))
        .env("PATH", ""));
    assert_eq!(code(&missing), 2);
    let missing_message = stderr(&missing);
    assert!(
        missing_message.contains("z3")
            && missing_message.contains("Install")
            && missing_message.contains("help:"),
        "missing solver must explain installation: {missing_message}"
    );
}
