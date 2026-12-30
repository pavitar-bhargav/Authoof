//! End-to-end regression tests for the pre-launch adversarial audit findings.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;

use authproof_ir::{PolicySpec, SessionGucValue, VerificationOutcome, WorkspaceIr};
use authproof_parse::parse_workspace;
use authproof_smt::verify_workspace;

const BASE_POLICY: &str = "\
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
  - table: secrets
    tenant_column: org_id
    require_rls: false
  - table: notes
    tenant_column: org_id
    owner_column: owner_id
    require_rls: true
route_rules:
  - path: /api/*
    methods: [GET]
    required_roles: [member, admin]
";

const COMMON_IMPORTS: &str = "\
from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy import Column, Integer, String, create_engine, select, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker
";

const COMMON_DECLARATIONS: &str = "\
Base = declarative_base()
engine = create_engine(\"postgresql+psycopg://app_user:secret@localhost/app\")
SessionLocal = sessionmaker(bind=engine, autoflush=False)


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
    status = Column(String, nullable=False)


class Secret(Base):
    __tablename__ = \"secrets\"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    invoice_id = Column(Integer, nullable=False)
    secret = Column(String, nullable=False)


class Note(Base):
    __tablename__ = \"notes\"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, nullable=False)
    owner_id = Column(Integer, nullable=False)
    body = Column(String, nullable=False)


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


app = FastAPI()

";

const BASE_SCHEMA: &str = "\
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE secrets (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    invoice_id INTEGER NOT NULL,
    secret TEXT NOT NULL
);

CREATE TABLE notes (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    body TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_tenant_isolation ON notes
    USING (org_id = current_setting('app.tenant_id')::int)
    WITH CHECK (org_id = current_setting('app.tenant_id')::int);
";

fn app_source(extra_imports: &str, route: &str) -> String {
    format!("{COMMON_IMPORTS}{extra_imports}{COMMON_DECLARATIONS}{route}")
}

fn verify(app: &str, schema: &str, policy_yaml: &str) -> (WorkspaceIr, VerificationOutcome) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), app).unwrap();
    fs::write(dir.path().join("schema.sql"), schema).unwrap();
    let policy = PolicySpec::from_str(policy_yaml).unwrap();
    let workspace = parse_workspace(dir.path(), &policy).unwrap();
    let report = verify_workspace(&workspace, &policy).unwrap();
    assert_eq!(report.verdicts.len(), 1, "expected exactly one endpoint");
    let outcome = report.verdicts.into_iter().next().unwrap().outcome;
    (workspace, outcome)
}

fn assert_unmodeled_contains(outcome: &VerificationOutcome, needle: &str) {
    match outcome {
        VerificationOutcome::Unmodeled { reason } => assert!(
            reason.contains(needle),
            "expected unmodeled reason to contain {needle:?}, got {reason:?}"
        ),
        other => panic!("expected Unmodeled containing {needle:?}, got {other:?}"),
    }
}

fn assert_violation(outcome: &VerificationOutcome, rule_id: &str) {
    match outcome {
        VerificationOutcome::ProvenViolation {
            rule_id: actual, ..
        } => assert_eq!(actual, rule_id),
        other => panic!("expected ProvenViolation({rule_id}), got {other:?}"),
    }
}

fn assert_not_proven_safe(outcome: &VerificationOutcome) {
    assert!(
        !matches!(outcome, VerificationOutcome::ProvenSafe),
        "audit regression must never be proven safe, got {outcome:?}"
    );
}

#[test]
fn unresolved_call_is_unmodeled() {
    let app = app_source(
        "from services import list_invoices\n",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return list_invoices(db)
",
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(&outcome, "unresolved call to `list_invoices`");
}

#[test]
fn sqlmodel_session_exec_is_modeled_as_query() {
    let app = app_source(
        "from sqlmodel import Session, select\n",
        "\
@app.get(\"/api/invoices/{invoice_id}\")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.exec(select(Invoice).where(Invoice.id == invoice_id)).first()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_violation(&outcome, "tenant-isolation");
    let accesses = &workspace.endpoints[0].accesses;
    assert_eq!(accesses.len(), 1);
    assert_eq!(accesses[0].table, "invoices");
}

#[test]
fn unknown_session_method_is_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices/{invoice_id}\")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.custom_query(Invoice, invoice_id)
",
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "unresolved database session method `custom_query`",
    );
}

#[test]
fn unknown_method_calls_are_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    raw = text(\"SELECT 1\")
    user.custom_method()
    raw.custom_method()
    external.custom_method()
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "unresolved method call `custom_method` cannot be modeled soundly",
    );
    assert!(
        workspace.endpoints[0].unmodeled_notes.len() >= 3,
        "each unknown receiver method must be recorded: {:?}",
        workspace.endpoints[0].unmodeled_notes
    );
}

#[test]
fn unrecognized_query_method_is_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = select(Invoice).custom_modifier()
    return db.execute(query.where(Invoice.org_id == user.org_id)).all()
",
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "unrecognized query method `custom_modifier` cannot be modeled soundly",
    );
}

#[test]
fn query_join_and_with_entities_record_joined_table() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices/{invoice_id}\")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = (
        select(Invoice)
        .join(Secret, Invoice.id == Secret.invoice_id)
        .with_entities(Secret.secret)
        .where(Invoice.org_id == user.org_id)
    )
    return db.execute(query).all()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_violation(&outcome, "tenant-isolation");
    let endpoint = &workspace.endpoints[0];
    assert!(
        endpoint
            .accesses
            .iter()
            .any(|access| access.table == "secrets"),
        "joined secrets table must be recorded as a data access: {:?}",
        endpoint.accesses
    );
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("join")),
        "query shaping must be recorded in notes: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn branch_with_unfiltered_path_cannot_be_proven_safe() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = select(Invoice)
    if user.role == \"admin\":
        pass
    else:
        query = query.filter(Invoice.org_id == user.org_id)
    return db.execute(query).all()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_violation(&outcome, "tenant-isolation");
    assert!(
        workspace.endpoints[0]
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("assigned differently across branches")),
        "branch merge must be recorded in notes: {:?}",
        workspace.endpoints[0].unmodeled_notes
    );
}

#[test]
fn dangerous_session_settings_are_unmodeled() {
    let statements = [
        "SET ROLE service_role",
        "SET LOCAL ROLE service_role",
        "SET SESSION AUTHORIZATION service_role",
        "SET row_security = off",
        "SET LOCAL row_security TO off",
        "SELECT set_config('role', 'service_role', false)",
        "SELECT set_config('row_security', 'off', false)",
        "SET LOCAL app.tenant_id = '1'; SET ROLE service_role",
        "SET search_path = evil",
    ];
    for statement in statements {
        let app = app_source(
            "",
            &format!(
                "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(text({statement:?}))
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
"
            ),
        );
        let (_, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
        assert_not_proven_safe(&outcome);
        assert!(
            matches!(outcome, VerificationOutcome::Unmodeled { .. }),
            "statement {statement:?} must be Unmodeled, got {outcome:?}"
        );
    }
}

#[test]
fn trusted_set_config_binding_proves_safe() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(user.org_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert!(
        matches!(outcome, VerificationOutcome::ProvenSafe),
        "expected ProvenSafe, got {outcome:?}"
    );
    assert_eq!(
        workspace.endpoints[0].session_gucs,
        vec![authproof_ir::SessionGucBinding {
            name: "app.tenant_id".to_owned(),
            value: SessionGucValue::UserField("org_id".to_owned()),
        }]
    );
}

#[test]
fn trusted_set_local_binding_proves_safe() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SET LOCAL app.tenant_id = :tenant_id\"),
        {\"tenant_id\": str(user.org_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert!(
        matches!(outcome, VerificationOutcome::ProvenSafe),
        "expected ProvenSafe, got {outcome:?}"
    );
    assert_eq!(
        workspace.endpoints[0].session_gucs[0].value,
        SessionGucValue::UserField("org_id".to_owned())
    );
}

#[test]
fn request_controlled_guc_binding_is_a_violation() {
    let cases = [
        (
            "\
@app.get(\"/api/notes/{tenant_id}/{note_id}\")
def get_note(
    tenant_id: int,
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(tenant_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
            SessionGucValue::PathParam("tenant_id".to_owned()),
        ),
        (
            "\
@app.get(\"/api/notes/{tenant_id}/{note_id}\")
def get_note(
    tenant_id: int,
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SET LOCAL app.tenant_id = :tenant_id\"),
        {\"tenant_id\": str(tenant_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
            SessionGucValue::PathParam("tenant_id".to_owned()),
        ),
        (
            "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    tenant_id: int,
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(tenant_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
            SessionGucValue::Untrusted,
        ),
        (
            "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    tenant_id: int,
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SET LOCAL app.tenant_id = :tenant_id\"),
        {\"tenant_id\": str(tenant_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
            SessionGucValue::Untrusted,
        ),
    ];
    for (route, expected_guc) in cases {
        let app = app_source("", route);
        let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
        assert_not_proven_safe(&outcome);
        assert_violation(&outcome, "tenant-isolation");
        assert_eq!(workspace.endpoints[0].session_gucs[0].value, expected_guc);
    }
}

#[test]
fn unbound_rls_guc_is_unmodeled_unless_trusted() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "RLS policy on `notes` references session GUC `app.tenant_id` that is not bound",
    );

    let trusted_policy = format!("{BASE_POLICY}trusted_session_gucs:\n  - app.tenant_id\n");
    let (_, trusted_outcome) = verify(&app, BASE_SCHEMA, &trusted_policy);
    assert!(
        matches!(trusted_outcome, VerificationOutcome::ProvenSafe),
        "trusted_session_gucs should allow the policy to be modeled, got {trusted_outcome:?}"
    );
}

#[test]
fn custom_invariant_false_is_a_violation() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let policy = format!(
        "{BASE_POLICY}\
custom_invariants:
  - id: always_false
    description: Regression invariant that must never pass
    expression: \"false\"
"
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, &policy);
    assert_not_proven_safe(&outcome);
    assert_violation(&outcome, "always_false");
}

#[test]
fn custom_invariant_true_is_satisfied() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let policy = format!(
        "{BASE_POLICY}\
custom_invariants:
  - id: always_true
    description: Trivially satisfied regression invariant
    expression: \"true\"
"
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, &policy);
    assert!(
        matches!(outcome, VerificationOutcome::ProvenSafe),
        "expected ProvenSafe, got {outcome:?}"
    );
}

#[test]
fn unsupported_custom_invariant_is_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let policy = format!(
        "{BASE_POLICY}\
custom_invariants:
  - id: unsupported
    description: Expression outside the literal pass/fail subset
    expression: \"user_org_id == resource_org_id\"
"
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, &policy);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "custom_invariant 'unsupported' expression is not yet supported by the SMT compiler",
    );
}

#[test]
fn security_definer_function_reference_is_unmodeled() {
    let schema = format!(
        "{BASE_SCHEMA}\
CREATE FUNCTION public.bypass_tenant() RETURNS integer
LANGUAGE sql
SECURITY DEFINER
AS $$ SELECT 1 $$;
"
    );
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _ = func.bypass_tenant()
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let (workspace, outcome) = verify(&app, &schema, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_eq!(workspace.security_definer_functions, vec!["bypass_tenant"]);
    assert!(
        workspace.endpoints[0]
            .referenced_functions
            .iter()
            .any(|name| name == "bypass_tenant"),
        "referenced functions must include bypass_tenant: {:?}",
        workspace.endpoints[0].referenced_functions
    );
    assert_unmodeled_contains(
        &outcome,
        "references SECURITY DEFINER function 'bypass_tenant' which may bypass RLS",
    );
}

#[test]
fn api_route_without_methods_is_modeled_as_get_and_checks_tenant_isolation() {
    let app = app_source(
        "",
        "\
@app.api_route(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice)).all()
",
    );
    let (workspace, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_eq!(workspace.endpoints[0].id, "GET /api/invoices");
    assert_violation(&outcome, "tenant-isolation");
}

#[test]
fn dynamic_route_path_is_unmodeled_not_proven_safe() {
    let app = app_source(
        "",
        "\
ROUTE_PATH = \"/api/dynamic\"

@app.get(ROUTE_PATH)
def get_dynamic(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let (_, outcome) = verify(&app, BASE_SCHEMA, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(&outcome, "route path is not a string literal");
}

#[test]
fn cross_file_router_resolves_prefix_and_guard() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("routers.py"),
        "\
from fastapi import APIRouter

router = APIRouter(prefix=\"/invoices\")

@router.get(\"/{invoice_id}\")
def get_invoice(invoice_id: int):
    return {}
",
    )
    .unwrap();
    let app = app_source(
        "from routers import router as invoice_router\n",
        "\
app.include_router(
    invoice_router,
    prefix=\"/api\",
    dependencies=[Depends(get_current_user)],
)
",
    );
    fs::write(dir.path().join("app.py"), app).unwrap();
    fs::write(dir.path().join("schema.sql"), BASE_SCHEMA).unwrap();
    let policy = PolicySpec::from_str(BASE_POLICY).unwrap();
    let workspace = parse_workspace(dir.path(), &policy).unwrap();
    assert_eq!(workspace.endpoints.len(), 1);
    assert_eq!(workspace.endpoints[0].id, "GET /api/invoices/{invoice_id}");
    assert_eq!(workspace.endpoints[0].unmodeled_notes.len(), 0);
    let report = verify_workspace(&workspace, &policy).unwrap();
    assert_eq!(report.verdicts.len(), 1);
    assert_eq!(
        report.verdicts[0].endpoint_id,
        "GET /api/invoices/{invoice_id}"
    );
    let outcome = report.verdicts[0].outcome.clone();
    assert!(
        matches!(outcome, VerificationOutcome::ProvenSafe),
        "cross-file router with auth dependency and no data access should be proven safe, got {outcome:?}"
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "inline multi-file fixture")]
fn cross_file_database_endpoints_flow_through_full_z3_verification() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("routers")).unwrap();
    fs::write(dir.path().join("routers/__init__.py"), "").unwrap();
    fs::write(
        dir.path().join("models.py"),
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
    status = Column(String, nullable=False)
",
    )
    .unwrap();
    fs::write(
        dir.path().join("app.py"),
        "\
from fastapi import Depends, FastAPI, Header, HTTPException
from models import User
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from routers.invoices import router as invoices_router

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


app = FastAPI()
app.include_router(
    invoices_router,
    prefix=\"/api\",
    dependencies=[Depends(get_current_user)],
)
",
    )
    .unwrap();
    fs::write(
        dir.path().join("routers/invoices.py"),
        "\
from fastapi import APIRouter, Depends
from app import get_current_user, get_db
from models import Invoice, User
from sqlalchemy import select
from sqlalchemy.orm import Session

router = APIRouter(prefix=\"/invoices\")


@router.get(\"/{invoice_id}\")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(
        select(Invoice).where(
            Invoice.id == invoice_id,
            Invoice.org_id == user.org_id,
            Invoice.owner_id == user.id,
        )
    ).all()


@router.get(\"/unsafe/{invoice_id}\")
def get_invoice_unsafe(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Invoice).where(Invoice.id == invoice_id)).all()
",
    )
    .unwrap();
    fs::write(
        dir.path().join("schema.sql"),
        "\
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    status TEXT NOT NULL
);
",
    )
    .unwrap();
    let policy = PolicySpec::from_str(BASE_POLICY).unwrap();
    let workspace = parse_workspace(dir.path(), &policy).unwrap();
    let mut ids: Vec<_> = workspace
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.clone())
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        vec![
            "GET /api/invoices/unsafe/{invoice_id}",
            "GET /api/invoices/{invoice_id}",
        ]
    );
    for endpoint in &workspace.endpoints {
        assert!(
            endpoint.unmodeled_notes.is_empty(),
            "cross-file endpoint {} must not carry parse notes: {:?}",
            endpoint.id,
            endpoint.unmodeled_notes
        );
        assert_eq!(endpoint.accesses.len(), 1, "endpoint {}", endpoint.id);
        assert_eq!(endpoint.accesses[0].table, "invoices");
    }
    let report = verify_workspace(&workspace, &policy).unwrap();
    assert_eq!(report.verdicts.len(), 2);
    for verdict in &report.verdicts {
        match verdict.endpoint_id.as_str() {
            "GET /api/invoices/{invoice_id}" => assert!(
                matches!(verdict.outcome, VerificationOutcome::ProvenSafe),
                "scoped cross-file query should be proven safe, got {:?}",
                verdict.outcome
            ),
            "GET /api/invoices/unsafe/{invoice_id}" => assert!(
                matches!(verdict.outcome, VerificationOutcome::ProvenViolation { .. }),
                "unscoped cross-file query should be a proven violation, got {:?}",
                verdict.outcome
            ),
            other => panic!("unexpected endpoint id: {other}"),
        }
    }
}

#[test]
fn custom_tenant_column_does_not_conflate_unrelated_org_id_filter() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices/{invoice_id}\")
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(
        select(Invoice).where(
            Invoice.id == invoice_id,
            Invoice.org_id == user.org_id,
        )
    ).all()
",
    );
    let schema = "\
CREATE TABLE invoices (
    id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL
);
";
    let policy = "\
version: 1
roles:
  - member
  - admin
tenant_tables:
  - table: invoices
    tenant_column: tenant_id
    owner_column: owner_id
    require_rls: false
";
    let (_, outcome) = verify(&app, schema, policy);
    assert_violation(&outcome, "tenant-isolation");
}

#[test]
fn alter_policy_permissive_loosening_is_detected() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(user.org_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let schema = "\
CREATE TABLE notes (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    body TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_tenant_isolation ON notes
    USING (org_id = current_setting('app.tenant_id')::int)
    WITH CHECK (org_id = current_setting('app.tenant_id')::int);

ALTER POLICY notes_tenant_isolation ON notes
    USING (true) WITH CHECK (true);
";
    let (_, outcome) = verify(&app, schema, BASE_POLICY);
    assert!(
        matches!(
            &outcome,
            VerificationOutcome::ProvenViolation { rule_id, .. }
                if rule_id == "tenant-isolation" || rule_id == "rls-permissive"
        ),
        "expected tenant-isolation or rls-permissive violation, got {outcome:?}"
    );
}

#[test]
fn alter_function_security_definer_is_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _ = func.bump()
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let schema = format!(
        "{BASE_SCHEMA}\
CREATE FUNCTION bump() RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;
ALTER FUNCTION bump() SECURITY DEFINER;
"
    );
    let (workspace, outcome) = verify(&app, &schema, BASE_POLICY);
    assert_eq!(workspace.security_definer_functions, vec!["bump"]);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "references SECURITY DEFINER function 'bump' which may bypass RLS",
    );
}

#[test]
fn role_scoped_rls_policy_is_unmodeled_not_safe() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return db.execute(select(Note).where(Note.id == note_id)).scalar_one_or_none()
",
    );
    let schema = BASE_SCHEMA
        .replace(
            "CREATE POLICY notes_tenant_isolation ON notes\n    USING (org_id = current_setting('app.tenant_id')::int)\n    WITH CHECK (org_id = current_setting('app.tenant_id')::int);",
            "CREATE POLICY notes_tenant_isolation ON notes TO app_user\n    USING (true)\n    WITH CHECK (true);",
        );
    assert!(schema.contains("TO app_user"));
    let (_, outcome) = verify(&app, &schema, BASE_POLICY);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(&outcome, "targets specific role(s) [app_user]");
}

#[test]
fn migration_directory_policy_loosening_after_root_schema_is_detected() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(user.org_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), app).unwrap();
    fs::write(dir.path().join("schema.sql"), BASE_SCHEMA).unwrap();
    fs::create_dir_all(dir.path().join("migrations")).unwrap();
    fs::write(
        dir.path().join("migrations/001_loosen.sql"),
        "\
ALTER POLICY notes_tenant_isolation ON notes
    USING (true) WITH CHECK (true);
",
    )
    .unwrap();
    let policy = PolicySpec::from_str(BASE_POLICY).unwrap();
    let workspace = parse_workspace(dir.path(), &policy).unwrap();
    let report = verify_workspace(&workspace, &policy).unwrap();
    let outcome = &report.verdicts[0].outcome;
    assert!(
        matches!(
            outcome,
            VerificationOutcome::ProvenViolation { rule_id, .. }
                if rule_id == "tenant-isolation" || rule_id == "rls-permissive"
        ),
        "expected tenant-isolation or rls-permissive violation, got {outcome:?}"
    );
}

#[test]
fn policy_delta_sorted_before_schema_is_unmodeled_not_safe() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(user.org_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), app).unwrap();
    fs::write(dir.path().join("schema.sql"), BASE_SCHEMA).unwrap();
    fs::write(
        dir.path().join("00_loosen.sql"),
        "\
ALTER POLICY notes_tenant_isolation ON notes
    USING (true) WITH CHECK (true);
",
    )
    .unwrap();
    let policy = PolicySpec::from_str(BASE_POLICY).unwrap();
    let workspace = parse_workspace(dir.path(), &policy).unwrap();
    let report = verify_workspace(&workspace, &policy).unwrap();
    let outcome = report.verdicts[0].outcome.clone();
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(&outcome, "ALTER POLICY notes_tenant_isolation");
}

#[test]
fn invoker_overload_does_not_clear_security_definer_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _ = func.audit(1)
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let schema = format!(
        "{BASE_SCHEMA}\
CREATE FUNCTION public.audit(integer) RETURNS integer
LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
CREATE FUNCTION public.audit(text) RETURNS integer
LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1 $$;
"
    );
    let (workspace, outcome) = verify(&app, &schema, BASE_POLICY);
    assert_eq!(workspace.security_definer_functions, vec!["audit"]);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "references SECURITY DEFINER function 'audit' which may bypass RLS",
    );
}

#[test]
fn out_argument_overload_does_not_clear_security_definer() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _ = func.f(1)
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let schema = format!(
        "{BASE_SCHEMA}\
CREATE FUNCTION public.f(IN a integer, OUT b integer) RETURNS integer
LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
CREATE OR REPLACE FUNCTION public.f(integer, integer) RETURNS integer
LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1 $$;
"
    );
    let (workspace, outcome) = verify(&app, &schema, BASE_POLICY);
    assert_eq!(workspace.security_definer_functions, vec!["f"]);
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "references SECURITY DEFINER function 'f' which may bypass RLS",
    );
}

#[test]
fn quoted_raw_sql_security_definer_reference_is_unmodeled() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/invoices\")
def get_invoices(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(text(\"SELECT \\\"public\\\".\\\"bypass_tenant\\\"()\"))
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let schema = format!(
        "{BASE_SCHEMA}\
CREATE FUNCTION public.bypass_tenant() RETURNS integer
LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
"
    );
    let (workspace, outcome) = verify(&app, &schema, BASE_POLICY);
    assert!(
        workspace.endpoints[0]
            .referenced_functions
            .iter()
            .any(|name| name == "bypass_tenant"),
        "quoted SQL function reference must be tracked: {:?}",
        workspace.endpoints[0].referenced_functions
    );
    assert_not_proven_safe(&outcome);
    assert_unmodeled_contains(
        &outcome,
        "references SECURITY DEFINER function 'bypass_tenant' which may bypass RLS",
    );
}

#[test]
fn current_schema_dump_plus_historical_migration_is_unmodeled_not_safe() {
    let app = app_source(
        "",
        "\
@app.get(\"/api/notes/{note_id}\")
def get_note(
    note_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(
        text(\"SELECT set_config('app.tenant_id', :tenant_id, true)\"),
        {\"tenant_id\": str(user.org_id)},
    )
    return db.execute(
        select(Note).where(Note.id == note_id)
    ).scalar_one_or_none()
",
    );
    let dump_schema = "\
CREATE TABLE notes (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    body TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_tenant_isolation ON notes
    USING (true)
    WITH CHECK (true);
";
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), app).unwrap();
    fs::write(dir.path().join("schema.sql"), dump_schema).unwrap();
    fs::create_dir_all(dir.path().join("migrations")).unwrap();
    fs::write(
        dir.path().join("migrations/001_init.sql"),
        "\
ALTER POLICY notes_tenant_isolation ON notes
    USING (org_id = current_setting('app.tenant_id')::int)
    WITH CHECK (org_id = current_setting('app.tenant_id')::int);
",
    )
    .unwrap();
    let policy = PolicySpec::from_str(BASE_POLICY).unwrap();
    let workspace = parse_workspace(dir.path(), &policy).unwrap();
    let report = verify_workspace(&workspace, &policy).unwrap();
    let outcome = &report.verdicts[0].outcome;
    assert_not_proven_safe(outcome);
    assert_unmodeled_contains(outcome, "top-level SQL files");
    assert_unmodeled_contains(outcome, "migration files");
}
