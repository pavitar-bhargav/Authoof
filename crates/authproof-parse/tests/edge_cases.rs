//! Edge-case and soundness tests for workspace extraction.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use authproof_ir::{
    AuthGuard, FieldRef, HttpMethod, LiteralValue, PolicySpec, Predicate, QueryOp, WorkspaceIr,
};
use authproof_parse::{ParseError, ParseOptions, parse_workspace, parse_workspace_with_options};

const POLICY_YAML: &str = "\
version: 1
roles:
  - member
  - admin
";

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct Workspace {
    root: PathBuf,
}

impl Workspace {
    fn new(name: &str) -> Self {
        let unique = format!(
            "authproof-parse-{name}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        );
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn parse(&self, policy_yaml: &str) -> Result<WorkspaceIr, ParseError> {
        let policy = PolicySpec::from_str(policy_yaml).unwrap();
        parse_workspace(&self.root, &policy)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn resource(table: &str, column: &str) -> FieldRef {
    FieldRef::ResourceField {
        table: table.to_owned(),
        column: column.to_owned(),
    }
}

fn user_field(field: &str) -> FieldRef {
    FieldRef::UserField(field.to_owned())
}

fn path_param(name: &str) -> FieldRef {
    FieldRef::PathParam(name.to_owned())
}

fn eq(left: FieldRef, right: FieldRef) -> Predicate {
    Predicate::Eq(left, right)
}

fn single_endpoint(ir: &WorkspaceIr) -> &authproof_ir::EndpointIr {
    assert_eq!(ir.endpoints.len(), 1);
    &ir.endpoints[0]
}

fn find_table<'a>(ir: &'a WorkspaceIr, name: &str) -> &'a authproof_ir::TableSchema {
    ir.tables
        .iter()
        .find(|table| table.name == name)
        .unwrap_or_else(|| panic!("missing table {name}"))
}

#[test]
fn malformed_python_syntax_returns_structured_error() {
    let workspace = Workspace::new("malformed-python");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/broken\")
def broken(:
    return {}
",
    );
    let error = workspace.parse(POLICY_YAML).unwrap_err();
    match error {
        ParseError::PythonSyntax {
            path,
            line,
            column,
            message,
        } => {
            assert_eq!(path, PathBuf::from("app.py"));
            assert_eq!(line, 6);
            assert!(column >= 1);
            assert_ne!(message.as_str(), "");
        }
        other => panic!("expected PythonSyntax, got {other:?}"),
    }
}

#[test]
fn malformed_sql_returns_structured_error() {
    let workspace = Workspace::new("malformed-sql");
    workspace.write("schema.sql", "CREATE TABLE (broken;\n");
    let error = workspace.parse(POLICY_YAML).unwrap_err();
    match error {
        ParseError::Sql {
            path,
            line,
            message,
        } => {
            assert_eq!(path, PathBuf::from("schema.sql"));
            assert_eq!(line, 1);
            assert_ne!(message.as_str(), "");
        }
        other => panic!("expected Sql, got {other:?}"),
    }
}

#[test]
fn empty_repository_produces_empty_ir() {
    let workspace = Workspace::new("empty");
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir, WorkspaceIr::default());
}

#[test]
fn default_and_custom_ignored_directories_are_skipped() {
    let default_workspace = Workspace::new("ignored-default");
    let valid_app = "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/ok\")
def ok():
    return {\"ok\": True}
";
    default_workspace.write("app.py", valid_app);
    for directory in [
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".git",
        "tests",
    ] {
        default_workspace.write(&format!("{directory}/app.py"), "not valid python ((((\n");
    }
    let ir = default_workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(single_endpoint(&ir).id, "GET /ok");

    let custom_workspace = Workspace::new("ignored-custom");
    custom_workspace.write("app.py", valid_app);
    custom_workspace.write("vendor/app.py", "not valid python ((((\n");
    custom_workspace.write("packages/sub/skip/app.py", "not valid python ((((\n");
    let policy = PolicySpec::from_str(POLICY_YAML).unwrap();
    let options = ParseOptions {
        ignored_dirs: vec!["vendor".to_owned(), "packages/sub/skip".to_owned()],
    };
    let ir = parse_workspace_with_options(&custom_workspace.root, &policy, &options).unwrap();
    assert_eq!(single_endpoint(&ir).id, "GET /ok");
}

#[test]
fn dynamic_raw_sql_is_recorded_as_unmodeled() {
    let workspace = Workspace::new("dynamic-raw-sql");
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.orm import Session

app = FastAPI()

@app.get(\"/search\")
def search(term: str, db: Session = Depends(get_db)):
    return db.execute(text(f\"SELECT * FROM invoices WHERE status = '{term}'\")).all()
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let endpoint = single_endpoint(&ir);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert!(access.is_raw_dynamic_sql);
    assert_eq!(access.span.line, 9);

    assert_eq!(endpoint.unmodeled_notes.len(), 1);
    let note = &endpoint.unmodeled_notes[0];
    assert!(note.contains("line 9:"), "unexpected note: {note}");
    assert!(
        note.contains("dynamic raw SQL cannot be modeled statically"),
        "unexpected note: {note}"
    );
    assert!(note.contains("SELECT"), "unexpected note: {note}");
}

#[test]
fn unresolved_dynamic_query_builder_is_recorded_as_unmodeled() {
    let workspace = Workspace::new("dynamic-builder");
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

app = FastAPI()

@app.get(\"/dynamic\")
def dynamic_lookup(name: str, db: Session = Depends(get_db)):
    stmt = build_statement(name)
    return db.execute(stmt).all()
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let endpoint = single_endpoint(&ir);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "unknown");
    assert_eq!(access.op, QueryOp::Select);
    assert!(access.is_raw_dynamic_sql);
    assert_eq!(access.span.line, 9);

    assert_eq!(endpoint.unmodeled_notes.len(), 2);
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("line 9:")
                && note.contains(
                    "unresolved dynamic query builder or raw SQL cannot be modeled statically"
                )),
        "unexpected notes: {:?}",
        endpoint.unmodeled_notes
    );
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("line 8:")
                && note.contains("unresolved call to `build_statement` cannot be modeled soundly")),
        "unexpected notes: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn sql_lowers_auth_helpers_literals_and_opaque_policies() {
    let workspace = Workspace::new("rls-lowering");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE memberships (
    id SERIAL PRIMARY KEY,
    user_id UUID NOT NULL,
    org_id INTEGER NOT NULL,
    email TEXT NOT NULL
);

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;

CREATE POLICY own_rows ON memberships
    FOR SELECT
    USING (user_id = auth.uid());

CREATE POLICY org_rows ON memberships
    FOR INSERT
    WITH CHECK (org_id = (auth.jwt() ->> 'org_id')::int);

CREATE POLICY lower_email ON memberships
    FOR UPDATE
    USING (lower(email) = 'hidden');

CREATE POLICY deny_delete ON memberships
    FOR DELETE
    USING (false);

CREATE POLICY restrictive_roles ON memberships
    AS RESTRICTIVE
    FOR UPDATE
    USING (id IN (1, 2));
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let table = find_table(&ir, "memberships");
    assert_eq!(table.columns, vec!["id", "user_id", "org_id", "email"]);
    assert!(table.rls_enabled);
    assert!(table.rls_forced);
    assert_eq!(table.policies.len(), 5);

    let own_rows = &table.policies[0];
    assert_eq!(own_rows.name, "own_rows");
    assert_eq!(own_rows.command, QueryOp::Select);
    assert!(own_rows.is_permissive);
    assert_eq!(
        own_rows.using_expr,
        Some(eq(resource("memberships", "user_id"), user_field("id")))
    );
    assert_eq!(own_rows.with_check_expr, None);

    let org_rows = &table.policies[1];
    assert_eq!(org_rows.name, "org_rows");
    assert_eq!(org_rows.command, QueryOp::Insert);
    assert_eq!(org_rows.using_expr, None);
    assert_eq!(
        org_rows.with_check_expr,
        Some(eq(resource("memberships", "org_id"), user_field("org_id")))
    );

    let lower_email = &table.policies[2];
    assert_eq!(lower_email.command, QueryOp::Update);
    match lower_email.using_expr.as_ref() {
        Some(Predicate::Opaque(expression)) => assert!(expression.contains("lower(email)")),
        other => panic!("expected opaque predicate, got {other:?}"),
    }

    let deny_delete = &table.policies[3];
    assert_eq!(deny_delete.command, QueryOp::Delete);
    assert_eq!(deny_delete.using_expr, Some(Predicate::Const(false)));

    let restrictive = &table.policies[4];
    assert!(!restrictive.is_permissive);
    assert_eq!(restrictive.command, QueryOp::Update);
    assert_eq!(
        restrictive.using_expr,
        Some(Predicate::In(
            resource("memberships", "id"),
            vec![LiteralValue::Integer(1), LiteralValue::Integer(2)],
        ))
    );
}

#[test]
fn security_definer_functions_are_collected_and_invoker_ignored() {
    let workspace = Workspace::new("security-definer");
    workspace.write(
        "schema.sql",
        "\
CREATE FUNCTION public.audit_trigger() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    RETURN NEW;
END;
$$;

CREATE FUNCTION public.safe_fn() RETURNS integer
LANGUAGE sql
SECURITY INVOKER
AS $$ SELECT 1 $$;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, vec!["audit_trigger"]);
}

#[test]
fn custom_guards_and_security_dependencies_are_mapped() {
    let workspace = Workspace::new("custom-guards");
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI, Security
from sqlalchemy.orm import Session

app = FastAPI()

@app.get(\"/api/custom\")
def custom_guard_endpoint(db: Session = Depends(get_db), actor=Depends(ensure_org_admin)):
    return {\"ok\": True}

@app.get(\"/api/security\")
def security_endpoint(user=Security(get_current_user)):
    return {\"ok\": True}
",
    );
    let policy_yaml = "\
version: 1
roles:
  - member
  - admin
custom_guards:
  - name: ensure_org_admin
    guard: !requires_role
      - admin
";
    let ir = workspace.parse(policy_yaml).unwrap();
    assert_eq!(ir.endpoints.len(), 2);

    let custom = &ir.endpoints[0];
    assert_eq!(custom.id, "GET /api/custom");
    assert_eq!(
        custom.guards,
        vec![AuthGuard::RequiresRole(vec!["admin".to_owned()])]
    );

    let security = &ir.endpoints[1];
    assert_eq!(security.id, "GET /api/security");
    assert_eq!(security.guards, vec![AuthGuard::RequiresAuth]);
}

#[test]
fn nested_include_router_prefixes_guards_and_typed_path_params() {
    let workspace = Workspace::new("nested-routers");
    workspace.write(
        "app.py",
        "\
from fastapi import APIRouter, Depends, FastAPI
from sqlalchemy import Column, Integer
from sqlalchemy.orm import Session, declarative_base

Base = declarative_base()

class Item(Base):
    __tablename__ = \"items\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer)

app = FastAPI()
v2_router = APIRouter(prefix=\"/v2\")
admin_router = APIRouter(prefix=\"/admin\", dependencies=[Depends(require_admin)])
admin_router.include_router(v2_router)
app.include_router(admin_router, prefix=\"/api\", dependencies=[Depends(get_current_user)])

@v2_router.patch(\"/items/{item_id:int}\")
def patch_item(item_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    return db.execute(select(Item).where(Item.id == item_id)).all()
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let endpoint = single_endpoint(&ir);
    assert_eq!(endpoint.id, "PATCH /api/admin/v2/items/{item_id:int}");
    assert_eq!(endpoint.method, HttpMethod::Patch);
    assert_eq!(endpoint.path, "/api/admin/v2/items/{item_id:int}");
    assert_eq!(
        endpoint.guards,
        vec![
            AuthGuard::RequiresAuth,
            AuthGuard::RequiresRole(vec!["admin".to_owned()]),
        ]
    );

    assert_eq!(endpoint.accesses.len(), 1);
    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "items");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(
        access.filters,
        vec![eq(resource("items", "id"), path_param("item_id"))]
    );
}

#[test]
fn sqlalchemy2_update_delete_and_compound_predicates() {
    let workspace = Workspace::new("sqlalchemy2");
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

class Invoice(Base):
    __tablename__ = \"invoices\"

app = FastAPI()

@app.get(\"/api/filter-complex\")
def complex_query(db: Session = Depends(get_db), user=Depends(get_current_user)):
    stmt = select(Invoice).where(
        or_(Invoice.org_id == user.org_id, Invoice.owner_id == user.org_id),
        not_(Invoice.status.in_([\"archived\", \"deleted\"])),
    )
    return db.execute(stmt).scalars().all()

@app.post(\"/api/update-invoices\")
def bulk_update(db: Session = Depends(get_db), user=Depends(get_current_user)):
    stmt = update(Invoice).where(Invoice.org_id == user.org_id).values(status=\"paid\")
    db.execute(stmt)

@app.delete(\"/api/delete-invoices\")
def bulk_delete(db: Session = Depends(get_db), user=Depends(get_current_user)):
    stmt = delete(Invoice).where(Invoice.org_id == user.org_id)
    db.execute(stmt)
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.endpoints.len(), 3);

    let complex = &ir.endpoints[0];
    assert_eq!(complex.id, "GET /api/filter-complex");
    assert_eq!(complex.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(complex.accesses.len(), 1);
    let select = &complex.accesses[0];
    assert_eq!(select.table, "invoices");
    assert_eq!(select.op, QueryOp::Select);
    assert_eq!(
        select.filters,
        vec![
            Predicate::Or(vec![
                eq(resource("invoices", "org_id"), user_field("org_id")),
                eq(resource("invoices", "owner_id"), user_field("org_id")),
            ]),
            Predicate::Not(Box::new(Predicate::In(
                resource("invoices", "status"),
                vec![
                    LiteralValue::String("archived".to_owned()),
                    LiteralValue::String("deleted".to_owned()),
                ],
            ))),
        ]
    );

    let update = &ir.endpoints[1];
    assert_eq!(update.id, "POST /api/update-invoices");
    assert_eq!(update.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(update.accesses.len(), 1);
    let update_access = &update.accesses[0];
    assert_eq!(update_access.table, "invoices");
    assert_eq!(update_access.op, QueryOp::Update);
    assert_eq!(
        update_access.filters,
        vec![eq(resource("invoices", "org_id"), user_field("org_id"))]
    );

    let delete = &ir.endpoints[2];
    assert_eq!(delete.id, "DELETE /api/delete-invoices");
    assert_eq!(delete.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(delete.accesses.len(), 1);
    let delete_access = &delete.accesses[0];
    assert_eq!(delete_access.table, "invoices");
    assert_eq!(delete_access.op, QueryOp::Delete);
    assert_eq!(
        delete_access.filters,
        vec![eq(resource("invoices", "org_id"), user_field("org_id"))]
    );
}

#[test]
fn helper_resolution_beyond_one_hop_is_unmodeled() {
    let workspace = Workspace::new("helper-depth");
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

class Invoice(Base):
    __tablename__ = \"invoices\"

app = FastAPI()

def leaf(db, user):
    return db.query(Invoice).filter(Invoice.org_id == user.org_id)

def middle(db, user):
    return leaf(db, user)

@app.get(\"/api/nested-helper\")
def nested(db: Session = Depends(get_db), user=Depends(get_current_user)):
    return middle(db, user)
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let endpoint = single_endpoint(&ir);
    assert_eq!(endpoint.accesses, Vec::new());
    assert_eq!(endpoint.unmodeled_notes.len(), 1);
    let note = &endpoint.unmodeled_notes[0];
    assert!(
        note.contains("exceeds one-hop resolution and cannot be modeled"),
        "unexpected note: {note}"
    );
    assert!(note.contains("line 13:"), "unexpected note: {note}");
}

#[test]
fn migration_files_merge_tables_and_policies() {
    let workspace = Workspace::new("migrations");
    workspace.write(
        "migrations/001_tables.sql",
        "\
CREATE TABLE accounts (
    id SERIAL PRIMARY KEY,
    org_id INTEGER NOT NULL
);
",
    );
    workspace.write(
        "migrations/002_rls.sql",
        "\
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE accounts FORCE ROW LEVEL SECURITY;

CREATE POLICY accounts_select_tenant ON accounts
    FOR SELECT
    USING (org_id = current_setting('app.org_id')::int);

CREATE POLICY accounts_insert_tenant ON accounts
    FOR INSERT
    WITH CHECK (org_id = current_setting('app.org_id')::int);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let accounts = find_table(&ir, "accounts");
    assert_eq!(accounts.columns, vec!["id", "org_id"]);
    assert!(accounts.rls_enabled);
    assert!(accounts.rls_forced);
    assert_eq!(
        accounts
            .policies
            .iter()
            .map(|policy| policy.name.as_str())
            .collect::<Vec<_>>(),
        vec!["accounts_select_tenant", "accounts_insert_tenant"]
    );

    let select = &accounts.policies[0];
    assert_eq!(select.command, QueryOp::Select);
    assert_eq!(select.span.file, PathBuf::from("migrations/002_rls.sql"));
    assert_eq!(select.span.line, 4);
    assert_eq!(
        select.using_expr,
        Some(eq(
            resource("accounts", "org_id"),
            FieldRef::Guc("app.org_id".to_owned())
        ))
    );
    assert_eq!(select.with_check_expr, None);

    let insert = &accounts.policies[1];
    assert_eq!(insert.command, QueryOp::Insert);
    assert_eq!(insert.using_expr, None);
    assert_eq!(
        insert.with_check_expr,
        Some(eq(
            resource("accounts", "org_id"),
            FieldRef::Guc("app.org_id".to_owned())
        ))
    );
}

#[test]
fn parsing_is_deterministic_and_orders_output() {
    let workspace = Workspace::new("determinism");
    workspace.write(
        "a_extra.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/first\")
def first():
    return {}
",
    );
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.api_route(\"/multi\", methods=[\"POST\", \"GET\"])
def multi():
    return {}

@app.get(\"/later\")
def later():
    return {}
",
    );
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE zeta (
    id INTEGER PRIMARY KEY
);

CREATE TABLE alpha (
    id INTEGER PRIMARY KEY
);

CREATE FUNCTION alpha_fn() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
CREATE FUNCTION zeta_fn() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
CREATE FUNCTION alpha_fn() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
",
    );

    let policy = PolicySpec::from_str(POLICY_YAML).unwrap();
    let first = parse_workspace(&workspace.root, &policy).unwrap();
    let expected_ids: Vec<&str> = first
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    assert_eq!(
        expected_ids,
        vec!["GET /first", "GET /multi", "POST /multi", "GET /later",]
    );

    let table_names: Vec<&str> = first
        .tables
        .iter()
        .map(|table| table.name.as_str())
        .collect();
    assert_eq!(table_names, vec!["alpha", "zeta"]);
    assert_eq!(
        first.security_definer_functions,
        vec!["alpha_fn", "zeta_fn"]
    );

    let baseline = serde_json::to_string(&first).unwrap();
    for _ in 0..5 {
        let rerun = parse_workspace(&workspace.root, &policy).unwrap();
        assert_eq!(serde_json::to_string(&rerun).unwrap(), baseline);
    }
}

#[test]
fn api_route_without_methods_defaults_to_get() {
    let workspace = Workspace::new("api-route-default-methods");
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI

app = FastAPI()

@app.api_route(\"/invoices/{invoice_id}\")
def get_invoice(invoice_id: int, user=Depends(get_current_user)):
    return {}
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.endpoints.len(), 1);
    let endpoint = &ir.endpoints[0];
    assert_eq!(endpoint.id, "GET /invoices/{invoice_id}");
    assert_eq!(endpoint.method, HttpMethod::Get);
    assert_eq!(endpoint.path, "/invoices/{invoice_id}");
}

#[test]
fn head_options_trace_decorators_are_modeled() {
    let workspace = Workspace::new("head-options-trace");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.head(\"/ping\")
def head_ping():
    return {}

@app.options(\"/ping\")
def options_ping():
    return {}

@app.trace(\"/ping\")
def trace_ping():
    return {}
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let ids: Vec<&str> = ir
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    assert_eq!(ids, vec!["HEAD /ping", "OPTIONS /ping", "TRACE /ping"]);
    let methods: Vec<HttpMethod> = ir
        .endpoints
        .iter()
        .map(|endpoint| endpoint.method)
        .collect();
    assert_eq!(
        methods,
        vec![HttpMethod::Head, HttpMethod::Options, HttpMethod::Trace]
    );
}

#[test]
fn dynamic_route_path_and_router_prefix_are_unmodeled_not_dropped() {
    let workspace = Workspace::new("dynamic-route-metadata");
    workspace.write(
        "app.py",
        "\
from fastapi import APIRouter, FastAPI

app = FastAPI()
router = APIRouter(prefix=get_prefix())

@router.get(PATH)
def dynamic_path():
    return {}

@app.api_route(\"/dynamic-methods\", methods=get_methods())
def dynamic_methods():
    return {}
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.endpoints.len(), 2);
    let dynamic_path = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "dynamic_path")
        .unwrap();
    assert_eq!(dynamic_path.method, HttpMethod::Get);
    assert!(
        dynamic_path
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("route path is not a string literal")),
        "dynamic path must be Unmodeled: {:?}",
        dynamic_path.unmodeled_notes
    );
    assert!(
        dynamic_path
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("APIRouter prefix is not a string literal")),
        "dynamic prefix must be Unmodeled: {:?}",
        dynamic_path.unmodeled_notes
    );
    let dynamic_methods = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "dynamic_methods")
        .unwrap();
    assert_eq!(dynamic_methods.method, HttpMethod::Any);
}

#[test]
fn router_mounted_multiple_times_yields_each_mount() {
    let workspace = Workspace::new("router-repeated-mounts");
    workspace.write(
        "app.py",
        "\
from fastapi import APIRouter, Depends, FastAPI

app = FastAPI()
router = APIRouter(prefix=\"/v1\")

@router.get(\"/items\")
def list_items():
    return []

app.include_router(router, prefix=\"/public\")
app.include_router(router, prefix=\"/admin\", dependencies=[Depends(require_admin)])
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let ids: Vec<&str> = ir
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    assert_eq!(ids, vec!["GET /admin/v1/items", "GET /public/v1/items"]);
    let admin = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.id == "GET /admin/v1/items")
        .unwrap();
    assert_eq!(
        admin.guards,
        vec![AuthGuard::RequiresRole(vec!["admin".to_owned()])]
    );
    let public = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.id == "GET /public/v1/items")
        .unwrap();
    assert_eq!(public.guards, Vec::<AuthGuard>::new());
}

#[test]
fn cross_file_router_include_marks_router_endpoints_unmodeled() {
    let workspace = Workspace::new("cross-file-router");
    workspace.write(
        "routers.py",
        "\
from fastapi import APIRouter

router = APIRouter(prefix=\"/invoices\")

@router.get(\"/{invoice_id}\")
def get_invoice(invoice_id: int):
    return {}
",
    );
    workspace.write(
        "main.py",
        "\
from fastapi import Depends, FastAPI
from routers import router as invoice_router

app = FastAPI()
app.include_router(invoice_router, prefix=\"/api\", dependencies=[Depends(get_current_user)])
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.endpoints.len(), 1);
    let endpoint = &ir.endpoints[0];
    assert_eq!(endpoint.handler_name, "get_invoice");
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("include_router target `invoice_router`")),
        "cross-file include must be flagged: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn alter_policy_apply_updates_existing_policy() {
    let workspace = Workspace::new("alter-policy-apply");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY tenant ON invoices USING (org_id = current_setting('app.tenant_id')::int);
ALTER POLICY tenant ON invoices USING (true) WITH CHECK (true);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.tables.len(), 1);
    assert_eq!(ir.tables[0].policies.len(), 1);
    let policy = &ir.tables[0].policies[0];
    assert_eq!(policy.name, "tenant");
    assert_eq!(policy.using_expr, Some(Predicate::Const(true)));
    assert_eq!(policy.with_check_expr, Some(Predicate::Const(true)));
}

#[test]
fn alter_policy_rename_updates_policy_name() {
    let workspace = Workspace::new("alter-policy-rename");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY old_name ON invoices USING (org_id = 1);
ALTER POLICY old_name ON invoices RENAME TO new_name;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.tables[0].policies.len(), 1);
    assert_eq!(ir.tables[0].policies[0].name, "new_name");
}

#[test]
fn drop_policy_removes_policy() {
    let workspace = Workspace::new("drop-policy");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY tenant ON invoices USING (org_id = 1);
DROP POLICY tenant ON invoices;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.tables[0].policies, Vec::<authproof_ir::RlsPolicy>::new());
}

#[test]
fn duplicate_create_policy_replaces_same_name() {
    let workspace = Workspace::new("duplicate-policy");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY tenant ON invoices USING (org_id = 1);
DROP POLICY tenant ON invoices;
CREATE POLICY tenant ON invoices USING (true);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.tables[0].policies.len(), 1);
    assert_eq!(
        ir.tables[0].policies[0].using_expr,
        Some(Predicate::Const(true))
    );
}

#[test]
fn alter_and_drop_function_update_security_definer_state() {
    let workspace = Workspace::new("alter-drop-function");
    workspace.write(
        "functions.sql",
        "\
CREATE FUNCTION bump() RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;
ALTER FUNCTION bump() SECURITY DEFINER;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, vec!["bump"]);

    let workspace = Workspace::new("alter-function-invoker");
    workspace.write(
        "functions.sql",
        "\
CREATE FUNCTION bump() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
ALTER FUNCTION bump() SECURITY INVOKER;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, Vec::<String>::new());

    let workspace = Workspace::new("drop-function");
    workspace.write(
        "functions.sql",
        "\
CREATE FUNCTION bump() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
DROP FUNCTION bump();
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, Vec::<String>::new());
}

#[test]
fn alter_function_rename_preserves_security_definer() {
    let workspace = Workspace::new("rename-function");
    workspace.write(
        "functions.sql",
        "\
CREATE FUNCTION old_name() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
ALTER FUNCTION old_name() RENAME TO new_name;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, vec!["new_name"]);
}

#[test]
fn alter_policy_applies_across_migration_files() {
    let workspace = Workspace::new("alter-policy-cross-file");
    workspace.write(
        "migrations/001_init.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY tenant ON invoices USING (org_id = current_setting('app.tenant_id')::int);
",
    );
    workspace.write(
        "migrations/002_alter.sql",
        "\
ALTER POLICY tenant ON invoices USING (true);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.tables[0].policies.len(), 1);
    assert_eq!(
        ir.tables[0].policies[0].using_expr,
        Some(Predicate::Const(true))
    );
}

#[test]
fn policy_role_targets_are_preserved_and_public_means_all_roles() {
    let workspace = Workspace::new("policy-roles");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY app_only ON invoices TO app_user USING (org_id = 1);
CREATE POLICY everyone ON invoices TO PUBLIC USING (org_id = 1);
ALTER POLICY app_only ON invoices TO member, admin USING (org_id = 1);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let policies = &ir.tables[0].policies;
    assert_eq!(policies.len(), 2);
    let app_only = policies.iter().find(|p| p.name == "app_only").unwrap();
    assert_eq!(app_only.roles, vec!["member", "admin"]);
    let everyone = policies.iter().find(|p| p.name == "everyone").unwrap();
    assert_eq!(everyone.roles, Vec::<String>::new());
}

#[test]
fn function_overloads_and_schemas_do_not_clear_security_definer() {
    let workspace = Workspace::new("definer-overloads");
    workspace.write(
        "schema.sql",
        "\
CREATE FUNCTION public.audit(integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;

CREATE FUNCTION public.audit(text) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER AS $$ BEGIN END $$;

CREATE OR REPLACE FUNCTION private.audit(integer) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER AS $$ BEGIN END $$;

DROP FUNCTION public.audit(text);
ALTER FUNCTION public.audit(text) SECURITY INVOKER;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, vec!["audit"]);

    let replaced = Workspace::new("definer-exact-replace");
    replaced.write(
        "schema.sql",
        "\
CREATE FUNCTION public.audit(integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;
CREATE OR REPLACE FUNCTION public.audit(integer) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER AS $$ BEGIN END $$;
",
    );
    let ir = replaced.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, Vec::<String>::new());

    let dropped = Workspace::new("definer-exact-drop");
    dropped.write(
        "schema.sql",
        "\
CREATE FUNCTION public.audit(integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;
DROP FUNCTION public.audit(integer);
",
    );
    let ir = dropped.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, Vec::<String>::new());
}

#[test]
fn function_rename_only_moves_matching_overload_identity() {
    let workspace = Workspace::new("definer-rename-overload");
    workspace.write(
        "schema.sql",
        "\
CREATE FUNCTION old_name(integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;
ALTER FUNCTION old_name(text) RENAME TO other_name;
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, vec!["old_name"]);

    let uncertain = Workspace::new("definer-rename-schema");
    uncertain.write(
        "schema.sql",
        "\
CREATE FUNCTION public.old_name(integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;
ALTER FUNCTION old_name(integer) RENAME TO new_name;
",
    );
    let ir = uncertain.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.security_definer_functions, vec!["new_name", "old_name"]);
}

#[test]
fn root_schema_policy_is_altered_by_migration_directory() {
    let workspace = Workspace::new("schema-before-migrations");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY tenant ON invoices USING (org_id = current_setting('app.tenant_id')::int);
",
    );
    workspace.write(
        "migrations/001_loosen.sql",
        "ALTER POLICY tenant ON invoices USING (true);\n",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(ir.tables[0].policies.len(), 1);
    assert_eq!(
        ir.tables[0].policies[0].using_expr,
        Some(Predicate::Const(true))
    );
}

#[test]
fn unmatched_policy_deltas_are_reported_as_unmodeled() {
    let workspace = Workspace::new("unmatched-policy-delta");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/notes\")
def list_notes():
    return []
",
    );
    workspace.write(
        "00_loosen.sql",
        "\
ALTER POLICY tenant ON invoices USING (true);
DROP POLICY missing ON invoices;
ALTER POLICY old_name ON invoices RENAME TO new_name;
",
    );
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
CREATE POLICY tenant ON invoices USING (org_id = 1);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let notes = &single_endpoint(&ir).unmodeled_notes;
    for expected in [
        "ALTER POLICY tenant",
        "DROP POLICY missing",
        "ALTER POLICY old_name RENAME TO new_name",
    ] {
        assert!(
            notes.iter().any(|note| note.contains(expected)),
            "expected schema note containing {expected:?}, got {notes:?}"
        );
    }
}

#[test]
fn drop_policy_if_exists_is_a_safe_noop_when_policy_is_absent() {
    let workspace = Workspace::new("drop-policy-if-exists");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/notes\")
def list_notes():
    return []
",
    );
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id integer, org_id integer);
DROP POLICY IF EXISTS missing ON invoices;
CREATE POLICY tenant ON invoices USING (org_id = 1);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert_eq!(single_endpoint(&ir).unmodeled_notes, Vec::<String>::new());
}

#[test]
fn unpadded_migration_numeric_order_ambiguity_is_unmodeled() {
    let workspace = Workspace::new("migration-numeric-order");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/notes\")
def list_notes():
    return []
",
    );
    workspace.write(
        "migrations/01_init.sql",
        "\
CREATE TABLE notes (id integer, org_id integer);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON notes USING (org_id = 1);
",
    );
    workspace.write(
        "migrations/2_tighten.sql",
        "ALTER POLICY p ON notes USING (org_id = 2);\n",
    );
    workspace.write(
        "migrations/10_loosen.sql",
        "ALTER POLICY p ON notes USING (true);\n",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let notes = &single_endpoint(&ir).unmodeled_notes;
    assert!(
        notes
            .iter()
            .any(|note| note.contains("migration file ordering is ambiguous")),
        "expected migration ordering ambiguity note, got {notes:?}"
    );
}

#[test]
fn equal_numeric_migration_prefixes_are_ambiguous() {
    let workspace = Workspace::new("migration-equal-prefix");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/notes\")
def list_notes():
    return []
",
    );
    workspace.write(
        "migrations/001_a.sql",
        "CREATE TABLE notes (id integer, org_id integer);\n",
    );
    workspace.write(
        "migrations/001_b.sql",
        "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let notes = &single_endpoint(&ir).unmodeled_notes;
    assert!(
        notes
            .iter()
            .any(|note| note.contains("migration file ordering is ambiguous")),
        "expected migration ordering ambiguity note, got {notes:?}"
    );
}

#[test]
fn drop_table_and_recreate_resets_rls_state() {
    let workspace = Workspace::new("drop-table-recreate");
    workspace.write(
        "migrations/001_init.sql",
        "\
CREATE TABLE notes (id integer, org_id integer, body text);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON notes USING (org_id = 1);
",
    );
    workspace.write(
        "migrations/002_recreate.sql",
        "\
DROP TABLE notes;
CREATE TABLE notes (id integer, org_id integer);
",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let table = find_table(&ir, "notes");
    assert!(!table.rls_enabled);
    assert_eq!(table.policies, []);
    assert_eq!(table.columns, vec!["id", "org_id"]);
}

#[test]
fn dropped_table_is_removed_when_not_recreated() {
    let workspace = Workspace::new("drop-table-only");
    workspace.write(
        "migrations/001_init.sql",
        "\
CREATE TABLE notes (id integer, org_id integer);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
",
    );
    workspace.write("migrations/002_drop.sql", "DROP TABLE notes;\n");
    let ir = workspace.parse(POLICY_YAML).unwrap();
    assert!(
        ir.tables.is_empty(),
        "dropped table must not remain: {:?}",
        ir.tables
    );
}

#[test]
fn mixed_top_level_and_migration_schema_overlap_is_unmodeled() {
    let workspace = Workspace::new("mixed-schema-overlap");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/notes\")
def list_notes():
    return []
",
    );
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE notes (id integer, org_id integer);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON notes USING (org_id = 1);
",
    );
    workspace.write(
        "migrations/001_loosen.sql",
        "ALTER POLICY p ON notes USING (true);\n",
    );
    let ir = workspace.parse(POLICY_YAML).unwrap();
    let notes = &single_endpoint(&ir).unmodeled_notes;
    assert!(
        notes.iter().any(|note| {
            note.contains("table `notes`")
                && note.contains("top-level SQL files")
                && note.contains("migration files")
        }),
        "expected mixed schema ordering note, got {notes:?}"
    );
}

#[test]
fn procedure_security_definer_fails_closed_as_parse_error() {
    let workspace = Workspace::new("procedure-definer");
    workspace.write(
        "schema.sql",
        "CREATE PROCEDURE bypass_tenant() LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;\n",
    );
    let error = workspace.parse(POLICY_YAML).unwrap_err();
    match error {
        ParseError::Sql { path, message, .. } => {
            assert_eq!(path, PathBuf::from("schema.sql"));
            assert_ne!(message, "");
        }
        other => panic!("expected Sql parse error, got {other:?}"),
    }
}
