//! Cross-file `FastAPI` project resolution tests.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use authproof_ir::{AuthGuard, FieldRef, HttpMethod, PolicySpec, Predicate, QueryOp, WorkspaceIr};
use authproof_parse::{ParseError, discover_project, parse_file_with_schemas, parse_workspace};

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
            "authproof-project-{name}-{}-{}",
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

    fn parse(&self) -> WorkspaceIr {
        let policy = PolicySpec::from_str(POLICY_YAML).unwrap();
        parse_workspace(&self.root, &policy).unwrap()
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

fn realistic_workspace() -> Workspace {
    let workspace = Workspace::new("realistic");
    workspace.write("app/__init__.py", "");
    workspace.write(
        "app/models.py",
        "\
from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class User(Base):
    __tablename__ = \"users\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer)

class Invoice(Base):
    __tablename__ = \"invoices\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer)
    status = Column(String)
",
    );
    workspace.write(
        "app/deps.py",
        "\
from typing import Annotated
from fastapi import Depends
from sqlalchemy.orm import Session
from .models import User

def get_db():
    db = Session()
    try:
        yield db
    finally:
        db.close()

def get_current_user() -> User:
    raise RuntimeError(\"unauthenticated\")

CurrentUser = Annotated[User, Depends(get_current_user)]
DbSession = Annotated[Session, Depends(get_db)]
",
    );
    workspace.write("app/services/__init__.py", "");
    workspace.write(
        "app/services/invoice_service.py",
        "\
from sqlalchemy import select
from ..models import Invoice

def list_invoices_for_org(db, org_id):
    return db.execute(select(Invoice).where(Invoice.org_id == org_id)).scalars().all()
",
    );
    workspace.write("app/routers/__init__.py", "");
    workspace.write(
        "app/routers/invoices.py",
        "\
from fastapi import APIRouter
from sqlalchemy import select
from ..deps import CurrentUser, DbSession
from ..models import Invoice
from ..services.invoice_service import list_invoices_for_org

router = APIRouter()

@router.get(\"/{invoice_id}\")
def get_invoice(invoice_id: int, user: CurrentUser, db: DbSession):
    return db.execute(select(Invoice).where(Invoice.id == invoice_id)).scalar_one_or_none()

@router.get(\"\")
def list_invoices(user: CurrentUser, db: DbSession):
    return list_invoices_for_org(db, user.org_id)
",
    );
    workspace.write(
        "app/main.py",
        "\
from fastapi import FastAPI
from .routers import invoices

def create_app() -> FastAPI:
    app = FastAPI()
    app.include_router(invoices.router, prefix=\"/api/invoices\")
    return app

app = create_app()
",
    );
    workspace.write(
        "migrations/001_init.sql",
        "\
CREATE TABLE users (id integer primary key, org_id integer not null);
CREATE TABLE invoices (id integer primary key, org_id integer not null, status text);
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invoices USING (org_id = current_setting('app.current_org_id')::int);
",
    );
    workspace
}

#[test]
fn realistic_multi_file_fastapi_layout_resolves_routes_and_queries() {
    let workspace = realistic_workspace();
    let ir = workspace.parse();
    assert_eq!(ir.endpoints.len(), 2);

    let list = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "list_invoices")
        .unwrap();
    assert_eq!(list.id, "GET /api/invoices");
    assert_eq!(list.method, HttpMethod::Get);
    assert_eq!(list.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(list.accesses.len(), 1);
    assert_eq!(list.accesses[0].table, "invoices");
    assert_eq!(list.accesses[0].op, QueryOp::Select);
    assert_eq!(
        list.accesses[0].filters,
        vec![Predicate::Eq(
            resource("invoices", "org_id"),
            user_field("org_id")
        )]
    );
    assert!(
        list.unmodeled_notes.is_empty(),
        "list route must be fully modeled: {:?}",
        list.unmodeled_notes
    );

    let get = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "get_invoice")
        .unwrap();
    assert_eq!(get.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(get.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(get.accesses.len(), 1);
    assert_eq!(
        get.accesses[0].filters,
        vec![Predicate::Eq(
            resource("invoices", "id"),
            path_param("invoice_id")
        )]
    );
    assert!(
        get.unmodeled_notes.is_empty(),
        "get route must be fully modeled: {:?}",
        get.unmodeled_notes
    );
}

#[test]
fn single_file_parse_uses_cross_file_context_but_emits_only_target_routes() {
    let workspace = realistic_workspace();
    let policy = PolicySpec::from_str(POLICY_YAML).unwrap();
    let ir = parse_file_with_schemas(
        &workspace.root,
        Path::new("app/routers/invoices.py"),
        &policy,
    )
    .unwrap();
    assert_eq!(ir.endpoints.len(), 2);
    for endpoint in &ir.endpoints {
        assert!(
            endpoint.unmodeled_notes.is_empty(),
            "{} must resolve imported context: {:?}",
            endpoint.id,
            endpoint.unmodeled_notes
        );
    }
    let list = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "list_invoices")
        .unwrap();
    assert_eq!(
        list.accesses[0].filters,
        vec![Predicate::Eq(
            resource("invoices", "org_id"),
            user_field("org_id")
        )]
    );
}

#[test]
fn dynamic_include_target_leaves_router_endpoints_unmodeled() {
    let workspace = Workspace::new("dynamic-include");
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
from fastapi import FastAPI
from routers import router as invoice_router

def make_router():
    return invoice_router

app = FastAPI()
app.include_router(make_router(), prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    let endpoint = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "get_invoice")
        .unwrap();
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("cross-file or dynamic router mounting")),
        "dynamic include must be flagged: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn unresolved_imported_router_leaves_router_endpoints_unmodeled() {
    let workspace = Workspace::new("missing-include");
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
from fastapi import FastAPI
from missing_module import router as invoice_router

app = FastAPI()
app.include_router(invoice_router, prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    let endpoint = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "get_invoice")
        .unwrap();
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("cross-file or dynamic router mounting")),
        "unresolved include must be flagged: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn cyclic_cross_file_includes_are_flagged_not_silently_dropped() {
    let workspace = Workspace::new("cyclic-includes");
    workspace.write(
        "a.py",
        "\
from fastapi import APIRouter
from b import router_b

router_a = APIRouter(prefix=\"/a\")

@router_a.get(\"/item\")
def item():
    return {}

router_a.include_router(router_b)
",
    );
    workspace.write(
        "b.py",
        "\
from fastapi import APIRouter
from a import router_a

router_b = APIRouter(prefix=\"/b\")

router_b.include_router(router_a)
",
    );
    workspace.write(
        "main.py",
        "\
from fastapi import FastAPI
from a import router_a

app = FastAPI()
app.include_router(router_a)
",
    );
    let ir = workspace.parse();
    let endpoint = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "item")
        .unwrap();
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("cyclic include_router")),
        "cycle must be flagged: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn ambiguous_absolute_import_does_not_resolve_to_one_package() {
    let workspace = Workspace::new("ambiguous-import");
    workspace.write(
        "a/models.py",
        "\
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Invoice(Base):
    __tablename__ = \"a_invoices\"
    id = None
",
    );
    workspace.write(
        "b/models.py",
        "\
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Invoice(Base):
    __tablename__ = \"b_invoices\"
    id = None
",
    );
    workspace.write(
        "app.py",
        "\
from fastapi import Depends, FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session
from models import Invoice

app = FastAPI()

@app.get(\"/invoices\")
def list_invoices(db: Session = Depends(get_db), user=Depends(get_current_user)):
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    let ir = workspace.parse();
    let endpoint = &ir.endpoints[0];
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("dynamic query builder")),
        "ambiguous model import must stay unmodeled: {:?}",
        endpoint.unmodeled_notes
    );
    assert!(
        endpoint
            .accesses
            .iter()
            .all(|access| access.table != "a_invoices" && access.table != "b_invoices"),
        "must not guess a package: {:?}",
        endpoint.accesses
    );
}

#[test]
fn unmounted_router_endpoints_are_flagged_unmodeled() {
    let workspace = Workspace::new("unmounted-router");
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
    let ir = workspace.parse();
    let endpoint = &ir.endpoints[0];
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("not mounted on a FastAPI application")),
        "unmounted router must be unmodeled: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn router_rebindings_before_later_uses_are_unmodeled() {
    let workspace = Workspace::new("router-rebinding");
    workspace.write(
        "routers.py",
        "\
from fastapi import APIRouter, FastAPI

router = APIRouter(prefix=\"/admin\")

@router.get(\"/secret\")
def secret():
    return {}

def make_router():
    return APIRouter(prefix=\"/public\")

router = make_router()
app = FastAPI()
app.include_router(router)
",
    );
    let ir = workspace.parse();
    let endpoint = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "secret")
        .unwrap();
    assert!(
        !endpoint.unmodeled_notes.is_empty(),
        "rebound router must not be modeled with stale prefix"
    );
    assert_ne!(endpoint.path, "/admin/secret");
}

#[test]
fn external_helper_chain_beyond_one_hop_stays_unmodeled() {
    let workspace = Workspace::new("helper-chain");
    workspace.write("app/__init__.py", "");
    workspace.write(
        "app/models.py",
        "\
from sqlalchemy import Column, Integer
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Invoice(Base):
    __tablename__ = \"invoices\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer)
",
    );
    workspace.write("app/services/__init__.py", "");
    workspace.write(
        "app/services/b.py",
        "\
from sqlalchemy import select
from ..models import Invoice

def fetch(db, org_id):
    return db.execute(select(Invoice).where(Invoice.org_id == org_id)).all()
",
    );
    workspace.write(
        "app/services/a.py",
        "\
from .b import fetch

def load(db, org_id):
    return fetch(db, org_id)
",
    );
    workspace.write(
        "app/routes.py",
        "\
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from .services.a import load

router = APIRouter()

def get_current_user():
    raise RuntimeError(\"unauthenticated\")

@router.get(\"/invoices\")
def list_invoices(db: Session, user=Depends(get_current_user)):
    return load(db, user.org_id)
",
    );
    workspace.write(
        "app/main.py",
        "\
from fastapi import FastAPI
from .routes import router

app = FastAPI()
app.include_router(router, prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    let endpoint = ir
        .endpoints
        .iter()
        .find(|endpoint| endpoint.handler_name == "list_invoices")
        .unwrap();
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("exceeds one-hop resolution")),
        "two-hop helper must be unmodeled: {:?}",
        endpoint.unmodeled_notes
    );
    assert_eq!(endpoint.accesses.len(), 0);
}

#[test]
fn broken_context_module_does_not_break_single_file_target_but_flags_calls() {
    let workspace = Workspace::new("broken-context");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI
from broken import helper

app = FastAPI()

@app.get(\"/ping\")
def ping():
    return helper()
",
    );
    workspace.write("broken.py", "def broken(:\n");
    let policy = PolicySpec::from_str(POLICY_YAML).unwrap();
    assert!(parse_workspace(&workspace.root, &policy).is_err());
    assert!(
        parse_file_with_schemas(&workspace.root, Path::new("broken.py"), &policy).is_err(),
        "target with syntax errors must still fail"
    );
    let ir = parse_file_with_schemas(&workspace.root, Path::new("app.py"), &policy).unwrap();
    let endpoint = &ir.endpoints[0];
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("helper")),
        "unparsed imported helper must be flagged: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn aliased_annotated_dependencies_keep_their_guards() {
    let workspace = Workspace::new("aliased-deps");
    workspace.write("app/__init__.py", "");
    workspace.write(
        "app/models.py",
        "\
from sqlalchemy import Column, Integer
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Invoice(Base):
    __tablename__ = \"invoices\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer)
",
    );
    workspace.write(
        "app/deps.py",
        "\
from typing import Annotated
from fastapi import Depends
from sqlalchemy.orm import Session

def get_current_user():
    raise RuntimeError(\"unauthenticated\")

def get_db():
    yield Session()

CurrentUser = Annotated[object, Depends(get_current_user)]
DbSession = Annotated[Session, Depends(get_db)]
",
    );
    workspace.write(
        "app/routes.py",
        "\
from fastapi import APIRouter
from sqlalchemy import select
from .deps import CurrentUser as CU, DbSession as DB
from .models import Invoice

router = APIRouter()

@router.get(\"/invoices\")
def list_invoices(user: CU, db: DB):
    return db.execute(select(Invoice).where(Invoice.org_id == user.org_id)).all()
",
    );
    workspace.write(
        "app/main.py",
        "\
from fastapi import FastAPI
from .routes import router

app = FastAPI()
app.include_router(router, prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    let endpoint = &ir.endpoints[0];
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(
        endpoint.accesses[0].filters,
        vec![Predicate::Eq(
            resource("invoices", "org_id"),
            user_field("org_id")
        )]
    );
    assert!(
        endpoint.unmodeled_notes.is_empty(),
        "aliased dependencies must resolve: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn module_qualified_helper_calls_resolve_across_files() {
    let workspace = Workspace::new("qualified-helper");
    workspace.write("app/__init__.py", "");
    workspace.write("app/services/__init__.py", "");
    workspace.write(
        "app/models.py",
        "\
from sqlalchemy import Column, Integer
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Invoice(Base):
    __tablename__ = \"invoices\"
    id = Column(Integer, primary_key=True)
    org_id = Column(Integer)
",
    );
    workspace.write(
        "app/services/invoices.py",
        "\
from sqlalchemy import select
from ..models import Invoice

def list_for_org(db, org_id):
    return db.execute(select(Invoice).where(Invoice.org_id == org_id)).all()
",
    );
    workspace.write(
        "app/routes.py",
        "\
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from .services import invoices as invoice_service

router = APIRouter()

def get_current_user():
    raise RuntimeError(\"unauthenticated\")

@router.get(\"/invoices\")
def list_invoices(db: Session, user=Depends(get_current_user)):
    return invoice_service.list_for_org(db, user.org_id)
",
    );
    workspace.write(
        "app/main.py",
        "\
from fastapi import FastAPI
from .routes import router

app = FastAPI()
app.include_router(router, prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    let endpoint = &ir.endpoints[0];
    assert_eq!(
        endpoint.accesses[0].filters,
        vec![Predicate::Eq(
            resource("invoices", "org_id"),
            user_field("org_id")
        )]
    );
    assert!(
        endpoint.unmodeled_notes.is_empty(),
        "module-qualified helper must resolve: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn package_and_module_name_collision_does_not_resolve() {
    let workspace = Workspace::new("package-collision");
    workspace.write(
        "pkg/__init__.py",
        "\
from fastapi import APIRouter

router = APIRouter(prefix=\"/a\")

@router.get(\"/thing\")
def thing():
    return {}
",
    );
    workspace.write(
        "pkg.py",
        "\
from fastapi import APIRouter

router = APIRouter(prefix=\"/b\")

@router.get(\"/thing\")
def thing():
    return {}
",
    );
    workspace.write(
        "main.py",
        "\
from fastapi import FastAPI
from pkg import router

app = FastAPI()
app.include_router(router, prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    assert_ne!(ir.endpoints.len(), 0);
    for endpoint in &ir.endpoints {
        assert!(
            endpoint.path.starts_with("/a") || endpoint.path.starts_with("/b"),
            "cannot guess ambiguous package mount: {}",
            endpoint.path
        );
        assert!(
            !endpoint.unmodeled_notes.is_empty(),
            "colliding package/module names must stay unmodeled: {}",
            endpoint.id
        );
        assert!(
            endpoint
                .unmodeled_notes
                .iter()
                .any(|note| note.contains("not mounted on a FastAPI application")),
            "unresolved mount must flag unmounted router: {:?}",
            endpoint.unmodeled_notes
        );
    }
}

#[test]
fn reexported_routers_resolve_through_package_init() {
    let workspace = Workspace::new("reexport-router");
    workspace.write("app/__init__.py", "from .routers import router\n");
    workspace.write("app/routers/__init__.py", "from .invoices import router\n");
    workspace.write(
        "app/routers/invoices.py",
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
from fastapi import FastAPI
from app import router

app = FastAPI()
app.include_router(router, prefix=\"/api\")
",
    );
    let ir = workspace.parse();
    assert_eq!(ir.endpoints.len(), 1);
    let endpoint = &ir.endpoints[0];
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert!(
        endpoint.unmodeled_notes.is_empty(),
        "re-exported router must resolve: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn nested_factory_decorated_routes_are_extracted() {
    let workspace = Workspace::new("nested-factory");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

def create_app():
    inner = FastAPI()

    @inner.get(\"/api/secret\")
    def secret():
        return {}

    return inner
",
    );
    let ir = workspace.parse();
    assert_eq!(ir.endpoints.len(), 1, "nested route must be extracted");
    let endpoint = &ir.endpoints[0];
    assert_eq!(endpoint.id, "GET /api/secret");
    assert!(
        endpoint.unmodeled_notes.is_empty(),
        "decorated nested route must be modeled: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn decorated_routes_on_dynamic_receivers_are_unmodeled() {
    let workspace = Workspace::new("dynamic-receiver");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

class Container:
    def __init__(self):
        self.app = FastAPI()

    def setup(self):
        @self.app.get(\"/api/hidden\")
        def hidden():
            return {}
",
    );
    let ir = workspace.parse();
    assert_eq!(ir.endpoints.len(), 1);
    let endpoint = &ir.endpoints[0];
    assert_eq!(endpoint.id, "GET /api/hidden");
    assert!(
        endpoint
            .unmodeled_notes
            .iter()
            .any(|note| note.contains("not a simple identifier")),
        "dynamic receiver must stay unmodeled: {:?}",
        endpoint.unmodeled_notes
    );
}

#[test]
fn imperative_route_registration_is_unmodeled() {
    let workspace = Workspace::new("imperative");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

def list_all():
    return {}

def create():
    return {}

app.add_api_route(\"/api/all\", list_all, methods=[\"GET\", \"POST\"])
app.add_route(\"/api/create\", create)
",
    );
    let ir = workspace.parse();
    let ids: Vec<&str> = ir
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["GET /api/all", "POST /api/all", "GET /api/create"],
        "imperative routes must be surfaced, not dropped"
    );
    for endpoint in &ir.endpoints {
        assert!(
            endpoint
                .unmodeled_notes
                .iter()
                .any(|note| note.contains("add_api_route") || note.contains("add_route")),
            "imperative route {} must be Unmodeled: {:?}",
            endpoint.id,
            endpoint.unmodeled_notes
        );
    }
}

#[test]
fn websocket_routes_are_unmodeled() {
    let workspace = Workspace::new("websocket");
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.websocket(\"/ws/tenant\")
async def tenant_ws(websocket):
    return None

async def other_ws(websocket):
    return None

app.add_api_websocket_route(\"/ws/other\", other_ws)
",
    );
    let ir = workspace.parse();
    let ids: Vec<&str> = ir
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect();
    assert_eq!(ids, vec!["ANY /ws/tenant", "ANY /ws/other"]);
    for endpoint in &ir.endpoints {
        assert!(
            endpoint
                .unmodeled_notes
                .iter()
                .any(|note| note.contains("websocket")),
            "websocket route {} must be Unmodeled: {:?}",
            endpoint.id,
            endpoint.unmodeled_notes
        );
    }
}

#[cfg(unix)]
#[test]
fn single_file_parse_rejects_symlink_escaping_project_root() {
    let workspace = Workspace::new("symlink-escape");
    let outside = Workspace::new("symlink-outside");
    outside.write(
        "secret.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/secret\")
def secret():
    return {}
",
    );
    workspace.write("app.py", "from fastapi import FastAPI\n");
    std::os::unix::fs::symlink(
        outside.root.join("secret.py"),
        workspace.root.join("link.py"),
    )
    .unwrap();
    let policy = PolicySpec::from_str(POLICY_YAML).unwrap();
    let error =
        parse_file_with_schemas(&workspace.root, Path::new("link.py"), &policy).unwrap_err();
    assert!(
        matches!(error, ParseError::OutsideRoot { .. }),
        "expected OutsideRoot, got {error:?}"
    );
}

#[test]
fn discovery_collects_rls_session_gucs_without_trusting_them() {
    let workspace = Workspace::new("discover-rls-gucs");
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (id INT, org_id INT);
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_read ON invoices
    USING (org_id = current_setting('app.org_id')::int);
CREATE POLICY tenant_write ON invoices
    WITH CHECK (org_id = current_setting('app.write_org_id')::int);
ALTER POLICY tenant_read ON invoices
    USING (org_id = current_setting('app.audit_org_id')::int);
",
    );
    let discovery = discover_project(&workspace.root).unwrap();
    assert_eq!(
        discovery.rls_gucs,
        vec!["app.audit_org_id", "app.org_id", "app.write_org_id"]
    );
}
