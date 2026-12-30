//! End-to-end tests for the stdio MCP server.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

use serde_json::{Value, json};
use tempfile::tempdir;

use common::{SAFE_FIXTURE, VULN_FIXTURE, authoof, copy_corpus_files, corpus_dir};

const VULN_ENDPOINT: &str = "GET /api/invoices/{invoice_id}";
const SAFE_ENDPOINT: &str = "GET /api/invoices/{invoice_id}";

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpClient {
    fn spawn(root: &Path) -> Self {
        let mut child = authoof()
            .arg("mcp")
            .arg("--root")
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn authoof mcp");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{}", serde_json::to_string(message).unwrap()).unwrap();
        self.stdin.flush().unwrap();
    }

    fn read_response(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "unexpected EOF from MCP server");
        serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("MCP stdout line is not valid JSON (`{line}`): {error}"))
    }

    fn request(&mut self, message: &Value) -> Value {
        let id = message["id"].clone();
        self.send(message);
        let response = self.read_response();
        assert_eq!(response["jsonrpc"], json!("2.0"));
        assert_eq!(response["id"], id);
        response
    }

    fn initialize(&mut self) -> Value {
        let response = self.request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "authoof-test", "version": "0.1.0" }
            }
        }));
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        response
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: &Value) -> Value {
        let response = self.request(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }));
        assert!(
            response.get("error").is_none(),
            "unexpected error: {response}"
        );
        let result = &response["result"];
        assert_eq!(result["isError"], json!(false), "tool failed: {result}");
        assert_eq!(result["content"][0]["type"], json!("text"));
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    fn finish(mut self) -> String {
        drop(self.stdin);
        let status = self.child.wait().unwrap();
        let mut stderr = String::new();
        self.child
            .stderr
            .as_mut()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(
            status.success(),
            "MCP server exited with {status}: {stderr}"
        );
        stderr
    }
}

fn names(tools_list: &Value) -> Vec<&str> {
    tools_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect()
}

fn assert_vulnerable_verdict(verdict: &Value, cache_hit: bool) {
    assert_eq!(verdict["endpoint_id"], json!(VULN_ENDPOINT));
    assert_eq!(verdict["method"], json!("GET"));
    assert_eq!(verdict["path"], json!("/api/invoices/{invoice_id}"));
    assert_eq!(verdict["handler"], json!("get_invoice"));
    assert_eq!(verdict["file"], json!("app.py"));
    assert_eq!(verdict["outcome"], json!("proven_violation"));
    assert_eq!(verdict["rule_id"], json!("tenant-isolation"));
    assert!(
        verdict["summary"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert_eq!(verdict["counter_example"]["user_org_id"], json!(1));
    assert_eq!(verdict["counter_example"]["resource_org_id"], json!(2));
    assert!(
        verdict["counter_example_text"]
            .as_str()
            .unwrap()
            .contains("org_id=2")
    );
    assert!(verdict["remediation"].as_str().unwrap().contains("org"));
    assert_eq!(verdict["cache_hit"], json!(cache_hit));
}

#[test]
fn mcp_lifecycle_verifies_vulnerable_file_and_hits_cache() {
    let mut client = McpClient::spawn(&corpus_dir(VULN_FIXTURE));
    let init = client.initialize();
    assert_eq!(init["result"]["protocolVersion"], json!("2025-06-18"));
    assert_eq!(
        init["result"]["capabilities"],
        json!({ "tools": { "listChanged": false } })
    );
    assert_eq!(init["result"]["serverInfo"]["name"], json!("authoof"));
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        json!(env!("CARGO_PKG_VERSION"))
    );

    // The initialized notification produces no response, so ping is the next frame.
    let ping = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    }));
    assert_eq!(ping["result"], json!({}));

    let tools = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list"
    }));
    assert_eq!(
        names(&tools),
        vec![
            "verify_workspace",
            "verify_file",
            "list_unmodeled",
            "generate_regression_test"
        ]
    );
    let descriptions = tools["result"]["tools"].as_array().unwrap();
    assert!(descriptions.iter().all(|tool| {
        tool["description"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    }));

    let first = client.call_tool(4, "verify_file", &json!({ "path": "app.py" }));
    assert_eq!(first["summary"]["total"], json!(1));
    assert_eq!(first["summary"]["proven_safe"], json!(0));
    assert_eq!(first["summary"]["violations"], json!(1));
    assert_eq!(first["summary"]["unmodeled"], json!(0));
    assert_eq!(first["summary"]["coverage_percent"], json!(100.0));
    assert_eq!(first["cache"], json!({ "hits": 0, "misses": 1 }));
    assert_vulnerable_verdict(&first["verdicts"][0], false);

    let second = client.call_tool(5, "verify_file", &json!({ "path": "app.py" }));
    assert_eq!(second["cache"], json!({ "hits": 1, "misses": 0 }));
    assert_vulnerable_verdict(&second["verdicts"][0], true);
    assert_eq!(
        second["verdicts"][0]["counter_example"],
        first["verdicts"][0]["counter_example"]
    );
    let cached_duration = second["duration_ms"].as_u64().unwrap();
    assert!(
        cached_duration < 50,
        "cached verify_file took {cached_duration}ms"
    );

    let generated = client.call_tool(
        6,
        "generate_regression_test",
        &json!({ "endpoint_id": VULN_ENDPOINT }),
    );
    assert_eq!(generated["generated"], json!(true));
    assert_eq!(generated["outcome"], json!("proven_violation"));
    assert_eq!(generated["rule_id"], json!("tenant-isolation"));
    assert_eq!(generated["cache_hit"], json!(true));
    assert_eq!(generated["filename"], json!("test_authoof_regressions.py"));
    let test = generated["test"].as_str().unwrap();
    assert!(test.contains("def test_get_api_invoices_invoice_id_tenant_isolation"));
    assert!(test.contains("assert response.status_code in (403, 404)"));

    let unmodeled = client.call_tool(7, "list_unmodeled", &json!({}));
    assert_eq!(unmodeled["count"], json!(0));
    assert_eq!(unmodeled["unmodeled"], json!([]));
    assert_eq!(unmodeled["cache"], json!({ "hits": 1, "misses": 0 }));

    let stderr = client.finish();
    assert!(stderr.is_empty(), "unexpected MCP diagnostics: {stderr}");
}

#[test]
fn mcp_verify_file_reports_safe_fixture_without_counter_example() {
    let mut client = McpClient::spawn(&corpus_dir(SAFE_FIXTURE));
    client.initialize();

    let first = client.call_tool(2, "verify_file", &json!({ "path": "app.py" }));
    assert_eq!(first["summary"]["total"], json!(1));
    assert_eq!(first["summary"]["proven_safe"], json!(1));
    assert_eq!(first["summary"]["violations"], json!(0));
    assert_eq!(first["summary"]["unmodeled"], json!(0));
    assert_eq!(first["summary"]["coverage_percent"], json!(100.0));
    assert_eq!(first["cache"], json!({ "hits": 0, "misses": 1 }));
    let verdict = &first["verdicts"][0];
    assert_eq!(verdict["endpoint_id"], json!(SAFE_ENDPOINT));
    assert_eq!(verdict["outcome"], json!("proven_safe"));
    assert!(verdict["rule_id"].is_null());
    assert!(verdict["counter_example"].is_null());
    assert!(verdict["counter_example_text"].is_null());
    assert!(verdict["remediation"].is_null());
    assert_eq!(verdict["cache_hit"], json!(false));

    let second = client.call_tool(3, "verify_file", &json!({ "path": "./app.py" }));
    assert_eq!(second["cache"], json!({ "hits": 1, "misses": 0 }));
    assert_eq!(second["verdicts"][0]["cache_hit"], json!(true));
    assert_eq!(second["verdicts"][0]["outcome"], json!("proven_safe"));
    assert!(second["duration_ms"].as_u64().unwrap() < 50);

    let generated = client.call_tool(
        4,
        "generate_regression_test",
        &json!({ "endpoint_id": SAFE_ENDPOINT }),
    );
    assert_eq!(generated["generated"], json!(false));
    assert_eq!(generated["outcome"], json!("proven_safe"));
    assert!(generated["test"].is_null());
    assert!(
        generated["message"]
            .as_str()
            .unwrap()
            .contains("proven safe")
    );

    let stderr = client.finish();
    assert!(stderr.is_empty(), "unexpected MCP diagnostics: {stderr}");
}

#[test]
fn mcp_lists_unmodeled_endpoints_and_validates_tool_arguments() {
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

    let mut client = McpClient::spawn(temp.path());
    client.initialize();

    let listed = client.call_tool(2, "list_unmodeled", &json!({}));
    assert_eq!(listed["count"], json!(1));
    let item = &listed["unmodeled"][0];
    assert_eq!(item["endpoint_id"], json!(VULN_ENDPOINT));
    assert_eq!(item["file"], json!("app.py"));
    assert_eq!(item["line"], json!(52));
    assert_eq!(item["location"], json!("app.py:52"));
    assert!(item["reason"].as_str().unwrap().contains("dynamic raw SQL"));
    assert!(
        item["remediation"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert_eq!(item["cache_hit"], json!(false));
    assert_eq!(listed["cache"], json!({ "hits": 0, "misses": 1 }));

    let missing_path = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "verify_file", "arguments": {} }
    }));
    assert_eq!(missing_path["error"]["code"], json!(-32602));
    assert!(
        missing_path["error"]["message"]
            .as_str()
            .unwrap()
            .contains("path")
    );

    let unknown_tool = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "does_not_exist", "arguments": {} }
    }));
    assert_eq!(unknown_tool["error"]["code"], json!(-32602));
    assert!(
        unknown_tool["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown tool")
    );

    let unknown_endpoint = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "generate_regression_test",
            "arguments": { "endpoint_id": "GET /missing" }
        }
    }));
    assert_eq!(unknown_endpoint["result"]["isError"], json!(true));
    assert!(
        unknown_endpoint["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not found")
    );

    let unknown_method = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "resources/list"
    }));
    assert_eq!(unknown_method["error"]["code"], json!(-32601));

    let stderr = client.finish();
    assert!(stderr.is_empty(), "unexpected MCP diagnostics: {stderr}");
}

#[test]
fn mcp_rejects_unknown_tool_arguments() {
    let mut client = McpClient::spawn(&corpus_dir(SAFE_FIXTURE));
    client.initialize();

    let cases = [
        (
            "verify_workspace",
            json!({ "unexpected": true }),
            "unexpected",
        ),
        (
            "verify_file",
            json!({ "path": "app.py", "extra": 1 }),
            "extra",
        ),
        (
            "list_unmodeled",
            json!({ "unexpected": true }),
            "unexpected",
        ),
        (
            "generate_regression_test",
            json!({ "endpoint_id": SAFE_ENDPOINT, "extra": 1 }),
            "extra",
        ),
    ];
    for (index, (tool, arguments, key)) in cases.iter().enumerate() {
        let response = client.request(&json!({
            "jsonrpc": "2.0",
            "id": index + 3,
            "method": "tools/call",
            "params": { "name": tool, "arguments": arguments }
        }));
        assert_eq!(
            response["error"]["code"],
            json!(-32602),
            "tool `{tool}` accepted undeclared argument: {response}"
        );
        let message = response["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("unknown argument") && message.contains(key),
            "unexpected message for `{tool}`: {message}"
        );
    }

    let stderr = client.finish();
    assert!(stderr.is_empty(), "unexpected MCP diagnostics: {stderr}");
}

#[test]
fn mcp_verify_file_resolves_cross_file_router_models_and_dependencies() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    for dir in ["app", "app/routers"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("app/__init__.py"), "").unwrap();
    fs::write(root.join("app/routers/__init__.py"), "").unwrap();
    fs::write(
        root.join("authoof.yaml"),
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
    )
    .unwrap();
    fs::write(
        root.join("schema.sql"),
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
    )
    .unwrap();
    fs::write(
        root.join("app/models.py"),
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
    )
    .unwrap();
    fs::write(
        root.join("app/deps.py"),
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
    )
    .unwrap();
    fs::write(
        root.join("app/routers/invoices.py"),
        "\
from fastapi import APIRouter, Depends
from sqlalchemy import select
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
    return db.execute(
        select(Invoice).where(
            Invoice.id == invoice_id,
            Invoice.org_id == user.org_id,
            Invoice.owner_id == user.id,
        )
    ).all()
",
    )
    .unwrap();
    fs::write(
        root.join("app/main.py"),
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
    )
    .unwrap();

    let mut client = McpClient::spawn(root);
    client.initialize();
    let result = client.call_tool(
        2,
        "verify_file",
        &json!({ "path": "app/routers/invoices.py" }),
    );
    assert_eq!(result["summary"]["total"], json!(1));
    assert_eq!(result["summary"]["proven_safe"], json!(1));
    assert_eq!(result["summary"]["violations"], json!(0));
    assert_eq!(result["summary"]["unmodeled"], json!(0));
    assert_eq!(result["summary"]["coverage_percent"], json!(100.0));
    let verdict = &result["verdicts"][0];
    assert_eq!(
        verdict["endpoint_id"],
        json!("GET /api/invoices/{invoice_id}")
    );
    assert_eq!(verdict["outcome"], json!("proven_safe"));
    assert!(
        verdict["remediation"].is_null(),
        "safe cross-file endpoint must not suggest remediation: {verdict}"
    );
    let stderr = client.finish();
    assert!(stderr.is_empty(), "unexpected MCP diagnostics: {stderr}");
}
