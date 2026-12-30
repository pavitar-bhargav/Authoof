//! Snapshot tests for generated SMT-LIB2 scripts on representative IR shapes.
//!
//! These fixtures mirror the corresponding corpus applications without
//! depending on `authproof-parse`, preserving the one-way crate graph.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::PathBuf;

use authproof_ir::{
    AuthGuard, DataAccess, EndpointIr, FieldRef, HttpMethod, PolicySpec, Predicate, QueryOp,
    RlsPolicy, RouteRule, SourceSpan, TableSchema, TenantTableRule, WorkspaceIr,
};
use authproof_smt::{CompiledScript, compile_endpoint_scripts};

const TIMEOUT_MS: u64 = 2000;

#[test]
fn snapshot_vuln_01() {
    let policy = base_policy("invoices", false, "/api/invoices/*", HttpMethod::Get);
    let endpoint = EndpointIr {
        id: "GET /api/invoices/{invoice_id}".to_owned(),
        method: HttpMethod::Get,
        path: "/api/invoices/{invoice_id}".to_owned(),
        handler_name: "get_invoice".to_owned(),
        guards: vec![AuthGuard::RequiresAuth],
        accesses: vec![access(
            "invoices",
            QueryOp::Select,
            vec![eq(resource("invoices", "id"), path_param("invoice_id"))],
            false,
            59,
        )],
        span: span(51),
        unmodeled_notes: Vec::new(),
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    };
    let workspace = workspace_with(
        &endpoint,
        vec![table(
            "invoices",
            &["id", "org_id", "owner_id", "status"],
            false,
            Vec::new(),
        )],
    );
    let scripts = compile_endpoint_scripts(&endpoint, &workspace, &policy, TIMEOUT_MS);
    assert_eq!(scripts.len(), 4);
    insta::assert_snapshot!("vuln_01", render(&scripts));
}

#[test]
fn snapshot_vuln_04() {
    let policy = base_policy("invoices", false, "/api/invoices", HttpMethod::Post);
    let endpoint = EndpointIr {
        id: "POST /api/invoices".to_owned(),
        method: HttpMethod::Post,
        path: "/api/invoices".to_owned(),
        handler_name: "create_invoice".to_owned(),
        guards: vec![AuthGuard::RequiresAuth],
        accesses: vec![access(
            "invoices",
            QueryOp::Insert,
            vec![
                eq(resource("invoices", "org_id"), body_field("org_id")),
                eq(resource("invoices", "owner_id"), body_field("owner_id")),
                eq(
                    resource("invoices", "amount_cents"),
                    body_field("amount_cents"),
                ),
            ],
            false,
            71,
        )],
        span: span(64),
        unmodeled_notes: Vec::new(),
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    };
    let workspace = workspace_with(
        &endpoint,
        vec![table(
            "invoices",
            &["id", "org_id", "owner_id", "amount_cents"],
            false,
            Vec::new(),
        )],
    );
    let scripts = compile_endpoint_scripts(&endpoint, &workspace, &policy, TIMEOUT_MS);
    assert_eq!(scripts.len(), 4);
    insta::assert_snapshot!("vuln_04", render(&scripts));
}

#[test]
fn snapshot_vuln_07() {
    let policy = base_policy("documents", true, "/api/documents/*", HttpMethod::Get);
    let endpoint = EndpointIr {
        id: "GET /api/documents/{document_id}".to_owned(),
        method: HttpMethod::Get,
        path: "/api/documents/{document_id}".to_owned(),
        handler_name: "get_document".to_owned(),
        guards: vec![AuthGuard::RequiresAuth],
        accesses: vec![access(
            "documents",
            QueryOp::Select,
            vec![
                eq(resource("documents", "id"), path_param("document_id")),
                eq(resource("documents", "org_id"), user_field("org_id")),
            ],
            true,
            63,
        )],
        span: span(55),
        unmodeled_notes: Vec::new(),
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    };
    let workspace = workspace_with(
        &endpoint,
        vec![table(
            "documents",
            &["id", "org_id", "owner_id", "title"],
            true,
            vec![tenant_policy("documents_tenant_isolation", "documents")],
        )],
    );
    let scripts = compile_endpoint_scripts(&endpoint, &workspace, &policy, TIMEOUT_MS);
    assert_eq!(scripts.len(), 6);
    insta::assert_snapshot!("vuln_07", render(&scripts));
}

#[test]
fn snapshot_safe_01() {
    let policy = base_policy("invoices", false, "/api/invoices/*", HttpMethod::Get);
    let endpoint = EndpointIr {
        id: "GET /api/invoices/{invoice_id}".to_owned(),
        method: HttpMethod::Get,
        path: "/api/invoices/{invoice_id}".to_owned(),
        handler_name: "get_invoice".to_owned(),
        guards: vec![AuthGuard::RequiresAuth],
        accesses: vec![access(
            "invoices",
            QueryOp::Select,
            vec![
                eq(resource("invoices", "id"), path_param("invoice_id")),
                eq(resource("invoices", "org_id"), user_field("org_id")),
            ],
            false,
            57,
        )],
        span: span(52),
        unmodeled_notes: Vec::new(),
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    };
    let workspace = workspace_with(
        &endpoint,
        vec![table(
            "invoices",
            &["id", "org_id", "owner_id", "status"],
            false,
            Vec::new(),
        )],
    );
    let scripts = compile_endpoint_scripts(&endpoint, &workspace, &policy, TIMEOUT_MS);
    assert_eq!(scripts.len(), 4);
    insta::assert_snapshot!("safe_01", render(&scripts));
}

#[test]
fn snapshot_safe_07() {
    let policy = base_policy("notes", true, "/api/notes/*", HttpMethod::Get);
    let endpoint = EndpointIr {
        id: "GET /api/notes/{note_id}".to_owned(),
        method: HttpMethod::Get,
        path: "/api/notes/{note_id}".to_owned(),
        handler_name: "get_note".to_owned(),
        guards: vec![AuthGuard::RequiresAuth],
        accesses: vec![access(
            "notes",
            QueryOp::Select,
            vec![
                eq(resource("notes", "id"), path_param("note_id")),
                eq(resource("notes", "org_id"), user_field("org_id")),
            ],
            false,
            63,
        )],
        span: span(54),
        unmodeled_notes: Vec::new(),
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    };
    let workspace = workspace_with(
        &endpoint,
        vec![table(
            "notes",
            &["id", "org_id", "owner_id", "body"],
            true,
            vec![tenant_policy("notes_tenant_isolation", "notes")],
        )],
    );
    let scripts = compile_endpoint_scripts(&endpoint, &workspace, &policy, TIMEOUT_MS);
    assert_eq!(scripts.len(), 5);
    insta::assert_snapshot!("safe_07", render(&scripts));
}

fn render(scripts: &[CompiledScript]) -> String {
    let mut out = String::new();
    for (index, script) in scripts.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str("=== ");
        out.push_str(&script.label);
        out.push_str(" ===\n");
        out.push_str(&script.script);
    }
    out
}

fn span(line: usize) -> SourceSpan {
    SourceSpan {
        file: PathBuf::from("app.py"),
        line,
        column: 1,
        byte_start: 0,
        byte_end: 0,
    }
}

fn eq(left: FieldRef, right: FieldRef) -> Predicate {
    Predicate::Eq(left, right)
}

fn resource(table: &str, column: &str) -> FieldRef {
    FieldRef::ResourceField {
        table: table.to_owned(),
        column: column.to_owned(),
    }
}

fn user_field(name: &str) -> FieldRef {
    FieldRef::UserField(name.to_owned())
}

fn path_param(name: &str) -> FieldRef {
    FieldRef::PathParam(name.to_owned())
}

fn body_field(name: &str) -> FieldRef {
    FieldRef::RequestBodyField(name.to_owned())
}

fn access(
    table: &str,
    op: QueryOp,
    filters: Vec<Predicate>,
    uses_service_role: bool,
    line: usize,
) -> DataAccess {
    DataAccess {
        table: table.to_owned(),
        op,
        filters,
        uses_service_role,
        is_raw_dynamic_sql: false,
        span: span(line),
    }
}

fn base_policy(table: &str, require_rls: bool, route_path: &str, method: HttpMethod) -> PolicySpec {
    PolicySpec {
        version: 1,
        roles: vec!["member".to_owned(), "admin".to_owned()],
        admin_role: Some("admin".to_owned()),
        role_hierarchy: Vec::new(),
        tenant_tables: vec![TenantTableRule {
            table: table.to_owned(),
            tenant_column: "org_id".to_owned(),
            owner_column: Some("owner_id".to_owned()),
            require_rls,
        }],
        route_rules: vec![RouteRule {
            path: route_path.to_owned(),
            methods: vec![method],
            required_roles: vec!["member".to_owned(), "admin".to_owned()],
            allow_public: false,
        }],
        custom_invariants: Vec::new(),
        custom_guards: Vec::new(),
        trusted_session_gucs: Vec::new(),
    }
}

fn table(name: &str, columns: &[&str], rls_enabled: bool, policies: Vec<RlsPolicy>) -> TableSchema {
    TableSchema {
        name: name.to_owned(),
        columns: columns.iter().map(|column| (*column).to_owned()).collect(),
        rls_enabled,
        rls_forced: false,
        policies,
        span: SourceSpan {
            file: PathBuf::from("schema.sql"),
            line: 1,
            column: 1,
            byte_start: 0,
            byte_end: 0,
        },
    }
}

fn tenant_policy(name: &str, table: &str) -> RlsPolicy {
    let expression = eq(resource(table, "org_id"), user_field("org_id"));
    RlsPolicy {
        name: name.to_owned(),
        table: table.to_owned(),
        command: QueryOp::All,
        using_expr: Some(expression.clone()),
        with_check_expr: Some(expression),
        is_permissive: true,
        roles: Vec::new(),
        span: SourceSpan {
            file: PathBuf::from("schema.sql"),
            line: 16,
            column: 1,
            byte_start: 0,
            byte_end: 0,
        },
    }
}

fn workspace_with(endpoint: &EndpointIr, tables: Vec<TableSchema>) -> WorkspaceIr {
    WorkspaceIr {
        endpoints: vec![endpoint.clone()],
        tables,
        security_definer_functions: Vec::new(),
    }
}
