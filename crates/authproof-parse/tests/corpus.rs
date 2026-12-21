//! Extraction assertions for every ground-truth corpus fixture.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::path::{Path, PathBuf};

use authproof_ir::{
    AuthGuard, EndpointIr, FieldRef, HttpMethod, LiteralValue, PolicySpec, Predicate, QueryOp,
    SessionGucValue, TableSchema, WorkspaceIr,
};
use authproof_parse::parse_workspace;

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/corpus");

fn parse_fixture(name: &str) -> WorkspaceIr {
    let root = Path::new(CORPUS).join(name);
    let yaml = fs::read_to_string(root.join("authproof.yaml")).unwrap();
    let policy = PolicySpec::from_str(&yaml).unwrap();
    let ir = parse_workspace(&root, &policy).unwrap();
    for endpoint in &ir.endpoints {
        assert!(
            endpoint.unmodeled_notes.is_empty(),
            "{}: unexpected notes {:?}",
            name,
            endpoint.unmodeled_notes
        );
        for access in &endpoint.accesses {
            assert!(
                !access.is_raw_dynamic_sql,
                "{}: unexpected dynamic access in {}",
                name, endpoint.id
            );
        }
    }
    ir
}

fn only_endpoint(ir: &WorkspaceIr) -> &EndpointIr {
    assert_eq!(ir.endpoints.len(), 1);
    &ir.endpoints[0]
}

fn table<'a>(ir: &'a WorkspaceIr, name: &str) -> &'a TableSchema {
    ir.tables
        .iter()
        .find(|table| table.name == name)
        .unwrap_or_else(|| panic!("missing table {name}"))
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

fn body_field(field: &str) -> FieldRef {
    FieldRef::RequestBodyField(field.to_owned())
}

fn literal(value: LiteralValue) -> FieldRef {
    FieldRef::Literal(value)
}

fn eq(left: FieldRef, right: FieldRef) -> Predicate {
    Predicate::Eq(left, right)
}

fn assert_span_file(endpoint: &EndpointIr, file: &str) {
    assert_eq!(endpoint.span.file, PathBuf::from(file));
    assert_eq!(endpoint.span.column, 1);
    assert!(endpoint.span.line > 0);
    for access in &endpoint.accesses {
        assert_eq!(access.span.file, PathBuf::from(file));
        assert!(access.span.line > 0);
    }
}

#[test]
fn safe_01_sqlalchemy2_select_scoped() {
    let ir = parse_fixture("safe_01_sqlalchemy2_select_scoped");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(endpoint.method, HttpMethod::Get);
    assert_eq!(endpoint.path, "/api/invoices/{invoice_id}");
    assert_eq!(endpoint.handler_name, "get_invoice");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.span.file, PathBuf::from("app.py"));
    assert_eq!(endpoint.span.line, 52);

    assert_eq!(endpoint.accesses.len(), 1);
    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert!(!access.uses_service_role);
    assert_eq!(access.span.line, 57);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("invoices", "id"), path_param("invoice_id")),
            eq(resource("invoices", "org_id"), user_field("org_id")),
        ]
    );

    let names: Vec<&str> = ir.tables.iter().map(|table| table.name.as_str()).collect();
    assert_eq!(names, vec!["invoices", "users"]);
    assert_eq!(
        table(&ir, "invoices").columns,
        vec!["id", "org_id", "owner_id", "status"]
    );
    assert_eq!(table(&ir, "users").columns, vec!["id", "org_id", "role"]);
}

#[test]
fn safe_02_sqlalchemy1_query_filter_scoped() {
    let ir = parse_fixture("safe_02_sqlalchemy1_query_filter_scoped");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices");
    assert_eq!(endpoint.method, HttpMethod::Get);
    assert_eq!(endpoint.handler_name, "list_invoices");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 56);
    assert_eq!(
        access.filters,
        vec![eq(resource("invoices", "org_id"), user_field("org_id"))]
    );
}

#[test]
fn safe_03_role_gated_admin_route() {
    let ir = parse_fixture("safe_03_role_gated_admin_route");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "DELETE /api/admin/users/{user_id}");
    assert_eq!(endpoint.method, HttpMethod::Delete);
    assert_eq!(endpoint.handler_name, "delete_user");
    assert_eq!(
        endpoint.guards,
        vec![AuthGuard::RequiresRole(vec!["admin".to_owned()])]
    );
    assert_eq!(endpoint.accesses.len(), 2);

    let lookup = &endpoint.accesses[0];
    assert_eq!(lookup.table, "users");
    assert_eq!(lookup.op, QueryOp::Select);
    assert_eq!(lookup.span.line, 57);
    assert_eq!(
        lookup.filters,
        vec![eq(resource("users", "id"), path_param("user_id"))]
    );

    let deletion = &endpoint.accesses[1];
    assert_eq!(deletion.table, "users");
    assert_eq!(deletion.op, QueryOp::Delete);
    assert_eq!(deletion.span.line, 60);
    assert_eq!(
        deletion.filters,
        vec![eq(resource("users", "id"), path_param("user_id"))]
    );
}

#[test]
fn safe_04_router_level_admin_dependency() {
    let ir = parse_fixture("safe_04_router_level_admin_dependency");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/admin/audit-log");
    assert_eq!(endpoint.path, "/api/admin/audit-log");
    assert_eq!(endpoint.handler_name, "list_audit_log");
    assert_eq!(
        endpoint.guards,
        vec![AuthGuard::RequiresRole(vec!["admin".to_owned()])]
    );
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "audit_events");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.filters, Vec::new());
    assert_eq!(access.span.line, 62);
}

#[test]
fn safe_05_tenant_filter_helper_function() {
    let ir = parse_fixture("safe_05_tenant_filter_helper_function");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 61);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("invoices", "org_id"), user_field("org_id")),
            eq(resource("invoices", "id"), path_param("invoice_id")),
        ]
    );
}

#[test]
fn safe_06_public_catalog_endpoint() {
    let ir = parse_fixture("safe_06_public_catalog_endpoint");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/catalog");
    assert_eq!(endpoint.handler_name, "get_catalog");
    assert_eq!(endpoint.guards, Vec::new());
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "catalog_items");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.filters, Vec::new());
    assert_eq!(
        table(&ir, "catalog_items").columns,
        vec!["id", "sku", "name"]
    );
}

#[test]
fn safe_07_postgres_rls_enforced() {
    let ir = parse_fixture("safe_07_postgres_rls_enforced");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/notes/{note_id}");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);
    assert_eq!(endpoint.session_gucs.len(), 1);
    assert_eq!(endpoint.session_gucs[0].name, "app.org_id");
    assert_eq!(
        endpoint.session_gucs[0].value,
        SessionGucValue::UserField("org_id".to_owned())
    );

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "notes");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 63);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("notes", "id"), path_param("note_id")),
            eq(resource("notes", "org_id"), user_field("org_id")),
        ]
    );

    let notes = table(&ir, "notes");
    assert!(notes.rls_enabled);
    assert!(!notes.rls_forced);
    assert_eq!(notes.columns, vec!["id", "org_id", "owner_id", "body"]);
    assert_eq!(notes.policies.len(), 1);
    let policy = &notes.policies[0];
    assert_eq!(policy.name, "notes_tenant_isolation");
    assert_eq!(policy.table, "notes");
    assert_eq!(policy.command, QueryOp::All);
    assert!(policy.is_permissive);
    assert_eq!(policy.span.file, PathBuf::from("schema.sql"));
    assert_eq!(policy.span.line, 16);
    let expected = eq(
        resource("notes", "org_id"),
        FieldRef::Guc("app.org_id".to_owned()),
    );
    assert_eq!(policy.using_expr, Some(expected.clone()));
    assert_eq!(policy.with_check_expr, Some(expected));
    assert!(!table(&ir, "users").rls_enabled);
}

#[test]
fn safe_08_compound_and_predicate() {
    let ir = parse_fixture("safe_08_compound_and_predicate");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 60);
    assert_eq!(
        access.filters,
        vec![Predicate::And(vec![
            eq(resource("invoices", "id"), path_param("invoice_id")),
            eq(resource("invoices", "org_id"), user_field("org_id")),
        ])]
    );
}

#[test]
fn safe_09_filter_by_scoped_lookup() {
    let ir = parse_fixture("safe_09_filter_by_scoped_lookup");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 58);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("invoices", "id"), path_param("invoice_id")),
            eq(resource("invoices", "org_id"), user_field("org_id")),
        ]
    );
}

#[test]
fn safe_10_multi_role_allowed_endpoint() {
    let ir = parse_fixture("safe_10_multi_role_allowed_endpoint");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/billing/reports");
    assert_eq!(endpoint.handler_name, "list_billing_reports");
    assert_eq!(
        endpoint.guards,
        vec![AuthGuard::RequiresAnyRole(vec![
            "admin".to_owned(),
            "billing_manager".to_owned(),
        ])]
    );
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "billing_reports");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 67);
    assert_eq!(
        access.filters,
        vec![eq(
            resource("billing_reports", "org_id"),
            user_field("org_id")
        )]
    );
}

#[test]
fn vuln_01_missing_org_filter_invoice_get() {
    let ir = parse_fixture("vuln_01_missing_org_filter_invoice_get");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 59);
    assert_eq!(
        access.filters,
        vec![eq(resource("invoices", "id"), path_param("invoice_id"))]
    );
}

#[test]
fn vuln_02_missing_admin_role_delete_subscription() {
    let ir = parse_fixture("vuln_02_missing_admin_role_delete_subscription");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "DELETE /api/billing/subscription");
    assert_eq!(endpoint.handler_name, "cancel_subscription");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 2);

    let lookup = &endpoint.accesses[0];
    assert_eq!(lookup.table, "subscriptions");
    assert_eq!(lookup.op, QueryOp::Select);
    assert_eq!(lookup.span.line, 57);
    assert_eq!(
        lookup.filters,
        vec![eq(
            resource("subscriptions", "org_id"),
            user_field("org_id")
        )]
    );

    let update = &endpoint.accesses[1];
    assert_eq!(update.table, "subscriptions");
    assert_eq!(update.op, QueryOp::Update);
    assert_eq!(update.span.line, 62);
    assert_eq!(
        update.filters,
        vec![eq(
            resource("subscriptions", "org_id"),
            user_field("org_id")
        )]
    );
}

#[test]
fn vuln_03_unauthenticated_tenant_data() {
    let ir = parse_fixture("vuln_03_unauthenticated_tenant_data");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/customers");
    assert_eq!(endpoint.handler_name, "list_customers");
    assert_eq!(endpoint.guards, Vec::new());
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "customers");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.filters, Vec::new());
    assert!(!access.uses_service_role);
}

#[test]
fn vuln_04_tenant_id_from_request_body() {
    let ir = parse_fixture("vuln_04_tenant_id_from_request_body");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "POST /api/invoices");
    assert_eq!(endpoint.method, HttpMethod::Post);
    assert_eq!(endpoint.handler_name, "create_invoice");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Insert);
    assert_eq!(access.span.line, 71);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("invoices", "org_id"), body_field("org_id")),
            eq(resource("invoices", "owner_id"), body_field("owner_id")),
            eq(
                resource("invoices", "amount_cents"),
                body_field("amount_cents")
            ),
        ]
    );
}

#[test]
fn vuln_05_missing_tenant_predicate_status_filter() {
    let ir = parse_fixture("vuln_05_missing_tenant_predicate_status_filter");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/invoices/{invoice_id}");
    assert_eq!(endpoint.handler_name, "get_paid_invoice");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "invoices");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 59);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("invoices", "id"), path_param("invoice_id")),
            eq(
                resource("invoices", "status"),
                literal(LiteralValue::String("paid".to_owned())),
            ),
        ]
    );
}

#[test]
fn vuln_06_missing_rls_enable() {
    let ir = parse_fixture("vuln_06_missing_rls_enable");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/ledger/{entry_id}");
    assert_eq!(endpoint.handler_name, "get_ledger_entry");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "ledger_entries");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 56);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("ledger_entries", "id"), path_param("entry_id")),
            eq(resource("ledger_entries", "org_id"), user_field("org_id")),
        ]
    );

    let ledger = table(&ir, "ledger_entries");
    assert!(!ledger.rls_enabled);
    assert!(!ledger.rls_forced);
    assert_eq!(ledger.policies, Vec::new());
}

#[test]
fn vuln_07_service_role_bypasses_rls() {
    let ir = parse_fixture("vuln_07_service_role_bypasses_rls");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/documents/{document_id}");
    assert_eq!(endpoint.handler_name, "get_document");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "documents");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 63);
    assert!(access.uses_service_role);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("documents", "id"), path_param("document_id")),
            eq(resource("documents", "org_id"), user_field("org_id")),
        ]
    );

    let documents = table(&ir, "documents");
    assert!(documents.rls_enabled);
    assert_eq!(documents.policies.len(), 1);
    assert_eq!(documents.policies[0].name, "documents_tenant_isolation");
}

#[test]
fn vuln_08_permissive_rls_policy() {
    let ir = parse_fixture("vuln_08_permissive_rls_policy");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/projects/{project_id}");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "projects");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.span.line, 56);
    assert_eq!(
        access.filters,
        vec![
            eq(resource("projects", "id"), path_param("project_id")),
            eq(resource("projects", "org_id"), user_field("org_id")),
        ]
    );

    let projects = table(&ir, "projects");
    assert!(projects.rls_enabled);
    assert_eq!(projects.policies.len(), 1);
    let policy = &projects.policies[0];
    assert_eq!(policy.name, "projects_allow_all");
    assert_eq!(policy.command, QueryOp::All);
    assert!(policy.is_permissive);
    assert_eq!(policy.using_expr, Some(Predicate::Const(true)));
    assert_eq!(policy.with_check_expr, Some(Predicate::Const(true)));
}

#[test]
fn vuln_09_update_missing_owner_and_org_filter() {
    let ir = parse_fixture("vuln_09_update_missing_owner_and_org_filter");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "PUT /api/invoices/{invoice_id}");
    assert_eq!(endpoint.method, HttpMethod::Put);
    assert_eq!(endpoint.handler_name, "update_invoice");
    assert_eq!(endpoint.guards, vec![AuthGuard::RequiresAuth]);
    assert_eq!(endpoint.accesses.len(), 2);

    let lookup = &endpoint.accesses[0];
    assert_eq!(lookup.table, "invoices");
    assert_eq!(lookup.op, QueryOp::Select);
    assert_eq!(lookup.span.line, 65);
    assert_eq!(
        lookup.filters,
        vec![eq(resource("invoices", "id"), path_param("invoice_id"))]
    );

    let update = &endpoint.accesses[1];
    assert_eq!(update.table, "invoices");
    assert_eq!(update.op, QueryOp::Update);
    assert_eq!(update.span.line, 68);
    assert_eq!(
        update.filters,
        vec![eq(resource("invoices", "id"), path_param("invoice_id"))]
    );
}

#[test]
fn vuln_10_router_missing_auth_nested_admin() {
    let ir = parse_fixture("vuln_10_router_missing_auth_nested_admin");
    let endpoint = only_endpoint(&ir);
    assert_eq!(endpoint.id, "GET /api/admin/users");
    assert_eq!(endpoint.path, "/api/admin/users");
    assert_eq!(endpoint.handler_name, "list_admin_users");
    assert_eq!(endpoint.guards, Vec::new());
    assert_eq!(endpoint.accesses.len(), 1);

    let access = &endpoint.accesses[0];
    assert_eq!(access.table, "users");
    assert_eq!(access.op, QueryOp::Select);
    assert_eq!(access.filters, Vec::new());
    assert_eq!(access.span.line, 34);
    assert_span_file(endpoint, "app.py");
}
