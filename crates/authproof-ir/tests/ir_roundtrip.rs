//! JSON round-trip and report ordering tests for every IR type.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::PathBuf;

use authproof_ir::{
    AuthGuard, CounterExample, DataAccess, EndpointIr, EndpointVerdict, FieldRef, HttpMethod,
    LiteralValue, Predicate, QueryOp, RlsPolicy, SourceSpan, TableSchema, VerificationOutcome,
    VerificationReport, WorkspaceIr,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn span(file: &str, line: usize) -> SourceSpan {
    SourceSpan {
        file: PathBuf::from(file),
        line,
        column: 5,
        byte_start: 100,
        byte_end: 140,
    }
}

fn assert_json_roundtrip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let encoded = serde_json::to_string(value).unwrap();
    let decoded: T = serde_json::from_str(&encoded).unwrap();
    assert_eq!(&decoded, value);
}

#[test]
fn source_span_roundtrips() {
    let value = span("app.py", 12);

    assert_json_roundtrip(&value);
}

#[test]
fn http_methods_roundtrip_with_uppercase_wire_names() {
    let methods = [
        (HttpMethod::Get, "GET"),
        (HttpMethod::Post, "POST"),
        (HttpMethod::Put, "PUT"),
        (HttpMethod::Patch, "PATCH"),
        (HttpMethod::Delete, "DELETE"),
        (HttpMethod::Head, "HEAD"),
        (HttpMethod::Options, "OPTIONS"),
        (HttpMethod::Trace, "TRACE"),
        (HttpMethod::Any, "ANY"),
    ];

    for (method, wire_name) in methods {
        assert_eq!(
            serde_json::to_string(&method).unwrap(),
            format!("\"{wire_name}\"")
        );
        assert_json_roundtrip(&method);
    }
}

#[test]
fn literals_and_field_refs_roundtrip() {
    let literals = [
        LiteralValue::String("paid".to_owned()),
        LiteralValue::Integer(42),
        LiteralValue::Bool(true),
        LiteralValue::Null,
    ];
    for literal in &literals {
        assert_json_roundtrip(literal);
    }

    let refs = [
        FieldRef::UserField("org_id".to_owned()),
        FieldRef::ResourceField {
            table: "invoices".to_owned(),
            column: "org_id".to_owned(),
        },
        FieldRef::PathParam("invoice_id".to_owned()),
        FieldRef::RequestBodyField("org_id".to_owned()),
        FieldRef::Literal(LiteralValue::String("open".to_owned())),
    ];
    for field_ref in &refs {
        assert_json_roundtrip(field_ref);
    }
}

#[test]
fn predicates_roundtrip() {
    let user_org = FieldRef::UserField("org_id".to_owned());
    let row_org = FieldRef::ResourceField {
        table: "invoices".to_owned(),
        column: "org_id".to_owned(),
    };
    let id_param = FieldRef::PathParam("invoice_id".to_owned());
    let row_id = FieldRef::ResourceField {
        table: "invoices".to_owned(),
        column: "id".to_owned(),
    };

    let predicates = [
        Predicate::Eq(row_org.clone(), user_org.clone()),
        Predicate::Neq(
            FieldRef::RequestBodyField("org_id".to_owned()),
            user_org.clone(),
        ),
        Predicate::In(
            FieldRef::ResourceField {
                table: "invoices".to_owned(),
                column: "status".to_owned(),
            },
            vec![
                LiteralValue::String("open".to_owned()),
                LiteralValue::String("paid".to_owned()),
            ],
        ),
        Predicate::And(vec![
            Predicate::Eq(row_id, id_param),
            Predicate::Eq(row_org.clone(), user_org.clone()),
        ]),
        Predicate::Or(vec![
            Predicate::Eq(row_org.clone(), user_org.clone()),
            Predicate::Not(Box::new(Predicate::Neq(row_org.clone(), user_org))),
        ]),
        Predicate::Opaque("lower(email) = current_user_email".to_owned()),
    ];

    for predicate in &predicates {
        assert_json_roundtrip(predicate);
    }
}

#[test]
fn auth_guards_roundtrip() {
    let guards = [
        AuthGuard::RequiresAuth,
        AuthGuard::RequiresRole(vec!["admin".to_owned()]),
        AuthGuard::RequiresAnyRole(vec!["admin".to_owned(), "billing_manager".to_owned()]),
        AuthGuard::CustomGuard("tenant_member".to_owned()),
        AuthGuard::Public,
    ];

    for guard in &guards {
        assert_json_roundtrip(guard);
    }
}

#[test]
fn data_access_and_endpoint_roundtrip() {
    let access = DataAccess {
        table: "invoices".to_owned(),
        op: QueryOp::Select,
        filters: vec![Predicate::Eq(
            FieldRef::ResourceField {
                table: "invoices".to_owned(),
                column: "org_id".to_owned(),
            },
            FieldRef::UserField("org_id".to_owned()),
        )],
        uses_service_role: false,
        is_raw_dynamic_sql: false,
        span: span("app.py", 31),
    };
    assert_json_roundtrip(&access);

    let endpoint = EndpointIr {
        id: "GET /api/invoices/{invoice_id}".to_owned(),
        method: HttpMethod::Get,
        path: "/api/invoices/{invoice_id}".to_owned(),
        handler_name: "get_invoice".to_owned(),
        guards: vec![AuthGuard::RequiresAuth],
        accesses: vec![access],
        span: span("app.py", 27),
        unmodeled_notes: vec!["raw SQL string is assembled at runtime".to_owned()],
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    };
    assert_json_roundtrip(&endpoint);
}

#[test]
fn tables_and_workspace_roundtrip() {
    let policy = RlsPolicy {
        name: "notes_tenant_isolation".to_owned(),
        table: "notes".to_owned(),
        command: QueryOp::Select,
        using_expr: Some(Predicate::Eq(
            FieldRef::ResourceField {
                table: "notes".to_owned(),
                column: "org_id".to_owned(),
            },
            FieldRef::UserField("org_id".to_owned()),
        )),
        with_check_expr: None,
        is_permissive: true,
        roles: Vec::new(),
        span: SourceSpan {
            file: PathBuf::from("schema.sql"),
            line: 14,
            column: 1,
            byte_start: 220,
            byte_end: 320,
        },
    };
    assert_json_roundtrip(&policy);

    let table = TableSchema {
        name: "notes".to_owned(),
        columns: vec!["id".to_owned(), "org_id".to_owned(), "body".to_owned()],
        rls_enabled: true,
        rls_forced: false,
        policies: vec![policy],
        span: SourceSpan {
            file: PathBuf::from("schema.sql"),
            line: 6,
            column: 1,
            byte_start: 60,
            byte_end: 150,
        },
    };
    assert_json_roundtrip(&table);

    let workspace = WorkspaceIr {
        endpoints: Vec::new(),
        tables: vec![table],
        security_definer_functions: vec!["current_tenant_id".to_owned()],
    };
    assert_json_roundtrip(&workspace);
}

#[test]
fn verification_outcomes_roundtrip() {
    let mut extra_bindings = BTreeMap::new();
    extra_bindings.insert("invoice_id".to_owned(), "42".to_owned());
    let counter_example = CounterExample {
        user_authenticated: true,
        user_role: "member".to_owned(),
        user_org_id: 10,
        resource_org_id: 20,
        extra_bindings,
    };
    assert_json_roundtrip(&counter_example);

    let outcomes = [
        VerificationOutcome::ProvenSafe,
        VerificationOutcome::ProvenViolation {
            rule_id: "tenant-isolation".to_owned(),
            summary: "cross-tenant read".to_owned(),
            counter_example: counter_example.clone(),
            smt_trace: "(check-sat)\nunsat".to_owned(),
            additional_violations: Vec::new(),
        },
        VerificationOutcome::Unmodeled {
            reason: "dynamic SQL query cannot be lowered".to_owned(),
        },
    ];

    for outcome in &outcomes {
        assert_json_roundtrip(outcome);
    }

    let verdict = EndpointVerdict {
        endpoint_id: "GET /api/invoices/{invoice_id}".to_owned(),
        span: span("app.py", 27),
        outcome: outcomes[1].clone(),
    };
    assert_json_roundtrip(&verdict);
}

fn verdict(file: &str, line: usize, endpoint_id: &str) -> EndpointVerdict {
    EndpointVerdict {
        endpoint_id: endpoint_id.to_owned(),
        span: span(file, line),
        outcome: VerificationOutcome::ProvenSafe,
    }
}

#[test]
fn report_sorts_by_file_line_and_endpoint_id() {
    let verdicts = vec![
        verdict("b.py", 20, "GET /b"),
        verdict("a.py", 10, "GET /z"),
        verdict("a.py", 10, "GET /a"),
        verdict("a.py", 2, "GET /m"),
    ];

    let report = VerificationReport::new(verdicts.clone());
    let ids: Vec<&str> = report
        .verdicts
        .iter()
        .map(|item| item.endpoint_id.as_str())
        .collect();
    assert_eq!(ids, ["GET /m", "GET /a", "GET /z", "GET /b"]);

    let mut manual = VerificationReport { verdicts };
    manual.sort();
    assert_eq!(manual.verdicts, report.verdicts);
}
