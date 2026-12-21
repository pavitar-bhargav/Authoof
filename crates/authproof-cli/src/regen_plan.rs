//! Builds pytest test plans from IR endpoints and Z3 counter-examples.

use std::collections::{BTreeMap, BTreeSet};

use authproof_ir::{EndpointIr, EndpointVerdict, FieldRef, Predicate};

use crate::baseline::normalize_file;
use crate::pipeline::Evaluation;
use crate::regen_tests::PyValue;
use crate::rules::method_str;

pub(super) struct TestPlan {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) url: String,
    pub(super) handler: String,
    pub(super) file: String,
    pub(super) line: usize,
    pub(super) table: String,
    pub(super) tenant_column: String,
    pub(super) row_overrides: BTreeMap<String, PyValue>,
    pub(super) request_body: BTreeMap<String, PyValue>,
}

pub(super) fn build_plan(
    evaluation: &Evaluation,
    endpoint: Option<&EndpointIr>,
    verdict: &EndpointVerdict,
) -> TestPlan {
    let (fallback_method, fallback_path) = verdict
        .endpoint_id
        .split_once(' ')
        .unwrap_or(("ANY", verdict.endpoint_id.as_str()));
    let method = endpoint.map_or(fallback_method, |endpoint| method_str(endpoint.method));
    let path = endpoint.map_or(fallback_path, |endpoint| endpoint.path.as_str());
    let handler = endpoint.map_or("handler", |endpoint| endpoint.handler_name.as_str());
    let table = endpoint
        .and_then(|endpoint| endpoint.accesses.first())
        .map_or("resource", |access| access.table.as_str());
    let tenant_column = evaluation
        .policy
        .tenant_tables
        .iter()
        .find(|rule| rule.table == table)
        .map_or("org_id", |rule| rule.tenant_column.as_str());

    let mut row_overrides = BTreeMap::new();
    let mut body_overrides = BTreeMap::new();
    let mut body_fields = BTreeSet::new();
    if let Some(endpoint) = endpoint {
        for access in &endpoint.accesses {
            for predicate in &access.filters {
                collect_bindings(
                    predicate,
                    &access.table,
                    &mut row_overrides,
                    &mut body_overrides,
                    &mut body_fields,
                );
            }
        }
    }
    let request_body = body_fields
        .into_iter()
        .map(|field| {
            let value = if is_tenant_field(&field) {
                PyValue::Expr("request_body_org_id")
            } else if let Some(value) = body_overrides.get(&field) {
                value.clone()
            } else if field == "owner_id" || is_int_like(&field) {
                PyValue::Int(1)
            } else {
                PyValue::Str("stub".to_owned())
            };
            (field, value)
        })
        .collect();

    TestPlan {
        method: method.to_owned(),
        path: path.to_owned(),
        url: concrete_path(path),
        handler: handler.to_owned(),
        file: normalize_file(&verdict.span.file),
        line: verdict.span.line,
        table: table.to_owned(),
        tenant_column: tenant_column.to_owned(),
        row_overrides,
        request_body,
    }
}

fn collect_bindings(
    predicate: &Predicate,
    table: &str,
    resource: &mut BTreeMap<String, PyValue>,
    body: &mut BTreeMap<String, PyValue>,
    body_fields: &mut BTreeSet<String>,
) {
    match predicate {
        Predicate::Eq(left, right) | Predicate::Neq(left, right) => {
            note_body_field(left, body_fields);
            note_body_field(right, body_fields);
            record_field_literal(left, right, table, resource, body);
            record_field_literal(right, left, table, resource, body);
        }
        Predicate::In(field, literals) => {
            note_body_field(field, body_fields);
            if let Some(first) = literals.first() {
                let value = PyValue::from_literal(first);
                match field {
                    FieldRef::ResourceField {
                        table: resource_table,
                        column,
                    } if resource_table == table => {
                        resource.entry(column.clone()).or_insert(value);
                    }
                    FieldRef::RequestBodyField(name) => {
                        body.entry(name.clone()).or_insert(value);
                    }
                    FieldRef::UserField(_)
                    | FieldRef::ResourceField { .. }
                    | FieldRef::PathParam(_)
                    | FieldRef::Guc(_)
                    | FieldRef::Literal(_) => {}
                }
            }
        }
        Predicate::And(items) | Predicate::Or(items) => {
            for item in items {
                collect_bindings(item, table, resource, body, body_fields);
            }
        }
        Predicate::Not(inner) => collect_bindings(inner, table, resource, body, body_fields),
        Predicate::Const(_) | Predicate::Opaque(_) => {}
    }
}

fn note_body_field(field: &FieldRef, body_fields: &mut BTreeSet<String>) {
    if let FieldRef::RequestBodyField(name) = field {
        body_fields.insert(name.clone());
    }
}

fn record_field_literal(
    field: &FieldRef,
    other: &FieldRef,
    table: &str,
    resource: &mut BTreeMap<String, PyValue>,
    body: &mut BTreeMap<String, PyValue>,
) {
    let FieldRef::Literal(literal) = other else {
        return;
    };
    let value = PyValue::from_literal(literal);
    match field {
        FieldRef::ResourceField {
            table: resource_table,
            column,
        } if resource_table == table => {
            resource.insert(column.clone(), value);
        }
        FieldRef::RequestBodyField(name) => {
            body.insert(name.clone(), value);
        }
        FieldRef::UserField(_)
        | FieldRef::ResourceField { .. }
        | FieldRef::PathParam(_)
        | FieldRef::Guc(_)
        | FieldRef::Literal(_) => {}
    }
}

fn is_tenant_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("org") || lower.contains("tenant")
}

fn is_int_like(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "id"
        || lower.ends_with("_id")
        || [
            "amount", "cents", "count", "price", "total", "quantity", "age", "number",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn concrete_path(path: &str) -> String {
    let mut output = String::new();
    let mut chars = path.chars();
    while let Some(character) = chars.next() {
        if character == '{' {
            for skipped in chars.by_ref() {
                if skipped == '}' {
                    break;
                }
            }
            output.push('1');
        } else {
            output.push(character);
        }
    }
    output
}
