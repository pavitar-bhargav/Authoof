//! Soundness regressions for unsupported constructs and vacuity handling.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::path::PathBuf;

use authproof_ir::{
    AuthGuard, CustomGuardRule, DataAccess, EndpointIr, FieldRef, HttpMethod, InvariantRule,
    PolicySpec, Predicate, QueryOp, RlsPolicy, RouteRule, SourceSpan, TableSchema, TenantTableRule,
    VerificationOutcome, WorkspaceIr,
};
use authproof_smt::verify_endpoint;

const TABLE: &str = "invoices";

#[test]
fn opaque_filter_is_unmodeled() {
    let access = access(
        vec![Predicate::Opaque("raw_expr(x)".to_owned())],
        false,
        false,
    );
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        false,
        Some(schema(false, Vec::new())),
    );
    assert_unmodeled(
        outcome,
        &[
            "opaque SQL predicate `raw_expr(x)`",
            "invoices",
            "cannot be modeled soundly",
        ],
    );
}

#[test]
fn opaque_rls_predicate_is_unmodeled() {
    let opaque = Predicate::Opaque("current_setting('app.org_id')::int = org_id".to_owned());
    let policy = RlsPolicy {
        name: "tenant".to_owned(),
        table: TABLE.to_owned(),
        command: QueryOp::All,
        using_expr: Some(opaque.clone()),
        with_check_expr: Some(opaque),
        is_permissive: true,
        roles: Vec::new(),
        span: span(),
    };
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        false,
        Some(schema(true, vec![policy])),
    );
    assert_unmodeled(
        outcome,
        &[
            "opaque RLS predicate `current_setting('app.org_id')::int = org_id`",
            "on table `invoices`",
        ],
    );
}

#[test]
fn raw_dynamic_sql_is_unmodeled() {
    let access = access(Vec::new(), false, true);
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        false,
        Some(schema(false, Vec::new())),
    );
    assert_unmodeled(
        outcome,
        &[
            "raw dynamic SQL access to `invoices`",
            "cannot be modeled soundly",
        ],
    );
}

#[test]
fn unresolved_dynamic_sql_table_has_readable_diagnostic() {
    let mut target = access(Vec::new(), false, true);
    target.table = "unknown".to_owned();
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![target]),
        false,
        Some(schema(false, Vec::new())),
    );
    assert_unmodeled(
        outcome,
        &[
            "raw dynamic SQL with an unresolved table reference",
            "cannot be modeled soundly",
        ],
    );
}

#[test]
fn unresolved_table_without_dynamic_sql_has_readable_diagnostic() {
    let mut target = access(Vec::new(), false, false);
    target.table = "unknown".to_owned();
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![target]),
        true,
        None,
    );
    assert_unmodeled(
        outcome,
        &[
            "could not be resolved to a known table",
            "RLS behavior cannot be modeled",
        ],
    );
}

#[test]
fn missing_schema_is_unmodeled_even_when_rls_is_required() {
    let access = access(Vec::new(), false, false);
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        true,
        None,
    );
    assert_unmodeled(outcome, &["no table schema available for `invoices`"]);
}

#[test]
fn endpoint_unmodeled_notes_are_unmodeled() {
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let mut endpoint = endpoint(vec![AuthGuard::RequiresAuth], vec![access]);
    endpoint
        .unmodeled_notes
        .push("decorator injects an unparsed tenant filter".to_owned());
    let outcome = verify(&endpoint, false, Some(schema(false, Vec::new())));
    assert_unmodeled(outcome, &["decorator injects an unparsed tenant filter"]);
}

#[test]
fn undefined_custom_guard_is_unmodeled() {
    let endpoint = endpoint(
        vec![AuthGuard::CustomGuard("require_api_key".to_owned())],
        Vec::new(),
    );
    let outcome = verify(&endpoint, false, Some(schema(false, Vec::new())));
    assert_unmodeled(
        outcome,
        &["custom guard `require_api_key` is not defined in authoof.yaml"],
    );
}

#[test]
fn custom_guard_cycle_is_unmodeled() {
    let mut policy = policy(false);
    policy.custom_guards = vec![
        CustomGuardRule {
            name: "a".to_owned(),
            guard: AuthGuard::CustomGuard("b".to_owned()),
        },
        CustomGuardRule {
            name: "b".to_owned(),
            guard: AuthGuard::CustomGuard("a".to_owned()),
        },
    ];
    let endpoint = endpoint(
        vec![
            AuthGuard::RequiresAuth,
            AuthGuard::CustomGuard("a".to_owned()),
        ],
        Vec::new(),
    );
    let outcome = verify_with_policy(&endpoint, &policy, Some(schema(false, Vec::new())));
    assert_unmodeled(outcome, &["custom guard cycle detected: a -> b -> a"]);
}

#[test]
fn contradictory_filter_fails_vacuity_instead_of_reporting_safe() {
    let access = access(vec![Predicate::Const(false)], false, false);
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        false,
        Some(schema(false, Vec::new())),
    );
    assert_unmodeled(
        outcome,
        &["vacuity check failed", "CodeAllows is unsatisfiable"],
    );
}

#[test]
fn route_violation_is_reported_despite_opaque_access() {
    let access = access(
        vec![Predicate::Opaque("raw_expr(x)".to_owned())],
        false,
        false,
    );
    let outcome = verify(
        &endpoint(vec![AuthGuard::Public], vec![access]),
        false,
        Some(schema(false, Vec::new())),
    );
    assert_violation(outcome, "authentication");
}

#[test]
fn rls_bypass_violation_is_reported_despite_opaque_filter() {
    let policy = RlsPolicy {
        name: "tenant".to_owned(),
        table: TABLE.to_owned(),
        command: QueryOp::All,
        using_expr: Some(eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )),
        with_check_expr: None,
        is_permissive: true,
        roles: Vec::new(),
        span: span(),
    };
    let access = access(
        vec![Predicate::Opaque("raw_expr(x)".to_owned())],
        true,
        false,
    );
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        true,
        Some(schema(true, vec![policy])),
    );
    match outcome {
        VerificationOutcome::ProvenViolation {
            rule_id,
            counter_example,
            ..
        } => {
            assert_eq!(rule_id, "rls-bypass");
            assert_eq!(
                counter_example.extra_bindings.get("db_bypasses_rls"),
                Some(&"true".to_owned())
            );
        }
        other => panic!("expected rls-bypass violation, got {other:?}"),
    }
}

#[test]
fn rls_required_violation_is_reported_despite_opaque_filter() {
    let access = access(
        vec![Predicate::Opaque("raw_expr(x)".to_owned())],
        false,
        false,
    );
    let outcome = verify(
        &endpoint(vec![AuthGuard::RequiresAuth], vec![access]),
        true,
        Some(schema(false, Vec::new())),
    );
    assert_violation(outcome, "rls-required");
}

#[test]
fn admin_role_is_exempt_from_tenant_isolation() {
    let access = access(Vec::new(), false, false);
    let outcome = verify(
        &endpoint(
            vec![AuthGuard::RequiresRole(vec!["admin".to_owned()])],
            vec![access],
        ),
        false,
        Some(schema(false, Vec::new())),
    );
    assert!(
        matches!(outcome, VerificationOutcome::ProvenSafe),
        "admin-only endpoint should be safe, got {outcome:?}"
    );
}

#[test]
fn custom_invariant_false_is_a_violation() {
    let mut policy = policy(false);
    policy.custom_invariants = vec![InvariantRule {
        id: "always_false".to_owned(),
        description: "must fail".to_owned(),
        expression: "false".to_owned(),
    }];
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let endpoint = endpoint(vec![AuthGuard::RequiresAuth], vec![access]);
    let outcome = verify_with_policy(&endpoint, &policy, Some(schema(false, Vec::new())));
    assert_violation(outcome, "always_false");
}

#[test]
fn custom_invariant_true_is_satisfied() {
    let mut policy = policy(false);
    policy.custom_invariants = vec![InvariantRule {
        id: "always_true".to_owned(),
        description: "must pass".to_owned(),
        expression: "true".to_owned(),
    }];
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let endpoint = endpoint(vec![AuthGuard::RequiresAuth], vec![access]);
    let outcome = verify_with_policy(&endpoint, &policy, Some(schema(false, Vec::new())));
    assert!(matches!(outcome, VerificationOutcome::ProvenSafe));
}

#[test]
fn unsupported_custom_invariant_is_unmodeled() {
    let mut policy = policy(false);
    policy.custom_invariants = vec![InvariantRule {
        id: "unsupported".to_owned(),
        description: "outside literal subset".to_owned(),
        expression: "user_org_id == resource_org_id".to_owned(),
    }];
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let endpoint = endpoint(vec![AuthGuard::RequiresAuth], vec![access]);
    let outcome = verify_with_policy(&endpoint, &policy, Some(schema(false, Vec::new())));
    assert_unmodeled(
        outcome,
        &["custom_invariant 'unsupported' expression is not yet supported by the SMT compiler"],
    );
}

#[test]
fn security_definer_function_reference_is_unmodeled() {
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let mut endpoint = endpoint(vec![AuthGuard::RequiresAuth], vec![access]);
    endpoint.referenced_functions = vec!["public.bypass_tenant".to_owned()];
    let workspace = WorkspaceIr {
        endpoints: vec![endpoint.clone()],
        tables: vec![schema(false, Vec::new())],
        security_definer_functions: vec!["bypass_tenant".to_owned()],
    };
    let outcome = verify_endpoint(&endpoint, &workspace, &policy(false)).unwrap();
    assert_unmodeled(
        outcome,
        &["references SECURITY DEFINER function 'public.bypass_tenant' which may bypass RLS"],
    );
}

#[test]
fn unbound_rls_guc_is_unmodeled_unless_trusted() {
    let rls = RlsPolicy {
        name: "tenant".to_owned(),
        table: TABLE.to_owned(),
        command: QueryOp::All,
        using_expr: Some(eq(
            resource("org_id"),
            FieldRef::Guc("app.tenant_id".to_owned()),
        )),
        with_check_expr: None,
        is_permissive: true,
        roles: Vec::new(),
        span: span(),
    };
    let access = access(
        vec![eq(
            resource("org_id"),
            FieldRef::UserField("org_id".to_owned()),
        )],
        false,
        false,
    );
    let endpoint = endpoint(vec![AuthGuard::RequiresAuth], vec![access]);
    let table = Some(schema(true, vec![rls]));
    let baseline = policy(false);
    let outcome = verify_with_policy(&endpoint, &baseline, table.clone());
    assert_unmodeled(
        outcome,
        &["RLS policy on `invoices` references session GUC `app.tenant_id` that is not bound"],
    );

    let mut trusted = baseline;
    trusted.trusted_session_gucs = vec!["app.tenant_id".to_owned()];
    let outcome = verify_with_policy(&endpoint, &trusted, table);
    assert!(
        matches!(outcome, VerificationOutcome::ProvenSafe),
        "trusted_session_gucs should resolve the policy, got {outcome:?}"
    );
}

fn verify(
    endpoint: &EndpointIr,
    require_rls: bool,
    table: Option<TableSchema>,
) -> VerificationOutcome {
    verify_with_policy(endpoint, &policy(require_rls), table)
}

fn verify_with_policy(
    endpoint: &EndpointIr,
    policy: &PolicySpec,
    table: Option<TableSchema>,
) -> VerificationOutcome {
    let workspace = WorkspaceIr {
        endpoints: vec![endpoint.clone()],
        tables: table.into_iter().collect(),
        security_definer_functions: Vec::new(),
    };
    verify_endpoint(endpoint, &workspace, policy).expect("verification should not error")
}

fn assert_unmodeled(outcome: VerificationOutcome, needles: &[&str]) {
    match outcome {
        VerificationOutcome::Unmodeled { reason } => {
            for needle in needles {
                assert!(
                    reason.contains(needle),
                    "expected reason to contain {needle:?}, got {reason:?}"
                );
            }
        }
        other => panic!("expected Unmodeled, got {other:?}"),
    }
}

fn assert_violation(outcome: VerificationOutcome, expected_rule: &str) {
    match outcome {
        VerificationOutcome::ProvenViolation { rule_id, .. } => {
            assert_eq!(rule_id, expected_rule);
        }
        other => panic!("expected {expected_rule} violation, got {other:?}"),
    }
}

fn policy(require_rls: bool) -> PolicySpec {
    PolicySpec {
        version: 1,
        roles: vec!["member".to_owned(), "admin".to_owned()],
        admin_role: Some("admin".to_owned()),
        role_hierarchy: Vec::new(),
        tenant_tables: vec![TenantTableRule {
            table: TABLE.to_owned(),
            tenant_column: "org_id".to_owned(),
            owner_column: Some("owner_id".to_owned()),
            require_rls,
        }],
        route_rules: vec![RouteRule {
            path: "/api/invoices/*".to_owned(),
            methods: vec![HttpMethod::Get],
            required_roles: vec!["member".to_owned(), "admin".to_owned()],
            allow_public: false,
        }],
        custom_invariants: Vec::new(),
        custom_guards: Vec::new(),
        trusted_session_gucs: Vec::new(),
    }
}

fn endpoint(guards: Vec<AuthGuard>, accesses: Vec<DataAccess>) -> EndpointIr {
    EndpointIr {
        id: "GET /api/invoices/{invoice_id}".to_owned(),
        method: HttpMethod::Get,
        path: "/api/invoices/{invoice_id}".to_owned(),
        handler_name: "get_invoice".to_owned(),
        guards,
        accesses,
        span: span(),
        unmodeled_notes: Vec::new(),
        session_gucs: Vec::new(),
        referenced_functions: Vec::new(),
    }
}

fn access(
    filters: Vec<Predicate>,
    uses_service_role: bool,
    is_raw_dynamic_sql: bool,
) -> DataAccess {
    DataAccess {
        table: TABLE.to_owned(),
        op: QueryOp::Select,
        filters,
        uses_service_role,
        is_raw_dynamic_sql,
        span: span(),
    }
}

fn schema(rls_enabled: bool, policies: Vec<RlsPolicy>) -> TableSchema {
    TableSchema {
        name: TABLE.to_owned(),
        columns: vec!["id".to_owned(), "org_id".to_owned(), "owner_id".to_owned()],
        rls_enabled,
        rls_forced: false,
        policies,
        span: span(),
    }
}

fn eq(left: FieldRef, right: FieldRef) -> Predicate {
    Predicate::Eq(left, right)
}

fn resource(column: &str) -> FieldRef {
    FieldRef::ResourceField {
        table: TABLE.to_owned(),
        column: column.to_owned(),
    }
}

fn span() -> SourceSpan {
    SourceSpan {
        file: PathBuf::from("app.py"),
        line: 10,
        column: 1,
        byte_start: 0,
        byte_end: 0,
    }
}

#[test]
fn all_violated_rules_are_reported_for_one_endpoint() {
    let access = access(Vec::new(), false, false);
    let outcome = verify(
        &endpoint(vec![AuthGuard::Public], vec![access]),
        false,
        Some(schema(false, Vec::new())),
    );
    let VerificationOutcome::ProvenViolation {
        rule_id,
        additional_violations,
        ..
    } = outcome
    else {
        panic!("expected a proven violation, got {outcome:?}");
    };
    assert_eq!(rule_id, "authentication");
    let additional: Vec<&str> = additional_violations
        .iter()
        .map(|violation| violation.rule_id.as_str())
        .collect();
    assert!(
        additional.contains(&"tenant-isolation"),
        "tenant-isolation must not be masked by the authentication violation: {additional:?}"
    );
    assert!(
        additional.iter().all(|rule| !rule.is_empty()),
        "additional violations must carry rule ids: {additional:?}"
    );
}

#[test]
fn duplicate_rule_findings_are_deduplicated_per_endpoint() {
    let first = access(Vec::new(), false, false);
    let second = access(Vec::new(), false, false);
    let outcome = verify(
        &endpoint(
            vec![AuthGuard::RequiresRole(vec!["member".to_owned()])],
            vec![first, second],
        ),
        false,
        Some(schema(false, Vec::new())),
    );
    let VerificationOutcome::ProvenViolation {
        rule_id,
        additional_violations,
        ..
    } = outcome
    else {
        panic!("expected a proven violation, got {outcome:?}");
    };
    assert_eq!(rule_id, "tenant-isolation");
    assert!(
        additional_violations
            .iter()
            .all(|violation| violation.rule_id != "tenant-isolation"),
        "same-rule findings must be reported once: {additional_violations:?}"
    );
}
