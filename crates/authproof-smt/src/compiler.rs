//! SMT-LIB2 query planning for one endpoint.

use authproof_ir::{AuthGuard, DataAccess, EndpointIr, PolicySpec, WorkspaceIr};

use crate::expr::{Query, QueryBuilder, SymbolicContext, conjoin, lower_predicate};
use crate::rls::effective_rls_expr;
use crate::rules::{endpoint_references_undeclared_role, route_rule_matches};

const CROSS_ORG: &str = "(not (= resource_org_id user_org_id))";

/// A named SMT-LIB2 script emitted for an endpoint check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledScript {
    /// Human-readable check label, used as the script's title comment.
    pub label: String,
    /// Rule identifier for violation checks; `None` for vacuity checks.
    pub rule_id: Option<String>,
    /// Complete standalone SMT-LIB2 script.
    pub script: String,
}

/// Compile every modeled check for `endpoint` into standalone SMT-LIB2 scripts.
///
/// This is the auditable compiler surface used by snapshot tests and available
/// for inspecting the exact logical obligations sent to Z3.
#[must_use]
pub fn compile_endpoint_scripts(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    timeout_ms: u64,
) -> Vec<CompiledScript> {
    let compiled = compile_endpoint(endpoint, workspace, policy);
    compiled
        .violation_checks
        .into_iter()
        .chain(compiled.vacuity_checks)
        .map(|check| CompiledScript {
            label: check.label.clone(),
            rule_id: check.rule_id.map(str::to_owned),
            script: check.query.render_smt2(&check.label, timeout_ms),
        })
        .collect()
}

/// One SMT query plus the metadata needed to explain a violation.
#[derive(Debug, Clone)]
pub(crate) struct CheckPlan {
    pub(crate) rule_id: Option<&'static str>,
    pub(crate) label: String,
    pub(crate) summary: String,
    pub(crate) query: Query,
}

/// The full verification plan for one endpoint.
#[derive(Debug, Default)]
pub(crate) struct CompiledEndpoint {
    pub(crate) violation_checks: Vec<CheckPlan>,
    pub(crate) vacuity_checks: Vec<CheckPlan>,
    pub(crate) issues: Vec<String>,
}

impl CompiledEndpoint {
    fn push_issue(&mut self, issue: String) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

pub(crate) fn compile_endpoint(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
) -> CompiledEndpoint {
    let allow_other_role = endpoint_references_undeclared_role(policy, endpoint);
    let ctx = SymbolicContext::new(policy, workspace, allow_other_role);
    let mut plan = CompiledEndpoint::default();
    for note in &endpoint.unmodeled_notes {
        plan.push_issue(note.clone());
    }

    let guards_expr = match compile_guards(&ctx, &endpoint.guards) {
        Ok(expression) => expression,
        Err(reason) => {
            plan.push_issue(reason);
            return plan;
        }
    };

    for (rule_index, rule) in policy.route_rules.iter().enumerate() {
        if !route_rule_matches(rule, endpoint) || rule.allow_public {
            continue;
        }
        push_route_checks(endpoint, &ctx, &guards_expr, rule_index, rule, &mut plan);
    }

    for (access_index, access) in endpoint.accesses.iter().enumerate() {
        compile_access(
            endpoint,
            &ctx,
            &guards_expr,
            access,
            access_index,
            &mut plan,
        );
    }

    if endpoint.accesses.is_empty() {
        let mut builder = QueryBuilder::new(&ctx, false);
        builder.assert_expr(guards_expr);
        builder.assert_expr("user_authenticated");
        plan.vacuity_checks.push(CheckPlan {
            rule_id: None,
            label: format!("{} [vacuity] route guards", endpoint.id),
            summary: String::new(),
            query: builder.finish(),
        });
    }
    plan
}

fn push_route_checks(
    endpoint: &EndpointIr,
    ctx: &SymbolicContext<'_>,
    guards_expr: &str,
    rule_index: usize,
    rule: &authproof_ir::RouteRule,
    plan: &mut CompiledEndpoint,
) {
    let mut builder = QueryBuilder::new(ctx, false);
    builder.assert_expr(guards_expr.to_owned());
    builder.assert_expr("(not user_authenticated)");
    plan.violation_checks.push(CheckPlan {
        rule_id: Some("authentication"),
        label: format!("{} [authentication] rule #{rule_index}", endpoint.id),
        summary: format!(
            "Endpoint `{}` is reachable without authentication, but policy requires an authenticated caller for `{}`.",
            endpoint.id, rule.path
        ),
        query: builder.finish(),
    });

    if rule.required_roles.is_empty() {
        return;
    }
    let allowed = ctx.has_any_role_expr(&rule.required_roles);
    let mut builder = QueryBuilder::new(ctx, false);
    builder.assert_expr(guards_expr.to_owned());
    builder.assert_expr(format!("(not {allowed})"));
    plan.violation_checks.push(CheckPlan {
        rule_id: Some("role-enforcement"),
        label: format!("{} [role-enforcement] rule #{rule_index}", endpoint.id),
        summary: format!(
            "Endpoint `{}` permits a role outside the policy's allowed roles [{}] for `{}`.",
            endpoint.id,
            rule.required_roles.join(", "),
            rule.path
        ),
        query: builder.finish(),
    });
}

fn compile_access(
    endpoint: &EndpointIr,
    ctx: &SymbolicContext<'_>,
    guards_expr: &str,
    access: &DataAccess,
    access_index: usize,
    plan: &mut CompiledEndpoint,
) {
    let location = format!("{}:{}", access.span.file.display(), access.span.line);
    let tenant_rule = ctx.tenant_rule(&access.table);
    let schema = ctx.table_schema(&access.table);
    if access.is_raw_dynamic_sql {
        plan.push_issue(format!(
            "raw dynamic SQL access to `{}` at {location} cannot be modeled soundly",
            access.table
        ));
    }
    if schema.is_none() && !access.is_raw_dynamic_sql {
        plan.push_issue(format!(
            "no table schema available for `{}` accessed at {location}; RLS behavior cannot be modeled",
            access.table
        ));
    }

    let mut modeled_template = None;
    if !access.is_raw_dynamic_sql {
        if let Some(schema) = schema {
            let mut builder = QueryBuilder::new(ctx, access.uses_service_role);
            builder.assert_expr(guards_expr.to_owned());
            let mut modeled = true;
            for filter in &access.filters {
                match lower_predicate(&mut builder, filter) {
                    Ok(expression) => builder.assert_expr(expression),
                    Err(opaque) => {
                        plan.push_issue(format!(
                            "opaque SQL predicate `{opaque}` on access to `{}` at {location} cannot be modeled soundly",
                            access.table
                        ));
                        modeled = false;
                        break;
                    }
                }
            }
            if modeled && schema.rls_enabled && !access.uses_service_role {
                match effective_rls_expr(&mut builder, schema, access.op) {
                    Ok(expression) => builder.assert_expr(expression),
                    Err(opaque) => {
                        plan.push_issue(format!(
                            "opaque RLS predicate `{opaque}` on table `{}` cannot be modeled soundly",
                            access.table
                        ));
                        modeled = false;
                    }
                }
            }
            if modeled {
                modeled_template = Some(builder);
            }
        }
    }

    if let (Some(template), Some(_)) = (modeled_template.as_ref(), tenant_rule) {
        let mut builder = template.clone();
        builder.assert_expr(tenant_forbidden_expr(ctx));
        plan.violation_checks.push(CheckPlan {
            rule_id: Some("tenant-isolation"),
            label: format!(
                "{} [tenant-isolation] access #{access_index} {}",
                endpoint.id, access.table
            ),
            summary: format!(
                "Endpoint `{}` permits `{}` rows whose org_id differs from the authenticated user's org_id (resource_org_id != user_org_id).",
                endpoint.id, access.table
            ),
            query: builder.finish(),
        });
    }

    push_rls_checks(endpoint, ctx, guards_expr, access, access_index, plan);

    if let Some(template) = modeled_template {
        let mut builder = template;
        builder.assert_expr("user_authenticated");
        plan.vacuity_checks.push(CheckPlan {
            rule_id: None,
            label: format!(
                "{} [vacuity] access #{access_index} {} ({:?})",
                endpoint.id, access.table, access.op
            ),
            summary: String::new(),
            query: builder.finish(),
        });
    }
}

fn push_rls_checks(
    endpoint: &EndpointIr,
    ctx: &SymbolicContext<'_>,
    guards_expr: &str,
    access: &DataAccess,
    access_index: usize,
    plan: &mut CompiledEndpoint,
) {
    let Some(rule) = ctx.tenant_rule(&access.table) else {
        return;
    };
    if !rule.require_rls {
        return;
    }
    let schema = ctx.table_schema(&access.table);
    if let Some(schema) = schema {
        if !schema.rls_enabled {
            plan.violation_checks.push(CheckPlan {
                rule_id: Some("rls-required"),
                label: format!(
                    "{} [rls-required] access #{access_index} {}",
                    endpoint.id, access.table
                ),
                summary: format!(
                    "`{}` is accessed by `{}` while policy requires RLS, but the table never enables row-level security.",
                    access.table, endpoint.id
                ),
                query: guards_query(ctx, guards_expr, false),
            });
        }
    }
    if access.uses_service_role {
        plan.violation_checks.push(CheckPlan {
            rule_id: Some("rls-bypass"),
            label: format!(
                "{} [rls-bypass] access #{access_index} {}",
                endpoint.id, access.table
            ),
            summary: format!(
                "Handler for `{}` accesses `{}` through a service_role connection that bypasses the required RLS policy.",
                endpoint.id, access.table
            ),
            query: guards_query(ctx, guards_expr, true),
        });
    }
    if let Some(schema) = schema {
        if schema.rls_enabled {
            let mut builder = QueryBuilder::new(ctx, false);
            builder.assert_expr(guards_expr.to_owned());
            match effective_rls_expr(&mut builder, schema, access.op) {
                Ok(expression) => {
                    builder.assert_expr(expression);
                    builder.assert_expr(CROSS_ORG);
                    plan.violation_checks.push(CheckPlan {
                        rule_id: Some("rls-permissive"),
                        label: format!(
                            "{} [rls-permissive] access #{access_index} {}",
                            endpoint.id, access.table
                        ),
                        summary: format!(
                            "RLS policy on `{}` can be satisfied by rows from another tenant (resource_org_id != user_org_id), leaving the table effectively unprotected for `{}`.",
                            access.table, endpoint.id
                        ),
                        query: builder.finish(),
                    });
                }
                Err(opaque) => plan.push_issue(format!(
                    "opaque RLS predicate `{opaque}` on table `{}` cannot be modeled soundly",
                    access.table
                )),
            }
        }
    }
}

fn guards_query(ctx: &SymbolicContext<'_>, guards_expr: &str, db_bypasses_rls: bool) -> Query {
    let mut builder = QueryBuilder::new(ctx, db_bypasses_rls);
    builder.assert_expr(guards_expr.to_owned());
    builder.finish()
}

fn tenant_forbidden_expr(ctx: &SymbolicContext<'_>) -> String {
    let Some(admin_role) = ctx.policy.admin_role.as_deref() else {
        return CROSS_ORG.to_owned();
    };
    if ctx.role_id(admin_role).is_none() {
        return CROSS_ORG.to_owned();
    }
    conjoin([
        CROSS_ORG.to_owned(),
        format!("(not {})", ctx.has_role_expr(admin_role)),
    ])
}

fn compile_guards(ctx: &SymbolicContext<'_>, guards: &[AuthGuard]) -> Result<String, String> {
    let mut active = Vec::new();
    let mut expressions = Vec::with_capacity(guards.len());
    for guard in guards {
        expressions.push(compile_guard(ctx, guard, &mut active)?);
    }
    Ok(conjoin(expressions))
}

fn compile_guard(
    ctx: &SymbolicContext<'_>,
    guard: &AuthGuard,
    active: &mut Vec<String>,
) -> Result<String, String> {
    match guard {
        AuthGuard::RequiresAuth => Ok("user_authenticated".to_owned()),
        AuthGuard::RequiresRole(roles) => {
            let mut parts = vec!["user_authenticated".to_owned()];
            for role in roles {
                parts.push(ctx.has_role_expr(role));
            }
            Ok(conjoin(parts))
        }
        AuthGuard::RequiresAnyRole(roles) => {
            if roles.is_empty() {
                return Ok("false".to_owned());
            }
            Ok(conjoin([
                "user_authenticated".to_owned(),
                ctx.has_any_role_expr(roles),
            ]))
        }
        AuthGuard::CustomGuard(name) => {
            if active.iter().any(|entry| entry == name) {
                let mut chain = active.join(" -> ");
                chain.push_str(" -> ");
                chain.push_str(name);
                return Err(format!("custom guard cycle detected: {chain}"));
            }
            let Some(rule) = ctx
                .policy
                .custom_guards
                .iter()
                .find(|rule| rule.name == *name)
            else {
                return Err(format!(
                    "custom guard `{name}` is not defined in authproof.yaml"
                ));
            };
            active.push(name.clone());
            let result = compile_guard(ctx, &rule.guard, active);
            active.pop();
            result
        }
        AuthGuard::Public => Ok("true".to_owned()),
    }
}
