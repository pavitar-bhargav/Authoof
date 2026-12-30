//! PostgreSQL row-level security policy semantics.

use authproof_ir::{QueryOp, RlsPolicy, TableSchema};

use crate::expr::{QueryBuilder, conjoin, disjoin, lower_predicate};

/// Build the effective PostgreSQL RLS predicate for `schema` and `op`.
///
/// Permissive policies are OR-ed, restrictive policies are AND-ed, and a table
/// with no applicable permissive policy denies every row. Opaque predicates
/// return the original expression text so the compiler reports `Unmodeled`
/// instead of assuming an outcome.
pub(crate) fn effective_rls_expr(
    builder: &mut QueryBuilder<'_>,
    schema: &TableSchema,
    op: QueryOp,
) -> Result<String, String> {
    let mut permissive = Vec::new();
    let mut restrictive = Vec::new();
    for policy in schema.policies.iter().filter(|policy| {
        policy.table == schema.name && (policy.command == op || policy.command == QueryOp::All)
    }) {
        if !policy.roles.is_empty() {
            return Err(format!(
                "RLS policy `{}` targets role(s) {}",
                policy.name,
                policy.roles.join(", ")
            ));
        }
        let expression = policy_expression(builder, policy, op)?;
        if policy.is_permissive {
            permissive.push(expression);
        } else {
            restrictive.push(expression);
        }
    }
    if permissive.is_empty() {
        return Ok("false".to_owned());
    }
    let permissive = disjoin(permissive);
    if permissive == "false" {
        return Ok(permissive);
    }
    Ok(conjoin(std::iter::once(permissive).chain(restrictive)))
}

fn policy_expression(
    builder: &mut QueryBuilder<'_>,
    policy: &RlsPolicy,
    op: QueryOp,
) -> Result<String, String> {
    match op {
        QueryOp::Select | QueryOp::Delete => lower_optional(builder, policy.using_expr.as_ref()),
        QueryOp::Insert => match policy.with_check_expr.as_ref() {
            Some(predicate) => lower_predicate(builder, predicate),
            None => lower_optional(builder, policy.using_expr.as_ref()),
        },
        QueryOp::Update | QueryOp::All => {
            let using = lower_optional(builder, policy.using_expr.as_ref())?;
            match policy.with_check_expr.as_ref() {
                Some(predicate) => {
                    let check = lower_predicate(builder, predicate)?;
                    Ok(conjoin([using, check]))
                }
                None => Ok(using),
            }
        }
    }
}

fn lower_optional(
    builder: &mut QueryBuilder<'_>,
    predicate: Option<&authproof_ir::Predicate>,
) -> Result<String, String> {
    match predicate {
        Some(predicate) => lower_predicate(builder, predicate),
        None => Ok("true".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use authproof_ir::{
        FieldRef, PolicySpec, Predicate, QueryOp, RlsPolicy, SourceSpan, TableSchema,
    };
    use std::path::PathBuf;

    use super::effective_rls_expr;
    use crate::expr::{QueryBuilder, SymbolicContext, disjoin};
    use authproof_ir::WorkspaceIr;

    fn policy(
        name: &str,
        command: QueryOp,
        using: Option<Predicate>,
        permissive: bool,
    ) -> RlsPolicy {
        RlsPolicy {
            name: name.to_owned(),
            table: "notes".to_owned(),
            command,
            using_expr: using,
            with_check_expr: None,
            is_permissive: permissive,
            roles: Vec::new(),
            span: SourceSpan {
                file: PathBuf::from("schema.sql"),
                line: 1,
                column: 1,
                byte_start: 0,
                byte_end: 0,
            },
        }
    }

    fn schema(policies: Vec<RlsPolicy>) -> TableSchema {
        TableSchema {
            name: "notes".to_owned(),
            columns: vec!["id".to_owned(), "org_id".to_owned()],
            rls_enabled: true,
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

    fn context<'a>(policy_spec: &'a PolicySpec, workspace: &'a WorkspaceIr) -> SymbolicContext<'a> {
        SymbolicContext::new(policy_spec, workspace, false, &[])
    }

    fn policy_spec() -> PolicySpec {
        PolicySpec {
            version: 1,
            roles: vec!["member".to_owned()],
            admin_role: None,
            role_hierarchy: Vec::new(),
            tenant_tables: Vec::new(),
            route_rules: Vec::new(),
            custom_invariants: Vec::new(),
            custom_guards: Vec::new(),
            trusted_session_gucs: Vec::new(),
        }
    }

    fn org_equals_user() -> Predicate {
        Predicate::Eq(
            FieldRef::ResourceField {
                table: "notes".to_owned(),
                column: "org_id".to_owned(),
            },
            FieldRef::UserField("org_id".to_owned()),
        )
    }

    #[test]
    fn default_deny_without_permissive_policy() {
        let spec = policy_spec();
        let workspace = WorkspaceIr::default();
        let ctx = context(&spec, &workspace);
        let mut builder = QueryBuilder::new(&ctx, false);
        let table = schema(vec![policy(
            "restrictive_only",
            QueryOp::All,
            Some(Predicate::Const(true)),
            false,
        )]);
        let expression = effective_rls_expr(&mut builder, &table, QueryOp::Select).unwrap();
        assert_eq!(expression, "false");
    }

    #[test]
    fn permissive_uses_or_and_applies_all_commands() {
        let spec = policy_spec();
        let workspace = WorkspaceIr::default();
        let ctx = context(&spec, &workspace);
        let mut builder = QueryBuilder::new(&ctx, false);
        let table = schema(vec![
            policy("first", QueryOp::All, Some(org_equals_user()), true),
            policy(
                "second",
                QueryOp::Select,
                Some(Predicate::Const(true)),
                true,
            ),
        ]);
        assert_eq!(
            effective_rls_expr(&mut builder, &table, QueryOp::Select).unwrap(),
            disjoin([
                "(= resource_org_id user_org_id)".to_owned(),
                "true".to_owned()
            ])
        );
        assert_eq!(
            effective_rls_expr(&mut builder, &table, QueryOp::Insert).unwrap(),
            "(= resource_org_id user_org_id)"
        );
    }

    #[test]
    fn restrictive_policy_intersects_permissive_policy() {
        let spec = policy_spec();
        let workspace = WorkspaceIr::default();
        let ctx = context(&spec, &workspace);
        let mut builder = QueryBuilder::new(&ctx, false);
        let table = schema(vec![
            policy("open", QueryOp::All, Some(Predicate::Const(true)), true),
            policy("tenant", QueryOp::All, Some(org_equals_user()), false),
        ]);
        assert_eq!(
            effective_rls_expr(&mut builder, &table, QueryOp::Select).unwrap(),
            "(= resource_org_id user_org_id)"
        );
    }

    #[test]
    fn opaque_rls_predicate_is_reported_verbatim() {
        let spec = policy_spec();
        let workspace = WorkspaceIr::default();
        let ctx = context(&spec, &workspace);
        let mut builder = QueryBuilder::new(&ctx, false);
        let table = schema(vec![policy(
            "opaque",
            QueryOp::All,
            Some(Predicate::Opaque("custom_check(org_id)".to_owned())),
            true,
        )]);
        assert_eq!(
            effective_rls_expr(&mut builder, &table, QueryOp::Select).unwrap_err(),
            "custom_check(org_id)"
        );
    }
}
