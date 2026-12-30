//! Rule metadata, remediation guidance, and shared presentation helpers.

use authproof_ir::{AuthGuard, CounterExample, EndpointIr, HttpMethod};
use std::fmt::Write as _;

/// Rule ids reported by the verifier plus the synthetic `unmodeled` outcome id.
pub const RULE_IDS: &[&str] = &[
    "authentication",
    "role-enforcement",
    "tenant-isolation",
    "rls-required",
    "rls-bypass",
    "rls-permissive",
    "unmodeled",
];

/// Static descriptive metadata for one rule id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMetadata {
    pub name: &'static str,
    pub short_description: &'static str,
    pub full_description: &'static str,
}

/// Descriptive metadata for `rule_id`, with a safe fallback for unknown rules.
pub fn metadata(rule_id: &str) -> RuleMetadata {
    match rule_id {
        "authentication" => RuleMetadata {
            name: "AuthenticationRequired",
            short_description: "Endpoint must require an authenticated caller",
            full_description: "Every non-public route must reject unauthenticated requests before reading or mutating protected data.",
        },
        "role-enforcement" => RuleMetadata {
            name: "RoleEnforcement",
            short_description: "Endpoint must enforce the configured roles",
            full_description: "Callers must satisfy the roles required by the matching route rule; weaker guards violate the policy.",
        },
        "tenant-isolation" => RuleMetadata {
            name: "TenantIsolation",
            short_description: "Tenant-scoped queries must filter by the caller's tenant",
            full_description: "Accesses to tenant tables must constrain rows to the authenticated user's tenant, and must not trust tenant identifiers supplied in request input.",
        },
        "rls-required" => RuleMetadata {
            name: "RowLevelSecurityRequired",
            short_description: "Tenant tables must enable row-level security",
            full_description: "Tables declared with `require_rls: true` must enable PostgreSQL row-level security so the database enforces tenant boundaries.",
        },
        "rls-bypass" => RuleMetadata {
            name: "RowLevelSecurityBypass",
            short_description: "Tenant queries must not bypass row-level security",
            full_description: "Requests must not use a database role or connection that bypasses row-level security when accessing tenant tables.",
        },
        "rls-permissive" => RuleMetadata {
            name: "RowLevelSecurityPermissive",
            short_description: "RLS policies must restrict rows to the caller's tenant",
            full_description: "Row-level security policies must not be permissive policies that admit rows outside the authenticated user's tenant.",
        },
        "unmodeled" => RuleMetadata {
            name: "UnmodeledConstruct",
            short_description: "Endpoint could not be modeled soundly",
            full_description: "authoof refuses to claim an endpoint is safe when its authorization or data access cannot be modeled without assumptions.",
        },
        _ => RuleMetadata {
            name: "AuthoofRule",
            short_description: "Authorization or tenant-isolation invariant violated",
            full_description: "The endpoint does not satisfy a policy invariant enforced by authoof.",
        },
    }
}

/// Plain-language remediation hint for `rule_id`.
pub fn remediation(rule_id: &str) -> &'static str {
    match rule_id {
        "authentication" => {
            "Require an authenticated principal on this route (for example `Depends(get_current_user)`), or mark it `allow_public: true` in `authoof.yaml` if it is intentionally public."
        }
        "role-enforcement" => {
            "Add a role guard such as `require_role(...)` or `require_any_role(...)` matching the route rule, or update `route_rules` in `authoof.yaml` if broader access is intentional."
        }
        "tenant-isolation" => {
            "Scope the query by the tenant column using the authenticated user's tenant id (for example `.where(Invoice.org_id == user.org_id)`) and never trust a tenant id from request input."
        }
        "rls-required" => {
            "Enable row-level security on the table with `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and add a tenant-scoped policy."
        }
        "rls-bypass" => {
            "Use the request-scoped database connection instead of a service-role or RLS-bypassing connection for tenant-scoped queries."
        }
        "rls-permissive" => {
            "Tighten the permissive RLS policy so it filters rows by the authenticated user's tenant column instead of allowing every row."
        }
        "unmodeled" => {
            "Make the authorization guard and data access explicit and static so authoof can model them, or review the construct manually before enforcing checks in CI."
        }
        _ => {
            "Ensure the handler enforces every applicable policy rule, then re-run `authoof check`."
        }
    }
}

/// Format a violated rule's Z3 counter-example as one concrete scenario.
pub fn format_counter_example(counter_example: &CounterExample, table: &str) -> String {
    let mut text = if counter_example.user_authenticated {
        format!(
            "user: role={}, org_id={} -> accesses {table} row with org_id={}",
            counter_example.user_role, counter_example.user_org_id, counter_example.resource_org_id
        )
    } else {
        format!(
            "unauthenticated user -> accesses {table} row with org_id={}",
            counter_example.resource_org_id
        )
    };
    for (key, value) in &counter_example.extra_bindings {
        let _ = write!(text, "; {key}={value}");
    }
    text
}

/// The table used to phrase a counter-example, defaulting to `resource`.
pub fn primary_table(endpoint: Option<&EndpointIr>) -> &str {
    endpoint
        .and_then(|endpoint| endpoint.accesses.first())
        .map_or("resource", |access| access.table.as_str())
}

/// Stable uppercase HTTP method name.
pub fn method_str(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Head => "HEAD",
        HttpMethod::Options => "OPTIONS",
        HttpMethod::Trace => "TRACE",
        HttpMethod::Any => "ANY",
    }
}

/// Human-readable summary of the guards attached to an endpoint.
pub fn format_guards(guards: &[AuthGuard]) -> String {
    if guards.is_empty() {
        return "none".to_owned();
    }
    guards
        .iter()
        .map(|guard| match guard {
            AuthGuard::RequiresAuth => "authenticated".to_owned(),
            AuthGuard::RequiresRole(roles) => format!("role: {}", roles.join(", ")),
            AuthGuard::RequiresAnyRole(roles) => format!("any role: {}", roles.join(", ")),
            AuthGuard::CustomGuard(name) => format!("custom: {name}"),
            AuthGuard::Public => "public".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

/// Distinct table names touched by an endpoint, in first-seen order.
pub fn tables_touched(endpoint: Option<&EndpointIr>) -> Vec<String> {
    let mut tables = Vec::new();
    if let Some(endpoint) = endpoint {
        for access in &endpoint.accesses {
            if !tables.contains(&access.table) {
                tables.push(access.table.clone());
            }
        }
    }
    tables
}
