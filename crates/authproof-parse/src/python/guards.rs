//! Lower `FastAPI` dependency declarations into `AuthGuard` values.

use authproof_ir::{AuthGuard, PolicySpec};
use tree_sitter::Node;

use super::ast;

/// A dependency reference extracted from a `Depends(...)` or `Security(...)` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DependencyTarget {
    pub full: String,
    pub short: String,
}

/// Whether `call` is a `Depends(...)` or `Security(...)` wrapper.
pub(crate) fn is_dependency_call(call: Node<'_>, source: &str) -> bool {
    call.kind() == "call"
        && matches!(
            ast::callee_name(call, source).as_deref(),
            Some("Depends" | "Security")
        )
}

/// The dependency expression inside a `Depends(...)`/`Security(...)` call.
pub(crate) fn dependency_argument<'a>(call: Node<'a>, source: &str) -> Option<Node<'a>> {
    ast::positional_args(call)
        .into_iter()
        .next()
        .or_else(|| ast::keyword_value(call, "dependency", source))
        .map(ast::unwrap_parentheses)
}

/// Identify the dependency function referenced by a dependency call.
pub(crate) fn dependency_target(call: Node<'_>, source: &str) -> Option<DependencyTarget> {
    let argument = dependency_argument(call, source)?;
    let (full, short) = match argument.kind() {
        "identifier" => {
            let name = ast::text(argument, source).trim().to_string();
            (name.clone(), name)
        }
        "attribute" => {
            let name = ast::text(argument, source).trim().to_string();
            let short = name.rsplit('.').next().unwrap_or(&name).trim().to_string();
            (name, short)
        }
        "call" => {
            let function = ast::call_function(argument)?;
            let full = ast::text(function, source).trim().to_string();
            let short = ast::callee_name(argument, source)?;
            (full, short)
        }
        _ => return None,
    };
    Some(DependencyTarget { full, short })
}

/// Map one `Depends(...)`/`Security(...)` call to a guard, when recognizable.
pub(crate) fn guard_from_dependency_call(
    call: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> Option<AuthGuard> {
    let argument = dependency_argument(call, source)?;
    guard_from_expression(argument, source, policy)
}

/// Map a dependency expression (a function reference or factory call) to a guard.
pub(crate) fn guard_from_expression(
    expression: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> Option<AuthGuard> {
    let expression = ast::unwrap_parentheses(expression);
    match expression.kind() {
        "identifier" | "attribute" => guard_from_name(ast::text(expression, source).trim(), policy),
        "call" => guard_from_call(expression, source, policy),
        _ => None,
    }
}

/// Map a dependency function name using custom mappings and naming conventions.
pub(crate) fn guard_from_name(name: &str, policy: &PolicySpec) -> Option<AuthGuard> {
    if let Some(guard) = custom_guard(name, policy) {
        return Some(guard);
    }
    let short = name.rsplit('.').next().unwrap_or(name).trim();
    let lower = short.to_ascii_lowercase();

    if looks_like_auth(&lower) {
        return Some(AuthGuard::RequiresAuth);
    }
    if let Some(role) = lower.strip_prefix("require_") {
        if let Some(role) = known_role(role, policy) {
            return Some(AuthGuard::RequiresRole(vec![role]));
        }
    }
    if let Some(role) = lower.strip_suffix("_required") {
        if let Some(role) = known_role(role, policy) {
            return Some(AuthGuard::RequiresRole(vec![role]));
        }
    }
    if let Some(role) = lower.strip_suffix("_only") {
        if let Some(role) = known_role(role, policy) {
            return Some(AuthGuard::RequiresRole(vec![role]));
        }
    }
    None
}

fn guard_from_call(call: Node<'_>, source: &str, policy: &PolicySpec) -> Option<AuthGuard> {
    let function = ast::call_function(call)?;
    let full = ast::text(function, source).trim();
    if let Some(guard) = custom_guard(full, policy) {
        return Some(guard);
    }
    let short = ast::callee_name(call, source)?;
    let lower = short.to_ascii_lowercase();
    let roles = role_arguments(call, source);
    match lower.as_str() {
        "require_role" | "requires_role" | "role_required" | "require_roles" | "requires_roles"
        | "require_all_roles" | "requires_all_roles" => {
            if roles.is_empty() {
                None
            } else {
                Some(AuthGuard::RequiresRole(roles))
            }
        }
        "require_any_role" | "requires_any_role" | "any_role_required" => {
            if roles.is_empty() {
                None
            } else {
                Some(AuthGuard::RequiresAnyRole(roles))
            }
        }
        _ => guard_from_name(&short, policy),
    }
}

fn custom_guard(name: &str, policy: &PolicySpec) -> Option<AuthGuard> {
    let short = name.rsplit('.').next().unwrap_or(name).trim();
    policy
        .custom_guards
        .iter()
        .find(|rule| rule.name == name || rule.name == short)
        .map(|rule| rule.guard.clone())
}

fn looks_like_auth(lower: &str) -> bool {
    lower == "current_user"
        || lower.contains("current_user")
        || lower.starts_with("get_authenticated_user")
        || lower.starts_with("get_active_user")
        || lower.starts_with("get_logged_in_user")
        || lower.starts_with("require_auth")
        || lower.starts_with("require_login")
        || lower == "require_authentication"
        || lower == "auth_required"
        || lower.contains("login_required")
        || lower == "is_authenticated"
        || lower == "check_auth"
        || lower == "authenticate"
        || lower.starts_with("authenticate_")
        || lower.starts_with("verify_token")
        || lower.starts_with("verify_jwt")
        || lower.starts_with("verify_access_token")
        || lower == "decode_token"
        || lower == "oauth2_scheme"
        || lower == "get_current_principal"
        || lower == "get_current_identity"
        || lower == "get_current_account"
}

fn known_role(candidate: &str, policy: &PolicySpec) -> Option<String> {
    if policy.roles.iter().any(|role| role == candidate) {
        return Some(candidate.to_string());
    }
    if candidate == "admin" {
        return Some(
            policy
                .admin_role
                .clone()
                .unwrap_or_else(|| "admin".to_string()),
        );
    }
    None
}

fn role_arguments(call: Node<'_>, source: &str) -> Vec<String> {
    let mut roles = Vec::new();
    for argument in ast::positional_args(call) {
        push_string_values(argument, source, &mut roles);
    }
    for (name, value) in ast::keyword_args(call) {
        let name = ast::text(name, source);
        if matches!(name, "role" | "roles" | "allowed_roles" | "required_roles") {
            push_string_values(value, source, &mut roles);
        }
    }
    roles
}

fn push_string_values(node: Node<'_>, source: &str, roles: &mut Vec<String>) {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "list" | "tuple" | "set" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                push_string_values(child, source, roles);
            }
        }
        _ => {
            if let Some(value) = ast::string_literal(node, source) {
                roles.push(value);
            }
        }
    }
}

/// Guards listed in a `dependencies=[...]` keyword argument on a decorator or router.
pub(crate) fn guards_from_dependencies_value(
    node: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> Vec<AuthGuard> {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "list" | "tuple" | "set" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter_map(|child| guard_from_dependency_item(child, source, policy))
                .collect()
        }
        _ => guard_from_dependency_item(node, source, policy)
            .into_iter()
            .collect(),
    }
}

fn guard_from_dependency_item(
    item: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> Option<AuthGuard> {
    let item = ast::unwrap_parentheses(item);
    if is_dependency_call(item, source) {
        guard_from_dependency_call(item, source, policy)
    } else {
        guard_from_expression(item, source, policy)
    }
}

/// Find every `Depends(...)`/`Security(...)` call nested in a parameter declaration.
pub(crate) fn dependency_calls_in<'a>(node: Node<'a>, source: &str) -> Vec<Node<'a>> {
    let mut calls = Vec::new();
    ast::walk_tree(node, &mut |child| {
        if is_dependency_call(child, source) {
            calls.push(child);
        }
    });
    calls
}

/// Guards attached to a handler parameter through its default or annotation.
pub(crate) fn guards_from_parameter(
    parameter: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> Vec<AuthGuard> {
    dependency_calls_in(parameter, source)
        .into_iter()
        .filter_map(|call| guard_from_dependency_call(call, source, policy))
        .collect()
}
