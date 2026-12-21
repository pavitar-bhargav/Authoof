//! Route-rule matching and role-reference helpers.

use std::collections::BTreeSet;

use authproof_ir::{AuthGuard, EndpointIr, HttpMethod, PolicySpec, RouteRule};

pub(crate) fn route_rule_matches(rule: &RouteRule, endpoint: &EndpointIr) -> bool {
    let method_matches = rule.methods.iter().any(|method| {
        *method == endpoint.method
            || *method == HttpMethod::Any
            || endpoint.method == HttpMethod::Any
    });
    method_matches && wildcard_match(&rule.path, &endpoint.path)
}

pub(crate) fn endpoint_references_undeclared_role(
    policy: &PolicySpec,
    endpoint: &EndpointIr,
) -> bool {
    let mut visited = BTreeSet::new();
    endpoint
        .guards
        .iter()
        .any(|guard| guard_references_undeclared_role(policy, guard, &mut visited))
}

fn guard_references_undeclared_role(
    policy: &PolicySpec,
    guard: &AuthGuard,
    visited: &mut BTreeSet<String>,
) -> bool {
    match guard {
        AuthGuard::RequiresRole(roles) | AuthGuard::RequiresAnyRole(roles) => roles
            .iter()
            .any(|role| !policy.roles.iter().any(|declared| declared == role)),
        AuthGuard::CustomGuard(name) => {
            if !visited.insert(name.clone()) {
                return false;
            }
            let Some(rule) = policy.custom_guards.iter().find(|rule| rule.name == *name) else {
                return false;
            };
            guard_references_undeclared_role(policy, &rule.guard, visited)
        }
        AuthGuard::RequiresAuth | AuthGuard::Public => false,
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut matches = vec![vec![false; text.len() + 1]; pattern.len() + 1];
    matches[0][0] = true;
    for (pattern_index, token) in pattern.iter().enumerate() {
        let row = pattern_index + 1;
        if *token == '*' {
            matches[row][0] = matches[row - 1][0];
        }
        for (text_index, character) in text.iter().enumerate() {
            let column = text_index + 1;
            matches[row][column] = if *token == '*' {
                matches[row - 1][column] || matches[row][column - 1]
            } else {
                matches[row - 1][column - 1] && *token == *character
            };
        }
    }
    matches[pattern.len()][text.len()]
}

#[cfg(test)]
mod tests {
    use super::wildcard_match;

    #[test]
    fn wildcard_matches_paths() {
        assert!(wildcard_match(
            "/api/invoices/*",
            "/api/invoices/{invoice_id}"
        ));
        assert!(wildcard_match("/api/invoices/*", "/api/invoices/1/items"));
        assert!(wildcard_match("/api/admin/*", "/api/admin/users"));
        assert!(!wildcard_match("/api/invoices/*", "/api/customers"));
        assert!(wildcard_match("/api/catalog", "/api/catalog"));
        assert!(!wildcard_match("/api/catalog", "/api/catalog/extra"));
    }
}
