//! Detect database session providers, including RLS-bypassing `service_role` sessions.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use super::ast;

/// Facts about session factories and dependency functions discovered in one file.
pub(crate) struct ServiceInfo {
    /// Named session factories mapped to whether they use a bypass-RLS role.
    pub session_factories: HashMap<String, bool>,
    /// Dependency functions known to yield or return a database session.
    pub session_functions: HashSet<String>,
    /// Dependency functions known to yield or return a service-role session.
    pub service_functions: HashSet<String>,
}

/// Whether a dependency name follows common database session naming conventions.
pub(crate) fn looks_like_session_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let short = lower.rsplit('.').next().unwrap_or(&lower);
    short == "db"
        || short == "session"
        || short == "get_db"
        || short == "get_session"
        || short.starts_with("get_db")
        || short.starts_with("get_session")
        || short.starts_with("get_service_db")
        || short.starts_with("get_service_session")
        || short.ends_with("_db")
        || short.ends_with("_session")
        || short.contains("_db_")
        || short.contains("_session_")
        || short.contains("service_role")
        || short.contains("supabase_admin")
}

/// Whether a dependency name suggests a service-role or RLS-bypassing session.
pub(crate) fn looks_like_service_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("service_db")
        || lower.contains("service_session")
        || lower.contains("service_role")
        || lower.contains("supabase_admin")
        || lower.contains("bypassrls")
        || (lower.contains("service") && (lower.contains("db") || lower.contains("session")))
}

fn url_implies_service_role(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("service_role")
        || lower.contains("service-role")
        || lower.contains("supabase_admin")
        || lower.contains("bypassrls")
        || lower.contains("bypass_rls")
}

fn variable_implies_service_role(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("service_role")
        || lower.contains("service_session")
        || lower.contains("supabase_admin")
        || lower.contains("service_engine")
}

/// Analyze module-level factories and every function body for session provenance.
pub(crate) fn analyze<'a>(
    root: Node<'a>,
    source: &str,
    functions: &HashMap<String, Node<'a>>,
) -> ServiceInfo {
    let mut engines: HashMap<String, bool> = HashMap::new();
    let mut factories: HashMap<String, bool> = HashMap::new();

    ast::walk_tree(root, &mut |node| {
        if node.kind() != "assignment" {
            return;
        }
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        let Some(right) = node.child_by_field_name("right") else {
            return;
        };
        if left.kind() != "identifier" {
            return;
        }
        let variable = ast::text(left, source);
        let Some(callee) = call_name(right, source) else {
            return;
        };
        match callee.as_str() {
            "create_engine" | "create_async_engine" => {
                let service = engine_url(right, source)
                    .is_some_and(|url| url_implies_service_role(&url))
                    || variable_implies_service_role(variable);
                engines.insert(variable.to_string(), service);
            }
            "sessionmaker" | "async_sessionmaker" | "scoped_session" => {
                let service = factory_uses_service_engine(right, source, &engines)
                    || variable_implies_service_role(variable);
                factories.insert(variable.to_string(), service);
            }
            _ => {}
        }
    });

    let mut session_functions = HashSet::new();
    let mut service_functions = HashSet::new();

    for (name, function) in functions {
        let Some(body) = function.child_by_field_name("body") else {
            continue;
        };
        let mut local_engines = engines.clone();
        let mut local_factories = factories.clone();
        let mut local_sessions: HashMap<String, bool> = HashMap::new();
        let mut yielded_session = false;
        let mut yielded_service = false;

        ast::walk_tree(body, &mut |node| {
            collect_local_assignment(
                node,
                source,
                &mut local_engines,
                &mut local_factories,
                &mut local_sessions,
            );
            if matches!(node.kind(), "yield" | "return_statement") {
                if let Some(service) =
                    session_reference(node, source, &local_factories, &local_sessions)
                {
                    yielded_session = true;
                    yielded_service |= service;
                }
            }
        });

        if yielded_session {
            session_functions.insert(name.clone());
        }
        if yielded_service {
            service_functions.insert(name.clone());
            session_functions.insert(name.clone());
        }
        if looks_like_service_name(name) {
            service_functions.insert(name.clone());
            session_functions.insert(name.clone());
        } else if looks_like_session_name(name) {
            session_functions.insert(name.clone());
        }
    }

    ServiceInfo {
        session_factories: factories,
        session_functions,
        service_functions,
    }
}

fn call_name(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "call" {
        return None;
    }
    ast::callee_name(node, source)
}

fn engine_url(call: Node<'_>, source: &str) -> Option<String> {
    let first = ast::positional_args(call).into_iter().next()?;
    ast::string_literal(first, source)
}

fn factory_uses_service_engine(
    call: Node<'_>,
    source: &str,
    engines: &HashMap<String, bool>,
) -> bool {
    let bind = ast::keyword_value(call, "bind", source)
        .or_else(|| ast::positional_args(call).into_iter().next());
    let Some(bind) = bind else {
        return false;
    };
    let bind = ast::unwrap_parentheses(bind);
    if bind.kind() == "identifier" {
        return engines
            .get(ast::text(bind, source))
            .copied()
            .unwrap_or(false);
    }
    if bind.kind() == "call" {
        return call_name(bind, source).as_deref() == Some("create_engine")
            && engine_url(bind, source).is_some_and(|url| url_implies_service_role(&url));
    }
    false
}

fn collect_local_assignment(
    node: Node<'_>,
    source: &str,
    engines: &mut HashMap<String, bool>,
    factories: &mut HashMap<String, bool>,
    sessions: &mut HashMap<String, bool>,
) {
    if node.kind() != "assignment" {
        return;
    }
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let variable = ast::text(left, source);
    let right = ast::unwrap_parentheses(right);
    if right.kind() == "identifier" {
        if let Some(service) = sessions.get(ast::text(right, source)).copied() {
            sessions.insert(variable.to_string(), service);
        }
        return;
    }
    let Some(callee) = call_name(right, source) else {
        return;
    };
    match callee.as_str() {
        "create_engine" | "create_async_engine" => {
            let service = engine_url(right, source)
                .is_some_and(|url| url_implies_service_role(&url))
                || variable_implies_service_role(variable);
            engines.insert(variable.to_string(), service);
        }
        "sessionmaker" | "async_sessionmaker" | "scoped_session" => {
            let service = factory_uses_service_engine(right, source, engines)
                || variable_implies_service_role(variable);
            factories.insert(variable.to_string(), service);
        }
        _ => {
            if let Some(service) = factories.get(&callee).copied() {
                sessions.insert(variable.to_string(), service);
            } else if matches!(
                callee.as_str(),
                "Session" | "AsyncSession" | "ScopedSession"
            ) {
                let service = factory_uses_service_engine(right, source, engines)
                    || variable_implies_service_role(variable);
                sessions.insert(variable.to_string(), service);
            }
        }
    }
}

fn session_reference(
    node: Node<'_>,
    source: &str,
    factories: &HashMap<String, bool>,
    sessions: &HashMap<String, bool>,
) -> Option<bool> {
    let mut found = None;
    ast::walk_tree(node, &mut |child| {
        if found.is_some() {
            return;
        }
        match child.kind() {
            "identifier" => {
                let name = ast::text(child, source);
                if let Some(service) = sessions.get(name) {
                    found = Some(*service);
                }
            }
            "call" => {
                if let Some(name) = ast::callee_name(child, source) {
                    if let Some(service) = factories.get(&name) {
                        found = Some(*service);
                    }
                }
            }
            _ => {}
        }
    });
    found
}
