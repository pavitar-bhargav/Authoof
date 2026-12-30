//! `APIRouter`/`FastAPI` constructor and `include_router` resolution.

use std::collections::BTreeMap;

use authproof_ir::{AuthGuard, PolicySpec};
use tree_sitter::Node;

use super::ast;
use super::guards;
use super::routes::IMPERATIVE_ROUTES;

/// A local `APIRouter` or `FastAPI` assignment.
#[derive(Debug, Clone)]
pub(crate) struct RouterDef {
    pub(crate) prefix: String,
    pub(crate) guards: Vec<AuthGuard>,
    pub(crate) notes: Vec<String>,
    pub(crate) is_root: bool,
}

/// One syntactically recognized `parent.include_router(child, ...)` call.
#[derive(Debug, Clone)]
pub(crate) struct RawInclude {
    pub(crate) parent: String,
    pub(crate) child: Vec<String>,
    pub(crate) prefix: String,
    pub(crate) guards: Vec<AuthGuard>,
    pub(crate) notes: Vec<String>,
}

pub(crate) fn collect_routers(
    root: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> BTreeMap<String, RouterDef> {
    let mut events: BTreeMap<String, NameEvents> = BTreeMap::new();
    ast::walk_tree(root, &mut |node| match node.kind() {
        "assignment" => collect_assignment_event(node, source, policy, &mut events),
        "call" => record_router_use(node, source, &mut events),
        _ => {}
    });
    let mut routers = BTreeMap::new();
    for (name, event) in events {
        let Some((definition_byte, definition)) = event.definition else {
            continue;
        };
        let last_use = event
            .last_use
            .map_or(definition_byte, |last| last.max(definition_byte));
        let rebound = event
            .other_assignments
            .iter()
            .any(|byte| *byte > definition_byte && *byte < last_use);
        if !rebound {
            routers.insert(name, definition);
        }
    }
    routers
}

#[derive(Default)]
struct NameEvents {
    definition: Option<(usize, RouterDef)>,
    other_assignments: Vec<usize>,
    last_use: Option<usize>,
}

fn collect_assignment_event(
    node: Node<'_>,
    source: &str,
    policy: &PolicySpec,
    events: &mut BTreeMap<String, NameEvents>,
) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let name = ast::text(left, source).trim().to_string();
    let right = ast::unwrap_parentheses(right);
    let callee = (right.kind() == "call")
        .then(|| ast::callee_name(right, source))
        .flatten();
    let event = events.entry(name).or_default();
    let Some(callee) = callee.filter(|callee| matches!(callee.as_str(), "APIRouter" | "FastAPI"))
    else {
        event.other_assignments.push(node.start_byte());
        return;
    };
    let mut notes = Vec::new();
    let prefix = static_prefix(right, source, "APIRouter", &mut notes);
    let guards = ast::keyword_value(right, "dependencies", source)
        .map(|value| guards::guards_from_dependencies_value(value, source, policy))
        .unwrap_or_default();
    // Why: rebindings overwrite the earlier definition; later rebinding
    // before a use invalidates the router instead of keeping a stale prefix.
    event.definition = Some((
        node.start_byte(),
        RouterDef {
            prefix,
            guards,
            notes,
            is_root: callee == "FastAPI",
        },
    ));
}

fn record_router_use(node: Node<'_>, source: &str, events: &mut BTreeMap<String, NameEvents>) {
    let Some(function) = ast::call_function(node) else {
        return;
    };
    let Some((object, attribute)) = ast::attribute_parts(function, source) else {
        return;
    };
    let object = ast::unwrap_parentheses(object);
    if object.kind() != "identifier" {
        return;
    }
    let is_route = matches!(
        attribute,
        "get"
            | "post"
            | "put"
            | "patch"
            | "delete"
            | "head"
            | "options"
            | "trace"
            | "api_route"
            | "websocket"
    ) || IMPERATIVE_ROUTES.contains(&attribute);
    let is_include = attribute == "include_router";
    if !is_route && !is_include {
        return;
    }
    let name = ast::text(object, source).trim().to_string();
    record_use(events, name, node.start_byte());
    if is_include && let Some(child) = ast::positional_args(node).into_iter().next() {
        let child = ast::unwrap_parentheses(child);
        let child_name = match child.kind() {
            "identifier" => Some(ast::text(child, source).trim().to_string()),
            "attribute" => ast::text(child, source)
                .trim()
                .split('.')
                .next()
                .map(|part| part.trim().to_string()),
            _ => None,
        };
        if let Some(child_name) = child_name.filter(|name| !name.is_empty()) {
            record_use(events, child_name, node.start_byte());
        }
    }
}

fn record_use(events: &mut BTreeMap<String, NameEvents>, name: String, byte: usize) {
    let entry = events.entry(name).or_default();
    entry.last_use = Some(entry.last_use.map_or(byte, |last| last.max(byte)));
}

/// Collect every include call plus notes for calls whose target is dynamic.
pub(crate) fn collect_raw_includes(
    root: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> (Vec<RawInclude>, Vec<String>) {
    let mut includes = Vec::new();
    let mut unresolved = Vec::new();
    ast::walk_tree(root, &mut |node| {
        if node.kind() != "call" {
            return;
        }
        let Some(function) = ast::call_function(node) else {
            return;
        };
        if function.kind() != "attribute" {
            return;
        }
        let Some((parent_node, attribute)) = ast::attribute_parts(function, source) else {
            return;
        };
        if attribute != "include_router" {
            return;
        }
        if parent_node.kind() != "identifier" {
            unresolved.push(
                "include_router parent is not a simple identifier; router mounting cannot be modeled statically"
                    .to_owned(),
            );
            return;
        }
        let Some(child_node) = ast::positional_args(node).into_iter().next() else {
            unresolved.push("include_router call has no router argument".to_owned());
            return;
        };
        let child_node = ast::unwrap_parentheses(child_node);
        let Some(child) = include_child_path(child_node, source) else {
            unresolved.push(
                "include_router target is not a simple identifier; cross-file or dynamic router mounting cannot be modeled statically"
                    .to_owned(),
            );
            return;
        };
        let mut notes = Vec::new();
        let prefix = static_prefix(node, source, "include_router", &mut notes);
        let guards = ast::keyword_value(node, "dependencies", source)
            .map(|value| guards::guards_from_dependencies_value(value, source, policy))
            .unwrap_or_default();
        includes.push(RawInclude {
            parent: ast::text(parent_node, source).to_string(),
            child,
            prefix,
            guards,
            notes,
        });
    });
    (includes, unresolved)
}

fn include_child_path(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    match node.kind() {
        "identifier" => Some(vec![ast::text(node, source).trim().to_string()]),
        "attribute" => {
            let text = ast::text(node, source).trim();
            let parts: Vec<String> = text
                .split('.')
                .map(|part| part.trim().to_string())
                .collect();
            if parts.len() >= 2 && parts.iter().all(|part| is_identifier(part)) {
                Some(parts)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_identifier(part: &str) -> bool {
    let mut chars = part.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_alphabetic())
        && chars.all(|character| character == '_' || character.is_alphanumeric())
}

fn static_prefix(call: Node<'_>, source: &str, owner: &str, notes: &mut Vec<String>) -> String {
    let Some(value) = ast::keyword_value(call, "prefix", source) else {
        return String::new();
    };
    if let Some(prefix) = ast::string_literal(value, source) {
        return prefix;
    }
    notes.push(format!(
        "{owner} prefix is not a string literal and cannot be modeled statically"
    ));
    String::new()
}
