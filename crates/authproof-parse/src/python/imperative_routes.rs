//! Detection of `FastAPI` route registrations that cannot be modeled statically.

use authproof_ir::{EndpointIr, HttpMethod};
use tree_sitter::Node;

use super::ast;
use super::context::ModuleCtx;
use super::routes::{self, ExtractedEndpoint, IMPERATIVE_ROUTES};

/// Emit an explicit `Unmodeled` endpoint for every imperative route
/// registration so dynamic registration never disappears from a report.
pub(crate) fn extract_module(root: Node<'_>, ctx: &ModuleCtx<'_>) -> Vec<ExtractedEndpoint> {
    let mut endpoints = Vec::new();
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
        let Some((_, attribute)) = ast::attribute_parts(function, ctx.source) else {
            return;
        };
        if !IMPERATIVE_ROUTES.contains(&attribute) {
            return;
        }
        endpoints.extend(endpoints_for_call(node, attribute, ctx));
    });
    endpoints
}

fn endpoints_for_call(
    call: Node<'_>,
    attribute: &str,
    ctx: &ModuleCtx<'_>,
) -> Vec<ExtractedEndpoint> {
    let (raw_path, mut notes) = route_path(call, attribute, ctx.source);
    let path = routes::join_path("", &raw_path);
    let handler_name = handler_name(call, ctx.source);
    let reason = if attribute.contains("websocket") {
        format!(
            "websocket route registered with `{attribute}` is not modeled; authorization on websocket handlers cannot be verified statically"
        )
    } else {
        format!(
            "route registered with `{attribute}` cannot be modeled statically; declare it with a FastAPI decorator such as `@app.get(...)` so its guards and data access can be verified"
        )
    };
    notes.push(reason);
    let methods = if matches!(attribute, "add_api_route" | "add_route") {
        ast::keyword_value(call, "methods", ctx.source).map_or_else(
            || vec![HttpMethod::Get],
            |methods| routes::parse_method_sequence(methods, ctx.source),
        )
    } else {
        vec![HttpMethod::Any]
    };
    methods
        .into_iter()
        .map(|method| ExtractedEndpoint {
            router_backed: false,
            endpoint: EndpointIr {
                id: format!("{} {path}", routes::method_label(method)),
                method,
                path: path.clone(),
                handler_name: handler_name.clone(),
                guards: Vec::new(),
                accesses: Vec::new(),
                span: ast::span(call, &ctx.file),
                unmodeled_notes: notes.clone(),
                session_gucs: Vec::new(),
                referenced_functions: Vec::new(),
            },
        })
        .collect()
}

fn route_path(call: Node<'_>, attribute: &str, source: &str) -> (String, Vec<String>) {
    let path_node = ast::positional_args(call)
        .into_iter()
        .next()
        .or_else(|| ast::keyword_value(call, "path", source));
    let Some(path_node) = path_node else {
        return (
            String::new(),
            vec![format!("`{attribute}` call has no path argument")],
        );
    };
    match ast::string_literal(path_node, source) {
        Some(path) => (path, Vec::new()),
        None => (
            String::new(),
            vec!["route path is not a string literal and cannot be modeled statically".to_owned()],
        ),
    }
}

fn handler_name(call: Node<'_>, source: &str) -> String {
    let positional = ast::positional_args(call);
    let node = positional
        .get(1)
        .copied()
        .or_else(|| ast::keyword_value(call, "endpoint", source));
    match node {
        Some(node) if matches!(node.kind(), "identifier" | "attribute") => {
            ast::text(node, source).trim().to_owned()
        }
        _ => "<dynamic>".to_owned(),
    }
}
