//! `FastAPI` router/decorator discovery and endpoint assembly.

use authproof_ir::{AuthGuard, EndpointIr, HttpMethod};
use tree_sitter::Node;

use super::analyzer::{self, Analyzer};
use super::ast;
use super::context::ModuleCtx;
use super::guards;
use super::project::ProjectIndex;

use super::route_methods::path_parameters;
pub(crate) use super::route_methods::{
    join_path, method_label, parse_method, parse_method_sequence,
};
pub(crate) use super::route_routers::{
    RawInclude, RouterDef, collect_raw_includes, collect_routers,
};

/// Method names that register routes imperatively and must stay unmodeled.
pub(super) const IMPERATIVE_ROUTES: [&str; 4] = [
    "add_api_route",
    "add_route",
    "add_api_websocket_route",
    "add_websocket_route",
];

struct RouteDecorator {
    methods: Vec<HttpMethod>,
    path: String,
    router: String,
    guards: Vec<AuthGuard>,
    notes: Vec<String>,
}

/// One endpoint extracted from Python source plus whether it lives on an
/// `APIRouter` (as opposed to the root `FastAPI` application).
pub(crate) struct ExtractedEndpoint {
    pub endpoint: EndpointIr,
    pub router_backed: bool,
}

/// Extract every decorated `FastAPI` route handler in one module using
/// cross-file mount information from the project index.
pub(crate) fn extract_module(
    root: Node<'_>,
    ctx: &ModuleCtx<'_>,
    project: &ProjectIndex,
) -> Vec<ExtractedEndpoint> {
    let mut endpoints = Vec::new();
    let mut decorated = Vec::new();
    // Why: routes are commonly declared inside an application factory, not
    // only at module top level; walking the full tree avoids dropping them.
    ast::walk_tree(root, &mut |node| {
        if node.kind() == "decorated_definition" {
            decorated.push(node);
        }
    });
    for child in decorated {
        let Some(definition) = child
            .child_by_field_name("definition")
            .filter(|definition| definition.kind() == "function_definition")
        else {
            continue;
        };
        let decorators = collect_route_decorators(child, ctx);
        if decorators.is_empty() {
            continue;
        }
        let Some(handler_name) = definition
            .child_by_field_name("name")
            .map(|name| ast::text(name, ctx.source).to_string())
        else {
            continue;
        };
        for route in decorators {
            let router_ref = project
                .exports(&ctx.file)
                .and_then(|exports| exports.symbols.get(&route.router))
                .and_then(|symbol| symbol.router.clone());
            let router_backed = !router_ref
                .as_ref()
                .and_then(|reference| project.router_def(reference))
                .is_some_and(|router| router.is_root);
            let mounts = router_ref
                .as_ref()
                .and_then(|reference| project.router_mounts(reference))
                .map_or_else(
                    || {
                        vec![(
                            String::new(),
                            Vec::new(),
                            vec![format!(
                                "router `{}` is not defined; prefix and dependencies cannot be resolved",
                                route.router
                            )],
                        )]
                    },
                    ToOwned::to_owned,
                );
            for (router_prefix, router_guards, router_notes) in mounts {
                let full_path = join_path(&router_prefix, &route.path);
                let path_params = path_parameters(&full_path);
                let (mut env, mut parameter_guards) =
                    analyzer::build_handler_env(definition, &path_params, ctx);
                let mut endpoint_guards = Vec::new();
                for guard in router_guards
                    .into_iter()
                    .chain(route.guards.iter().cloned())
                    .chain(parameter_guards.drain(..))
                {
                    if !endpoint_guards.contains(&guard) {
                        endpoint_guards.push(guard);
                    }
                }
                let analysis = Analyzer::analyze_handler(definition, &mut env, ctx);
                let mut notes = Vec::new();
                for note in route
                    .notes
                    .iter()
                    .chain(router_notes.iter())
                    .chain(analysis.notes.iter())
                {
                    if !notes.contains(note) {
                        notes.push(note.clone());
                    }
                }
                for method in &route.methods {
                    let id = format!("{} {}", method_label(*method), full_path);
                    endpoints.push(ExtractedEndpoint {
                        router_backed,
                        endpoint: EndpointIr {
                            id,
                            method: *method,
                            path: full_path.clone(),
                            handler_name: handler_name.clone(),
                            guards: endpoint_guards.clone(),
                            accesses: analysis.accesses.clone(),
                            span: ast::span(definition, &ctx.file),
                            unmodeled_notes: notes.clone(),
                            session_gucs: analysis.session_gucs.clone(),
                            referenced_functions: analysis.referenced_functions.clone(),
                        },
                    });
                }
            }
        }
    }
    endpoints
}

fn collect_route_decorators(decorated: Node<'_>, ctx: &ModuleCtx<'_>) -> Vec<RouteDecorator> {
    let mut routes = Vec::new();
    let mut cursor = decorated.walk();
    let decorators: Vec<Node<'_>> = decorated
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "decorator")
        .collect();
    for decorator in decorators {
        let Some(expression) = ast::first_named_child(decorator) else {
            continue;
        };
        let expression = ast::unwrap_parentheses(expression);
        if expression.kind() != "call" {
            continue;
        }
        let Some(function) = ast::call_function(expression) else {
            continue;
        };
        let Some((router_node, attribute)) = ast::attribute_parts(function, ctx.source) else {
            continue;
        };
        let mut notes = Vec::new();
        let receiver_text = ast::text(router_node, ctx.source).trim();
        let receiver = if router_node.kind() == "identifier" {
            receiver_text.to_string()
        } else {
            // Why: a non-identifier receiver such as `self.app` or `factory()`
            // cannot be resolved to a router, so surface the route as
            // unmodeled instead of silently dropping it.
            notes.push(format!(
                "route decorator receiver `{receiver_text}` is not a simple identifier; router prefix and dependencies cannot be modeled statically"
            ));
            receiver_text.to_string()
        };
        let methods = if attribute == "websocket" {
            notes.push(
                "websocket route decorators are not modeled; authorization on websocket handlers cannot be verified statically"
                    .to_owned(),
            );
            vec![HttpMethod::Any]
        } else {
            let Some(methods) = decorator_methods(attribute, expression, ctx) else {
                continue;
            };
            methods
        };
        let path_node = ast::positional_args(expression)
            .into_iter()
            .next()
            .or_else(|| ast::keyword_value(expression, "path", ctx.source));
        let path = if let Some(node) = path_node {
            if let Some(path) = ast::string_literal(node, ctx.source) {
                path
            } else {
                notes.push(
                    "route path is not a string literal and cannot be modeled statically"
                        .to_owned(),
                );
                String::new()
            }
        } else {
            notes.push("route decorator has no static path argument".to_owned());
            String::new()
        };
        let decorator_guards = ast::keyword_value(expression, "dependencies", ctx.source)
            .map(|value| guards::guards_from_dependencies_value(value, ctx.source, ctx.policy))
            .unwrap_or_default();
        routes.push(RouteDecorator {
            methods,
            path,
            router: receiver,
            guards: decorator_guards,
            notes,
        });
    }
    routes
}

fn decorator_methods(
    attribute: &str,
    call: Node<'_>,
    ctx: &ModuleCtx<'_>,
) -> Option<Vec<HttpMethod>> {
    if attribute == "api_route" {
        let Some(methods_node) = ast::keyword_value(call, "methods", ctx.source) else {
            // FastAPI defaults `api_route` without `methods` to GET.
            return Some(vec![HttpMethod::Get]);
        };
        return Some(parse_method_sequence(methods_node, ctx.source));
    }
    parse_method(attribute).map(|method| vec![method])
}
