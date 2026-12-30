//! `FastAPI` router/decorator discovery and endpoint assembly.

use std::collections::{HashMap, HashSet};

use authproof_ir::{AuthGuard, EndpointIr, HttpMethod};
use tree_sitter::Node;

use super::analyzer::{self, Analyzer};
use super::ast;
use super::context::ModuleCtx;
use super::guards;

struct RouterDef {
    prefix: String,
    guards: Vec<AuthGuard>,
}

struct IncludeEdge {
    parent: String,
    child: String,
    prefix: String,
    guards: Vec<AuthGuard>,
}

struct RouteDecorator {
    methods: Vec<HttpMethod>,
    path: String,
    router: String,
    guards: Vec<AuthGuard>,
}

/// Extract every decorated `FastAPI` route handler in one module.
pub(crate) fn extract<'a>(root: Node<'a>, ctx: &ModuleCtx<'a>) -> Vec<EndpointIr> {
    let routers = collect_routers(root, ctx);
    let includes = collect_includes(root, ctx);
    let mut endpoints = Vec::new();
    let mut cursor = root.walk();
    let children: Vec<Node<'a>> = root.named_children(&mut cursor).collect();
    for child in children {
        if child.kind() != "decorated_definition" {
            continue;
        }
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
            let (router_prefix, router_guards) =
                resolve_router(&route.router, &routers, &includes, &mut HashSet::new());
            let full_path = join_path(&router_prefix, &route.path);
            let path_params = path_parameters(&full_path);
            let (mut env, mut parameter_guards) =
                analyzer::build_handler_env(definition, &path_params, ctx);
            let mut endpoint_guards = Vec::new();
            for guard in router_guards
                .into_iter()
                .chain(route.guards)
                .chain(parameter_guards.drain(..))
            {
                if !endpoint_guards.contains(&guard) {
                    endpoint_guards.push(guard);
                }
            }
            let analysis = Analyzer::analyze_handler(definition, &mut env, ctx);
            for method in route.methods {
                let id = format!("{} {}", method_label(method), full_path);
                endpoints.push(EndpointIr {
                    id,
                    method,
                    path: full_path.clone(),
                    handler_name: handler_name.clone(),
                    guards: endpoint_guards.clone(),
                    accesses: analysis.accesses.clone(),
                    span: ast::span(definition, &ctx.file),
                    unmodeled_notes: analysis.notes.clone(),
                    session_gucs: analysis.session_gucs.clone(),
                    referenced_functions: analysis.referenced_functions.clone(),
                });
            }
        }
    }
    endpoints
}

fn collect_routers<'a>(root: Node<'a>, ctx: &ModuleCtx<'a>) -> HashMap<String, RouterDef> {
    let mut routers = HashMap::new();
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
        let right = ast::unwrap_parentheses(right);
        if right.kind() != "call" {
            return;
        }
        let Some(callee) = ast::callee_name(right, ctx.source) else {
            return;
        };
        if !matches!(callee.as_str(), "APIRouter" | "FastAPI") {
            return;
        }
        let prefix = ast::keyword_value(right, "prefix", ctx.source)
            .and_then(|value| ast::string_literal(value, ctx.source))
            .unwrap_or_default();
        let guards = ast::keyword_value(right, "dependencies", ctx.source)
            .map(|value| guards::guards_from_dependencies_value(value, ctx.source, ctx.policy))
            .unwrap_or_default();
        routers.insert(
            ast::text(left, ctx.source).to_string(),
            RouterDef { prefix, guards },
        );
    });
    routers
}

fn collect_includes<'a>(root: Node<'a>, ctx: &ModuleCtx<'a>) -> Vec<IncludeEdge> {
    let mut includes = Vec::new();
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
        let Some((parent_node, attribute)) = ast::attribute_parts(function, ctx.source) else {
            return;
        };
        if attribute != "include_router" || parent_node.kind() != "identifier" {
            return;
        }
        let Some(child_node) = ast::positional_args(node).into_iter().next() else {
            return;
        };
        let child_node = ast::unwrap_parentheses(child_node);
        if child_node.kind() != "identifier" {
            return;
        }
        let prefix = ast::keyword_value(node, "prefix", ctx.source)
            .and_then(|value| ast::string_literal(value, ctx.source))
            .unwrap_or_default();
        let guards = ast::keyword_value(node, "dependencies", ctx.source)
            .map(|value| guards::guards_from_dependencies_value(value, ctx.source, ctx.policy))
            .unwrap_or_default();
        includes.push(IncludeEdge {
            parent: ast::text(parent_node, ctx.source).to_string(),
            child: ast::text(child_node, ctx.source).to_string(),
            prefix,
            guards,
        });
    });
    includes
}

fn resolve_router(
    name: &str,
    routers: &HashMap<String, RouterDef>,
    includes: &[IncludeEdge],
    visiting: &mut HashSet<String>,
) -> (String, Vec<AuthGuard>) {
    let (base_prefix, base_guards) = routers
        .get(name)
        .map(|router| (router.prefix.clone(), router.guards.clone()))
        .unwrap_or_default();
    if !visiting.insert(name.to_string()) {
        return (base_prefix, base_guards);
    }
    let edge = includes.iter().find(|edge| edge.child == name);
    let Some(edge) = edge else {
        visiting.remove(name);
        return (base_prefix, base_guards);
    };
    let (parent_prefix, parent_guards) = resolve_router(&edge.parent, routers, includes, visiting);
    visiting.remove(name);
    let prefix = join_path(&join_path(&parent_prefix, &edge.prefix), &base_prefix);
    let mut guards = parent_guards;
    for guard in edge.guards.iter().cloned().chain(base_guards) {
        if !guards.contains(&guard) {
            guards.push(guard);
        }
    }
    (prefix, guards)
}

fn collect_route_decorators<'a>(decorated: Node<'a>, ctx: &ModuleCtx<'a>) -> Vec<RouteDecorator> {
    let mut routes = Vec::new();
    let mut cursor = decorated.walk();
    let decorators: Vec<Node<'a>> = decorated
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
        if router_node.kind() != "identifier" {
            continue;
        }
        let Some(methods) = decorator_methods(attribute, expression, ctx) else {
            continue;
        };
        let path = ast::positional_args(expression)
            .into_iter()
            .next()
            .and_then(|path| ast::string_literal(path, ctx.source))
            .unwrap_or_default();
        let decorator_guards = ast::keyword_value(expression, "dependencies", ctx.source)
            .map(|value| guards::guards_from_dependencies_value(value, ctx.source, ctx.policy))
            .unwrap_or_default();
        routes.push(RouteDecorator {
            methods,
            path,
            router: ast::text(router_node, ctx.source).to_string(),
            guards: decorator_guards,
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
        let names = ast::string_sequence(methods_node, ctx.source);
        let methods: Vec<HttpMethod> = names.iter().filter_map(|name| parse_method(name)).collect();
        if methods.is_empty() {
            return Some(vec![HttpMethod::Any]);
        }
        return Some(methods);
    }
    parse_method(attribute).map(|method| vec![method])
}

fn parse_method(name: &str) -> Option<HttpMethod> {
    match name.to_ascii_lowercase().as_str() {
        "get" => Some(HttpMethod::Get),
        "post" => Some(HttpMethod::Post),
        "put" => Some(HttpMethod::Put),
        "patch" => Some(HttpMethod::Patch),
        "delete" => Some(HttpMethod::Delete),
        _ => None,
    }
}

fn method_label(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Any => "ANY",
    }
}

fn join_path(prefix: &str, path: &str) -> String {
    let mut combined = String::new();
    if prefix.is_empty() {
        combined.push_str(path);
    } else if path.is_empty() {
        combined.push_str(prefix);
    } else {
        combined.push_str(prefix.trim_end_matches('/'));
        if !path.starts_with('/') {
            combined.push('/');
        }
        combined.push_str(path);
    }
    if combined.is_empty() {
        return "/".to_string();
    }
    if !combined.starts_with('/') {
        combined.insert(0, '/');
    }
    combined
}

fn path_parameters(path: &str) -> HashSet<String> {
    let mut parameters = HashSet::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        let raw = &after[..end];
        let name = raw.split(':').next().unwrap_or(raw).trim();
        if !name.is_empty() {
            parameters.insert(name.to_string());
        }
        rest = &after[end + 1..];
    }
    parameters
}
