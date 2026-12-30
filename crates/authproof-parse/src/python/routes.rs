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
    notes: Vec<String>,
    is_root: bool,
}

struct IncludeEdge {
    parent: String,
    child: String,
    prefix: String,
    guards: Vec<AuthGuard>,
    notes: Vec<String>,
}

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

/// Result of extracting routes from one Python module.
pub(crate) struct RouteExtraction {
    pub endpoints: Vec<ExtractedEndpoint>,
    pub unresolved_includes: Vec<String>,
}

/// Extract every decorated `FastAPI` route handler in one module.
pub(crate) fn extract<'a>(root: Node<'a>, ctx: &ModuleCtx<'a>) -> RouteExtraction {
    let routers = collect_routers(root, ctx);
    let (includes, mut unresolved_includes) = collect_includes(root, ctx, &routers);
    unresolved_includes.sort();
    unresolved_includes.dedup();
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
            let router_backed = !routers
                .get(&route.router)
                .is_some_and(|router| router.is_root);
            let mounts =
                resolve_router_mounts(&route.router, &routers, &includes, &mut HashSet::new());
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
    RouteExtraction {
        endpoints,
        unresolved_includes,
    }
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
        let mut notes = Vec::new();
        let prefix = static_prefix(right, ctx, "APIRouter", &mut notes);
        let guards = ast::keyword_value(right, "dependencies", ctx.source)
            .map(|value| guards::guards_from_dependencies_value(value, ctx.source, ctx.policy))
            .unwrap_or_default();
        routers.insert(
            ast::text(left, ctx.source).to_string(),
            RouterDef {
                prefix,
                guards,
                notes,
                is_root: callee == "FastAPI",
            },
        );
    });
    routers
}

fn collect_includes<'a>(
    root: Node<'a>,
    ctx: &ModuleCtx<'a>,
    routers: &HashMap<String, RouterDef>,
) -> (Vec<IncludeEdge>, Vec<String>) {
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
        let Some((parent_node, attribute)) = ast::attribute_parts(function, ctx.source) else {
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
        if child_node.kind() != "identifier" {
            unresolved.push(
                "include_router target is not a simple identifier; cross-file or dynamic router mounting cannot be modeled statically"
                    .to_owned(),
            );
            return;
        }
        let child_name = ast::text(child_node, ctx.source).to_string();
        if !routers.contains_key(&child_name) {
            unresolved.push(format!(
                "include_router target `{child_name}` is not defined in this module; cross-file or dynamic router mounting cannot be modeled statically"
            ));
        }
        let mut notes = Vec::new();
        let prefix = static_prefix(node, ctx, "include_router", &mut notes);
        let guards = ast::keyword_value(node, "dependencies", ctx.source)
            .map(|value| guards::guards_from_dependencies_value(value, ctx.source, ctx.policy))
            .unwrap_or_default();
        includes.push(IncludeEdge {
            parent: ast::text(parent_node, ctx.source).to_string(),
            child: child_name,
            prefix,
            guards,
            notes,
        });
    });
    (includes, unresolved)
}

type RouterMount = (String, Vec<AuthGuard>, Vec<String>);

fn resolve_router_mounts(
    name: &str,
    routers: &HashMap<String, RouterDef>,
    includes: &[IncludeEdge],
    visiting: &mut HashSet<String>,
) -> Vec<RouterMount> {
    let Some(router) = routers.get(name) else {
        return vec![(
            String::new(),
            Vec::new(),
            vec![format!(
                "router `{name}` is not defined in this module; prefix and dependencies cannot be resolved"
            )],
        )];
    };
    let base_prefix = router.prefix.clone();
    let base_guards = router.guards.clone();
    let base_notes = router.notes.clone();
    if !visiting.insert(name.to_string()) {
        return vec![(
            base_prefix,
            base_guards,
            vec![format!("cyclic include_router involving `{name}`")],
        )];
    }
    let edges: Vec<&IncludeEdge> = includes.iter().filter(|edge| edge.child == name).collect();
    let mounts = if edges.is_empty() {
        vec![(base_prefix, base_guards, base_notes)]
    } else {
        let mut mounts: Vec<RouterMount> = Vec::new();
        for edge in edges {
            let parent_mounts = resolve_router_mounts(&edge.parent, routers, includes, visiting);
            for (parent_prefix, parent_guards, parent_notes) in parent_mounts {
                let prefix = join_path(&join_path(&parent_prefix, &edge.prefix), &base_prefix);
                let mut guards = parent_guards;
                for guard in edge
                    .guards
                    .iter()
                    .cloned()
                    .chain(base_guards.iter().cloned())
                {
                    if !guards.contains(&guard) {
                        guards.push(guard);
                    }
                }
                let mut notes = parent_notes;
                for note in edge.notes.iter().chain(base_notes.iter()) {
                    if !notes.contains(note) {
                        notes.push(note.clone());
                    }
                }
                if !mounts
                    .iter()
                    .any(|(existing_prefix, existing_guards, existing_notes)| {
                        existing_prefix == &prefix
                            && existing_guards == &guards
                            && existing_notes == &notes
                    })
                {
                    mounts.push((prefix, guards, notes));
                }
            }
        }
        mounts
    };
    visiting.remove(name);
    mounts
}

fn static_prefix(
    call: Node<'_>,
    ctx: &ModuleCtx<'_>,
    owner: &str,
    notes: &mut Vec<String>,
) -> String {
    let Some(value) = ast::keyword_value(call, "prefix", ctx.source) else {
        return String::new();
    };
    if let Some(prefix) = ast::string_literal(value, ctx.source) {
        return prefix;
    }
    notes.push(format!(
        "{owner} prefix is not a string literal and cannot be modeled statically"
    ));
    String::new()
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
        let path_node = ast::positional_args(expression)
            .into_iter()
            .next()
            .or_else(|| ast::keyword_value(expression, "path", ctx.source));
        let mut notes = Vec::new();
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
            router: ast::text(router_node, ctx.source).to_string(),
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
        let names = ast::string_sequence(methods_node, ctx.source);
        let mut methods = Vec::new();
        let mut unparsed = names.is_empty();
        for name in &names {
            match parse_method(name) {
                Some(method) if !methods.contains(&method) => methods.push(method),
                Some(_) => {}
                None => unparsed = true,
            }
        }
        if unparsed {
            // A dynamic or partially unknown method list is modeled as every method so
            // route rules still apply; dropping it would silently skip checks.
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
        "head" => Some(HttpMethod::Head),
        "options" => Some(HttpMethod::Options),
        "trace" => Some(HttpMethod::Trace),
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
        HttpMethod::Head => "HEAD",
        HttpMethod::Options => "OPTIONS",
        HttpMethod::Trace => "TRACE",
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
