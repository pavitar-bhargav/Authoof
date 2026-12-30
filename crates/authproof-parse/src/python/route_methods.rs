//! HTTP method parsing and route path helpers.

use std::collections::HashSet;

use authproof_ir::HttpMethod;
use tree_sitter::Node;

use super::ast;

/// Parse a literal list of HTTP methods; dynamic or partially unknown lists
/// widen to `Any` so route rules still apply.
pub(crate) fn parse_method_sequence(node: Node<'_>, source: &str) -> Vec<HttpMethod> {
    let names = ast::string_sequence(node, source);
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
        vec![HttpMethod::Any]
    } else {
        methods
    }
}

pub(crate) fn parse_method(name: &str) -> Option<HttpMethod> {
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

pub(crate) fn method_label(method: HttpMethod) -> &'static str {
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

pub(crate) fn join_path(prefix: &str, path: &str) -> String {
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

pub(super) fn path_parameters(path: &str) -> HashSet<String> {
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
