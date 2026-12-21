//! Small tree-sitter helpers shared by the Python extractor modules.

use std::path::Path;

use authproof_ir::SourceSpan;
use tree_sitter::Node;

/// Source text covered by `node`.
pub(crate) fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

/// Convert a tree-sitter node's start position into an IR source span.
pub(crate) fn span(node: Node<'_>, file: &Path) -> SourceSpan {
    let start = node.start_position();
    SourceSpan {
        file: file.to_path_buf(),
        line: start.row + 1,
        column: start.column + 1,
        byte_start: node.start_byte(),
        byte_end: node.end_byte(),
    }
}

/// Peel redundant parentheses around an expression.
pub(crate) fn unwrap_parentheses(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let Some(child) = node.named_children(&mut cursor).next() else {
            break;
        };
        node = child;
    }
    node
}

/// The callable expression of a `call` node.
pub(crate) fn call_function(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("function")
}

/// The `argument_list` of a `call` node.
pub(crate) fn call_arguments(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("arguments")
}

/// Positional arguments of a call, excluding keyword arguments and splats.
pub(crate) fn positional_args(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(arguments) = call_arguments(call) else {
        return Vec::new();
    };
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .filter(|argument| argument.kind() != "keyword_argument")
        .collect()
}

/// Keyword arguments of a call as `(name node, value node)` pairs.
pub(crate) fn keyword_args(call: Node<'_>) -> Vec<(Node<'_>, Node<'_>)> {
    let Some(arguments) = call_arguments(call) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut cursor = arguments.walk();
    for argument in arguments.named_children(&mut cursor) {
        if argument.kind() != "keyword_argument" {
            continue;
        }
        if let (Some(name), Some(value)) = (
            argument.child_by_field_name("name"),
            argument.child_by_field_name("value"),
        ) {
            result.push((name, value));
        }
    }
    result
}

/// Value of a keyword argument, if present.
pub(crate) fn keyword_value<'a>(call: Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
    keyword_args(call)
        .into_iter()
        .find(|(key, _)| text(*key, source) == name)
        .map(|(_, value)| value)
}

/// The final segment of a function reference (`foo.bar` becomes `bar`).
pub(crate) fn callee_name(call: Node<'_>, source: &str) -> Option<String> {
    let function = call_function(call)?;
    match function.kind() {
        "identifier" => Some(text(function, source).to_string()),
        "attribute" => function
            .child_by_field_name("attribute")
            .map(|attribute| text(attribute, source).to_string()),
        _ => None,
    }
}

/// Split an attribute node into its receiver and attribute name.
pub(crate) fn attribute_parts<'a>(node: Node<'a>, source: &'a str) -> Option<(Node<'a>, &'a str)> {
    if node.kind() != "attribute" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let attribute = node.child_by_field_name("attribute")?;
    Some((object, text(attribute, source)))
}

/// Extract a static string literal, rejecting f-strings with interpolation.
pub(crate) fn string_literal(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "string" => {
            if string_is_dynamic(node, source) {
                return None;
            }
            parse_string_source(text(node, source))
        }
        "concatenated_string" => {
            let mut cursor = node.walk();
            let mut joined = String::new();
            for child in node.named_children(&mut cursor) {
                let part = string_literal(child, source)?;
                joined.push_str(&part);
            }
            Some(joined)
        }
        _ => None,
    }
}

/// Whether a string node uses interpolation or is an f-string.
pub(crate) fn string_is_dynamic(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "string" => {
            let raw = text(node, source).trim_start();
            let prefix = raw
                .find(['\'', '"'])
                .map_or("", |quote| raw.get(..quote).unwrap_or(""));
            if prefix.contains(['f', 'F']) {
                return true;
            }
            node_contains_kind(node, "interpolation")
        }
        "concatenated_string" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|child| string_is_dynamic(child, source))
        }
        _ => false,
    }
}

fn node_contains_kind(node: Node<'_>, kind: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| child.kind() == kind || node_contains_kind(child, kind))
}

fn parse_string_source(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let quote_index = trimmed.find(['\'', '"'])?;
    let prefix = trimmed.get(..quote_index).unwrap_or("");
    if prefix.contains(['f', 'F']) {
        return None;
    }
    let rest = trimmed.get(quote_index..)?;
    let quote = if rest.starts_with("\"\"\"") {
        "\"\"\""
    } else if rest.starts_with("'''") {
        "'''"
    } else if rest.starts_with('"') {
        "\""
    } else if rest.starts_with('\'') {
        "'"
    } else {
        return None;
    };
    let body = rest.get(quote.len()..)?;
    let closing = body.rfind(quote)?;
    let inner = body.get(..closing)?;
    if prefix.contains(['r', 'R']) {
        Some(inner.to_string())
    } else {
        Some(unescape(inner))
    }
}

fn unescape(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('t') => output.push('\t'),
            Some('\\') | None => output.push('\\'),
            Some('\'') => output.push('\''),
            Some('"') => output.push('"'),
            Some(other) => {
                output.push('\\');
                output.push(other);
            }
        }
    }
    output
}

/// Visit `node` and every descendant in source order.
pub(crate) fn walk_tree<'a>(node: Node<'a>, visitor: &mut impl FnMut(Node<'a>)) {
    visitor(node);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_tree(child, visitor);
    }
}

/// First named child of a node, if any.
pub(crate) fn first_named_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).next()
}

/// Names of static string elements in a list, tuple, or set node.
pub(crate) fn string_sequence(node: Node<'_>, source: &str) -> Vec<String> {
    let node = unwrap_parentheses(node);
    match node.kind() {
        "list" | "tuple" | "set" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter_map(|child| string_literal(child, source))
                .collect()
        }
        _ => string_literal(node, source).into_iter().collect(),
    }
}
