//! Python / `FastAPI` / `SQLAlchemy` extraction.

mod analyzer;
pub(crate) mod ast;
mod context;
mod env;
mod expr;
mod guards;
mod guc;
mod params;
mod predicate;
mod routes;

pub(crate) use routes::ExtractedEndpoint;
mod service;

use std::path::Path;

use authproof_ir::{EndpointIr, PolicySpec};
use tree_sitter::{Node, Parser};

use crate::ParseError;

/// Parse one Python source file and extract every `FastAPI` endpoint.
pub(crate) fn extract_file(
    path: &Path,
    source: &str,
    policy: &PolicySpec,
) -> Result<Vec<EndpointIr>, ParseError> {
    let extraction = extract_file_detailed(path, source, policy)?;
    Ok(extraction
        .endpoints
        .into_iter()
        .map(|extracted| extracted.endpoint)
        .collect())
}

/// Parse one Python source file and retain router metadata for workspace-level
/// soundness checks.
pub(crate) fn extract_file_detailed(
    path: &Path,
    source: &str,
    policy: &PolicySpec,
) -> Result<routes::RouteExtraction, ParseError> {
    let tree = parse_tree(path, source)?;
    let ctx = context::build(tree.root_node(), source, path.to_path_buf(), policy);
    Ok(routes::extract(tree.root_node(), &ctx))
}

/// Parse one Python source file into a syntax tree, rejecting syntax errors.
pub(crate) fn parse_tree(path: &Path, source: &str) -> Result<tree_sitter::Tree, ParseError> {
    let mut parser = Parser::new();
    let language: tree_sitter::Language = tree_sitter_python::LANGUAGE.into();
    parser
        .set_language(&language)
        .map_err(|error| ParseError::ParserSetup {
            parser: "python",
            message: error.to_string(),
        })?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| ParseError::PythonSyntax {
            path: path.to_path_buf(),
            line: 1,
            column: 1,
            message: "parser produced no syntax tree".to_string(),
        })?;
    if tree.root_node().has_error() {
        return Err(syntax_error(path, source, tree.root_node()));
    }
    Ok(tree)
}

fn syntax_error(path: &Path, source: &str, root: Node<'_>) -> ParseError {
    let Some(node) = first_error_node(root) else {
        return ParseError::PythonSyntax {
            path: path.to_path_buf(),
            line: 1,
            column: 1,
            message: "unclassified syntax error".to_string(),
        };
    };
    let position = node.start_position();
    let message = if node.is_missing() {
        format!("missing {}", node.kind())
    } else {
        let snippet = source
            .get(node.byte_range())
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .trim();
        if snippet.is_empty() {
            format!("unexpected {}", node.kind())
        } else {
            format!(
                "unexpected {} near `{}`",
                node.kind(),
                truncate(snippet, 80)
            )
        }
    };
    ParseError::PythonSyntax {
        path: path.to_path_buf(),
        line: position.row + 1,
        column: position.column + 1,
        message,
    }
}

fn first_error_node(node: Node<'_>) -> Option<Node<'_>> {
    if node.is_error() || node.is_missing() {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() || child.is_missing() {
            if let Some(found) = first_error_node(child) {
                return Some(found);
            }
        }
    }
    None
}

fn truncate(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let prefix: String = input.chars().take(max_chars).collect();
    format!("{prefix}...")
}
