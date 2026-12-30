//! Python / `FastAPI` / `SQLAlchemy` extraction.

mod analyzer;
pub(crate) mod ast;
mod context;
mod env;
mod expr;
mod guards;
mod guc;
mod imperative_routes;
mod params;
mod predicate;
mod project;
mod route_methods;
mod route_routers;
mod routes;
mod service;

pub(crate) use routes::ExtractedEndpoint;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use authproof_ir::PolicySpec;
use tree_sitter::{Node, Parser, Tree};

use crate::ParseError;

/// One Python source file supplied to workspace-wide project resolution.
pub(crate) struct ModuleInput {
    pub relative: PathBuf,
    pub source: String,
    /// `None` when an unrelated context module failed to parse; the file still
    /// occupies its module name but contributes no resolvable symbols.
    pub tree: Option<Tree>,
}

/// Endpoints emitted per target file plus workspace-level router notes.
pub(crate) struct ProjectExtraction {
    pub endpoints: BTreeMap<PathBuf, Vec<ExtractedEndpoint>>,
    pub router_notes: Vec<String>,
}

/// Resolve cross-file Python context and extract endpoints, optionally only for
/// one target module in single-file mode.
pub(crate) fn extract_project(
    inputs: Vec<ModuleInput>,
    policy: &PolicySpec,
    emit_only: Option<&Path>,
) -> ProjectExtraction {
    let project = project::ProjectIndex::build(inputs, policy);
    let emit = emit_only.map(Path::to_path_buf);
    let mut endpoints = BTreeMap::new();
    for file in project.files() {
        if emit.as_ref().is_some_and(|target| target != &file) {
            continue;
        }
        let Some(root) = project.root(&file) else {
            continue;
        };
        let Some(source) = project.source(&file) else {
            continue;
        };
        let ctx = context::build_with_project(root, source, file.clone(), policy, &project);
        let mut extracted = routes::extract_module(root, &ctx, &project);
        extracted.extend(imperative_routes::extract_module(root, &ctx));
        if !extracted.is_empty() {
            endpoints.insert(file, extracted);
        }
    }
    ProjectExtraction {
        endpoints,
        router_notes: project.unresolved_includes().to_vec(),
    }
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
        if (child.has_error() || child.is_missing())
            && let Some(found) = first_error_node(child)
        {
            return Some(found);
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
