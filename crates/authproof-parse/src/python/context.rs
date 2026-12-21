//! Module-level context: models, Pydantic bodies, helper functions, and session providers.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use authproof_ir::PolicySpec;
use tree_sitter::Node;

use super::ast;
use super::service::{self, ServiceInfo};

/// One parsed Python module and the symbols needed to analyze its route handlers.
pub(crate) struct ModuleCtx<'a> {
    pub source: &'a str,
    pub file: PathBuf,
    pub policy: &'a PolicySpec,
    /// `SQLAlchemy` model class name to table name.
    pub models: HashMap<String, String>,
    /// Pydantic request-body class names.
    pub body_models: HashSet<String>,
    /// Top-level functions eligible for one-hop helper resolution.
    pub functions: HashMap<String, Node<'a>>,
    pub session_factories: HashMap<String, bool>,
    pub session_functions: HashSet<String>,
    pub service_functions: HashSet<String>,
}

impl ModuleCtx<'_> {
    /// Table name for a `SQLAlchemy` model class, when known.
    pub(crate) fn model_table(&self, class_name: &str) -> Option<&str> {
        self.models.get(class_name).map(String::as_str)
    }
}

/// Build module-level context from a parsed Python syntax tree.
pub(crate) fn build<'a>(
    root: Node<'a>,
    source: &'a str,
    file: PathBuf,
    policy: &'a PolicySpec,
) -> ModuleCtx<'a> {
    let (models, body_models) = collect_classes(root, source);
    let functions = collect_functions(root, source);
    let ServiceInfo {
        session_factories,
        session_functions,
        service_functions,
    } = service::analyze(root, source, &functions);
    ModuleCtx {
        source,
        file,
        policy,
        models,
        body_models,
        functions,
        session_factories,
        session_functions,
        service_functions,
    }
}

fn collect_classes(root: Node<'_>, source: &str) -> (HashMap<String, String>, HashSet<String>) {
    let mut models = HashMap::new();
    let mut body_models = HashSet::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() != "class_definition" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let name = ast::text(name_node, source).to_string();
        let base_model = child
            .child_by_field_name("superclasses")
            .is_some_and(|bases| contains_base_model_name(bases, source));
        let table = child
            .child_by_field_name("body")
            .and_then(|body| find_tablename(body, source));
        if let Some(table) = table {
            models.insert(name, table);
        } else if base_model {
            body_models.insert(name);
        }
    }
    (models, body_models)
}

fn contains_base_model_name(node: Node<'_>, source: &str) -> bool {
    let mut found = false;
    ast::walk_tree(node, &mut |child| {
        if child.kind() != "identifier" {
            return;
        }
        let name = ast::text(child, source);
        let short = name.rsplit('.').next().unwrap_or(name);
        if matches!(short, "BaseModel" | "SQLModel") {
            found = true;
        }
    });
    found
}

fn find_tablename(body: Node<'_>, source: &str) -> Option<String> {
    let mut table = None;
    ast::walk_tree(body, &mut |child| {
        if table.is_some() || child.kind() != "assignment" {
            return;
        }
        let Some(left) = child.child_by_field_name("left") else {
            return;
        };
        let Some(right) = child.child_by_field_name("right") else {
            return;
        };
        if left.kind() == "identifier" && ast::text(left, source) == "__tablename__" {
            if let Some(value) = ast::string_literal(right, source) {
                table = Some(value);
            }
        }
    });
    table
}

fn collect_functions<'a>(root: Node<'a>, source: &str) -> HashMap<String, Node<'a>> {
    let mut functions = HashMap::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let function = if child.kind() == "function_definition" {
            Some(child)
        } else if child.kind() == "decorated_definition" {
            child
                .child_by_field_name("definition")
                .filter(|definition| definition.kind() == "function_definition")
        } else {
            None
        };
        if let Some(function) = function {
            if let Some(name_node) = function.child_by_field_name("name") {
                functions.insert(ast::text(name_node, source).to_string(), function);
            }
        }
    }
    functions
}
