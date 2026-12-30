//! Python import parsing and fixed-point symbol binding across modules.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use tree_sitter::Node;

use super::exports::{ModuleExports, Symbol, bind_symbol};
use crate::python::ast;

/// One parsed top-level import statement.
#[derive(Debug, Clone)]
pub(crate) enum ImportStmt {
    From {
        level: usize,
        module: String,
        names: Vec<(String, Option<String>)>,
        star: bool,
    },
    Import {
        items: Vec<(String, Option<String>)>,
    },
}

/// Workspace module-name table; duplicate names are ambiguous and never resolve.
#[derive(Default)]
pub(crate) struct ModuleTable {
    paths: BTreeMap<String, PathBuf>,
    ambiguous: BTreeSet<String>,
}

impl ModuleTable {
    pub(crate) fn build<'a>(files: impl Iterator<Item = &'a PathBuf>) -> Self {
        let mut paths = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        for file in files {
            let Some(name) = module_name(file) else {
                continue;
            };
            if ambiguous.contains(&name) {
                continue;
            }
            if paths.remove(&name).is_some() {
                ambiguous.insert(name);
            } else {
                paths.insert(name, file.clone());
            }
        }
        Self { paths, ambiguous }
    }

    fn resolve(&self, name: &str) -> Option<String> {
        if self.ambiguous.contains(name) {
            return None;
        }
        if self.paths.contains_key(name) {
            return Some(name.to_string());
        }
        let suffix = format!(".{name}");
        if self
            .ambiguous
            .iter()
            .any(|candidate| candidate.ends_with(&suffix))
        {
            return None;
        }
        let mut matches = self
            .paths
            .keys()
            .filter(|candidate| candidate.ends_with(&suffix));
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(first.clone())
    }

    fn path(&self, name: &str) -> Option<&PathBuf> {
        self.paths.get(name)
    }
}

/// Dotted module name derived from a workspace-relative `.py` path.
pub(crate) fn module_name(file: &Path) -> Option<String> {
    let (name, _) = module_name_and_package(file)?;
    Some(name)
}

fn module_name_and_package(file: &Path) -> Option<(String, bool)> {
    let file_name = file.file_name()?.to_str()?;
    let stem = file_name.strip_suffix(".py")?;
    let mut parts = Vec::new();
    if let Some(parent) = file.parent() {
        for component in parent.components() {
            let Component::Normal(part) = component else {
                continue;
            };
            parts.push(part.to_str()?);
        }
    }
    let is_package = stem == "__init__";
    if !is_package {
        parts.push(stem);
    }
    if parts.is_empty() {
        return None;
    }
    Some((parts.join("."), is_package))
}

/// Parse top-level `import` and `from ... import` statements in source order.
pub(crate) fn parse_imports(root: Node<'_>, source: &str) -> Vec<ImportStmt> {
    let mut imports = Vec::new();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        match statement.kind() {
            "import_from_statement" => {
                if let Some(parsed) = parse_from_import(statement, source) {
                    imports.push(parsed);
                }
            }
            "import_statement" => {
                let mut items = Vec::new();
                let mut name_cursor = statement.walk();
                for name in statement.children_by_field_name("name", &mut name_cursor) {
                    if let Some(item) = parse_import_name(name, source) {
                        items.push(item);
                    }
                }
                if !items.is_empty() {
                    imports.push(ImportStmt::Import { items });
                }
            }
            _ => {}
        }
    }
    imports
}

fn parse_from_import(node: Node<'_>, source: &str) -> Option<ImportStmt> {
    let module_node = node.child_by_field_name("module_name")?;
    let (level, module) = if module_node.kind() == "relative_import" {
        let mut level = 0;
        let mut module = String::new();
        let mut cursor = module_node.walk();
        for child in module_node.named_children(&mut cursor) {
            match child.kind() {
                "import_prefix" => {
                    level = ast::text(child, source)
                        .chars()
                        .filter(|character| *character == '.')
                        .count();
                }
                "dotted_name" => module = ast::text(child, source).trim().to_string(),
                _ => {}
            }
        }
        (level, module)
    } else {
        (0, ast::text(module_node, source).trim().to_string())
    };
    let mut names = Vec::new();
    let mut star = false;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "wildcard_import" => star = true,
            "aliased_import" | "dotted_name" if Some(child.id()) != Some(module_node.id()) => {
                if let Some(name) = parse_import_name(child, source) {
                    names.push(name);
                }
            }
            _ => {}
        }
    }
    if names.is_empty() && !star {
        return None;
    }
    Some(ImportStmt::From {
        level,
        module,
        names,
        star,
    })
}

fn parse_import_name(node: Node<'_>, source: &str) -> Option<(String, Option<String>)> {
    match node.kind() {
        "aliased_import" => {
            let name = node.child_by_field_name("name")?;
            let alias = node.child_by_field_name("alias")?;
            Some((
                ast::text(name, source).trim().to_string(),
                Some(ast::text(alias, source).trim().to_string()),
            ))
        }
        "dotted_name" | "identifier" => Some((ast::text(node, source).trim().to_string(), None)),
        _ => None,
    }
}

/// Apply a module's imports to its fresh export table using the latest snapshot.
pub(crate) fn apply_imports(
    exports: &mut ModuleExports,
    current_file: &Path,
    imports: &[ImportStmt],
    snapshot: &BTreeMap<PathBuf, ModuleExports>,
    module_names: &ModuleTable,
) {
    for import in imports {
        match import {
            ImportStmt::From {
                level,
                module,
                names,
                star,
            } => apply_from_import(
                exports,
                current_file,
                *level,
                module,
                names,
                *star,
                snapshot,
                module_names,
            ),
            ImportStmt::Import { items } => {
                for (module, alias) in items {
                    apply_plain_import(exports, module, alias.as_deref(), module_names);
                }
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "import binding needs the current module, syntax, and project tables"
)]
fn apply_from_import(
    exports: &mut ModuleExports,
    current_file: &Path,
    level: usize,
    module: &str,
    names: &[(String, Option<String>)],
    star: bool,
    snapshot: &BTreeMap<PathBuf, ModuleExports>,
    module_names: &ModuleTable,
) {
    let Some(raw_base) = from_base_module(current_file, level, module) else {
        return;
    };
    let resolved_base = module_names.resolve(&raw_base);
    if star {
        let Some(base_name) = &resolved_base else {
            return;
        };
        let Some(path) = module_names.path(base_name) else {
            return;
        };
        let Some(target) = snapshot.get(path) else {
            return;
        };
        for (name, symbol) in &target.symbols {
            if name.starts_with('_') || target.ambiguous.contains(name) {
                continue;
            }
            bind_symbol(exports, name.clone(), symbol.clone());
        }
        return;
    }
    for (original, alias) in names {
        let local = alias
            .clone()
            .unwrap_or_else(|| original.rsplit('.').next().unwrap_or(original).to_string());
        let symbol = resolve_from_symbol(
            original,
            &raw_base,
            resolved_base.as_deref(),
            snapshot,
            module_names,
        );
        if let Some(symbol) = symbol {
            bind_symbol(exports, local, symbol);
        }
    }
}

fn resolve_from_symbol(
    original: &str,
    raw_base: &str,
    resolved_base: Option<&str>,
    snapshot: &BTreeMap<PathBuf, ModuleExports>,
    module_names: &ModuleTable,
) -> Option<Symbol> {
    if let Some(base_name) = resolved_base
        && let Some(path) = module_names.path(base_name)
        && let Some(target) = snapshot.get(path)
    {
        if target.ambiguous.contains(original) {
            return None;
        }
        if let Some(symbol) = target.symbols.get(original) {
            return Some(symbol.clone());
        }
    }
    let submodule = match resolved_base {
        Some(base_name) => module_names.resolve(&format!("{base_name}.{original}")),
        None => module_names.resolve(&format!("{raw_base}.{original}")),
    };
    submodule.and_then(|name| {
        Some(Symbol {
            module: Some(module_names.path(&name)?.clone()),
            ..Symbol::default()
        })
    })
}

fn apply_plain_import(
    exports: &mut ModuleExports,
    module: &str,
    alias: Option<&str>,
    module_names: &ModuleTable,
) {
    let Some(resolved) = module_names.resolve(module) else {
        return;
    };
    let Some(resolved_path) = module_names.path(&resolved).cloned() else {
        return;
    };
    let has_dots = module.contains('.');
    let local = alias.map_or_else(
        || module.split('.').next().unwrap_or(module).to_string(),
        str::to_string,
    );
    let bound_path = if alias.is_none() && has_dots {
        let Some(first) = module_names.resolve(&local) else {
            return;
        };
        let Some(path) = module_names.path(&first).cloned() else {
            return;
        };
        path
    } else {
        resolved_path
    };
    bind_symbol(
        exports,
        local,
        Symbol {
            module: Some(bound_path),
            ..Symbol::default()
        },
    );
}

fn from_base_module(current_file: &Path, level: usize, module: &str) -> Option<String> {
    if level == 0 {
        if module.is_empty() {
            return None;
        }
        return Some(module.to_string());
    }
    let (current_name, is_package) = module_name_and_package(current_file)?;
    let mut parts: Vec<&str> = current_name.split('.').collect();
    if !is_package {
        parts.pop();
    }
    let up = level - 1;
    if up > parts.len() {
        return None;
    }
    parts.truncate(parts.len() - up);
    if !module.is_empty() {
        parts.extend(module.split('.'));
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("."))
}
