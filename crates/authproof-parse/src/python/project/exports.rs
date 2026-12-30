//! Per-module exported symbol tables and alias (type-alias) semantics.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use authproof_ir::{AuthGuard, PolicySpec};
use tree_sitter::Node;

use crate::python::ast;
use crate::python::guards::{self, DependencyTarget};
use crate::python::routes::RouterDef;
use crate::python::service::{self, ServiceInfo};

/// Identity of a router definition declared in one module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RouterRef {
    pub file: PathBuf,
    pub name: String,
}

/// A function defined in another module, resolved by one-hop cross-file calls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct FunctionExport {
    pub file: PathBuf,
    pub name: String,
}

/// Semantic role inferred for an `Annotated[...]` dependency alias.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum AliasRole {
    #[default]
    Unknown,
    User,
    Session {
        uses_service_role: bool,
    },
    Body,
}

/// Resolved semantics of a module-level `Annotated[...]` alias such as
/// `CurrentUser = Annotated[User, Depends(get_current_user)]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AliasInfo {
    pub guards: Vec<AuthGuard>,
    pub dependency: Option<DependencyTarget>,
    pub type_root: Option<String>,
    pub role: AliasRole,
}

/// Every importable fact associated with one Python name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Symbol {
    pub model: Option<String>,
    pub body: bool,
    pub function: Option<FunctionExport>,
    pub session_factory: Option<bool>,
    pub session_function: bool,
    pub service_function: bool,
    pub alias: Option<AliasInfo>,
    pub router: Option<RouterRef>,
    pub module: Option<PathBuf>,
}

/// The resolved exports of one Python module.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ModuleExports {
    pub symbols: BTreeMap<String, Symbol>,
    /// Names bound to conflicting definitions by different imports.
    pub ambiguous: BTreeSet<String>,
}

/// Collect module-level `Annotated[...]` aliases before role inference.
pub(crate) fn collect_aliases(
    root: Node<'_>,
    source: &str,
    policy: &PolicySpec,
) -> BTreeMap<String, AliasInfo> {
    let mut aliases = BTreeMap::new();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        let assignment = match statement.kind() {
            "expression_statement" => {
                let mut inner = statement.walk();
                statement
                    .named_children(&mut inner)
                    .find(|child| child.kind() == "assignment")
            }
            "assignment" => Some(statement),
            _ => None,
        };
        let Some(assignment) = assignment else {
            continue;
        };
        let Some(left) = assignment.child_by_field_name("left") else {
            continue;
        };
        let Some(right) = assignment
            .child_by_field_name("right")
            .map(ast::unwrap_parentheses)
        else {
            continue;
        };
        if left.kind() != "identifier" || right.kind() != "subscript" {
            continue;
        }
        let Some(annotated) = right.child_by_field_name("value") else {
            continue;
        };
        if ast::text(annotated, source).trim() != "Annotated" {
            continue;
        }
        let Some(type_root) = annotated_type_root(right, annotated, source) else {
            continue;
        };
        let calls = guards::dependency_calls_in(right, source);
        let mut guards = Vec::new();
        let mut dependency = None;
        for call in &calls {
            if dependency.is_none() {
                dependency = guards::dependency_target(*call, source);
            }
            if let Some(guard) = guards::guard_from_dependency_call(*call, source, policy)
                && !guards.contains(&guard)
            {
                guards.push(guard);
            }
        }
        aliases.insert(
            ast::text(left, source).trim().to_string(),
            AliasInfo {
                guards,
                dependency,
                type_root: Some(type_root),
                role: AliasRole::Unknown,
            },
        );
    }
    aliases
}

fn annotated_type_root(subscript: Node<'_>, value: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = subscript.walk();
    let argument = subscript
        .named_children(&mut cursor)
        .find(|child| child.id() != value.id())?;
    let argument = ast::unwrap_parentheses(argument);
    match argument.kind() {
        "identifier" => Some(ast::text(argument, source).trim().to_string()),
        "attribute" => argument
            .child_by_field_name("attribute")
            .map(|attribute| ast::text(attribute, source).trim().to_string()),
        "string" => ast::string_literal(argument, source),
        _ => None,
    }
}

/// Build a module's own (non-imported) symbols.
pub(crate) fn own_symbols(
    models: &HashMap<String, String>,
    body_models: &HashSet<String>,
    functions: &HashMap<String, Node<'_>>,
    service_info: &ServiceInfo,
    routers: &BTreeMap<String, RouterDef>,
    aliases: &BTreeMap<String, AliasInfo>,
    file: &Path,
) -> BTreeMap<String, Symbol> {
    let mut symbols: BTreeMap<String, Symbol> = BTreeMap::new();
    for (name, table) in models {
        symbols.entry(name.clone()).or_default().model = Some(table.clone());
    }
    for name in body_models {
        symbols.entry(name.clone()).or_default().body = true;
    }
    for name in functions.keys() {
        symbols.entry(name.clone()).or_default().function = Some(FunctionExport {
            file: file.to_path_buf(),
            name: name.clone(),
        });
    }
    for name in service_info
        .session_functions
        .iter()
        .chain(service_info.service_functions.iter())
    {
        let symbol = symbols.entry(name.clone()).or_default();
        symbol.session_function |= service_info.session_functions.contains(name);
        symbol.service_function |= service_info.service_functions.contains(name);
    }
    for (name, service_role) in &service_info.session_factories {
        symbols.entry(name.clone()).or_default().session_factory = Some(*service_role);
    }
    for name in routers.keys() {
        symbols.entry(name.clone()).or_default().router = Some(RouterRef {
            file: file.to_path_buf(),
            name: name.clone(),
        });
    }
    for (name, alias) in aliases {
        symbols.entry(name.clone()).or_default().alias = Some(alias.clone());
    }
    symbols
}

/// Bind a symbol into a module's exports, marking conflicts ambiguous.
pub(crate) fn bind_symbol(exports: &mut ModuleExports, name: String, symbol: Symbol) {
    if symbol == Symbol::default() || exports.ambiguous.contains(&name) {
        return;
    }
    match exports.symbols.get(&name) {
        Some(existing) if *existing == symbol => {}
        Some(_) => {
            exports.symbols.remove(&name);
            exports.ambiguous.insert(name);
        }
        None => {
            exports.symbols.insert(name, symbol);
        }
    }
}

/// Resolve one module's imports from an export snapshot and infer alias roles.
pub(crate) fn resolve_module_exports(
    file: &Path,
    own: &BTreeMap<String, Symbol>,
    imports: &[super::imports::ImportStmt],
    snapshot: &BTreeMap<PathBuf, ModuleExports>,
    module_names: &super::imports::ModuleTable,
) -> ModuleExports {
    let mut exports = ModuleExports {
        symbols: own.clone(),
        ambiguous: BTreeSet::new(),
    };
    super::imports::apply_imports(&mut exports, file, imports, snapshot, module_names);
    infer_own_alias_roles(&mut exports, own);
    exports
}

fn infer_own_alias_roles(exports: &mut ModuleExports, own: &BTreeMap<String, Symbol>) {
    let session_names: BTreeSet<String> = exports
        .symbols
        .iter()
        .filter(|(_, symbol)| symbol.session_function)
        .map(|(name, _)| name.clone())
        .collect();
    let service_names: BTreeSet<String> = exports
        .symbols
        .iter()
        .filter(|(_, symbol)| symbol.service_function)
        .map(|(name, _)| name.clone())
        .collect();
    let body_names: BTreeSet<String> = exports
        .symbols
        .iter()
        .filter(|(_, symbol)| symbol.body)
        .map(|(name, _)| name.clone())
        .collect();
    let own_alias_names: Vec<String> = own
        .iter()
        .filter(|(_, symbol)| symbol.alias.is_some())
        .map(|(name, _)| name.clone())
        .collect();
    for name in own_alias_names {
        let Some(alias) = exports
            .symbols
            .get_mut(&name)
            .and_then(|symbol| symbol.alias.as_mut())
        else {
            continue;
        };
        alias.role = infer_alias_role(alias, &session_names, &service_names, &body_names);
    }
}

fn infer_alias_role(
    alias: &AliasInfo,
    session_names: &BTreeSet<String>,
    service_names: &BTreeSet<String>,
    body_names: &BTreeSet<String>,
) -> AliasRole {
    let has_guard = alias
        .guards
        .iter()
        .any(|guard| !matches!(guard, AuthGuard::Public));
    if let Some(dependency) = &alias.dependency {
        let service = service_names.contains(dependency.full.as_str())
            || service_names.contains(dependency.short.as_str())
            || service::looks_like_service_name(&dependency.full)
            || service::looks_like_service_name(&dependency.short);
        let is_session = service
            || session_names.contains(dependency.full.as_str())
            || session_names.contains(dependency.short.as_str())
            || service::looks_like_session_name(&dependency.full)
            || service::looks_like_session_name(&dependency.short);
        if is_session {
            return AliasRole::Session {
                uses_service_role: service,
            };
        }
        let lower = dependency.short.to_ascii_lowercase();
        if has_guard
            || lower.contains("current_user")
            || lower.contains("user")
            || lower.contains("principal")
            || lower.contains("identity")
            || lower.contains("account")
        {
            return AliasRole::User;
        }
    } else if has_guard {
        return AliasRole::User;
    }
    let Some(type_root) = alias.type_root.as_deref() else {
        return AliasRole::Unknown;
    };
    let short = type_root.rsplit('.').next().unwrap_or(type_root);
    if body_names.contains(short) {
        return AliasRole::Body;
    }
    if short.contains("Session") || short.contains("session") {
        return AliasRole::Session {
            uses_service_role: service::looks_like_service_name(short),
        };
    }
    AliasRole::Unknown
}
