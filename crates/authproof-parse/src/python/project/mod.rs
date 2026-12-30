//! Workspace-wide Python project index: imports, router mounting, and aliases.

mod exports;
mod imports;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use authproof_ir::{AuthGuard, PolicySpec};
use tree_sitter::{Node, Tree};

use super::routes::{self, RawInclude, RouterDef};
use super::service;
use super::{ModuleInput, context};

pub(crate) use exports::{AliasInfo, AliasRole, FunctionExport, ModuleExports, RouterRef, Symbol};

/// Router mount prefix, accumulated guards, and soundness notes.
pub(crate) type RouterMount = (String, Vec<AuthGuard>, Vec<String>);

#[derive(Debug, Clone)]
struct RouterEdge {
    parent: RouterRef,
    prefix: String,
    guards: Vec<AuthGuard>,
    notes: Vec<String>,
}

struct ProjectModule {
    source: String,
    tree: Option<Tree>,
    own_symbols: BTreeMap<String, Symbol>,
    imports: Vec<imports::ImportStmt>,
    exports: ModuleExports,
    routers: BTreeMap<String, RouterDef>,
    raw_includes: Vec<RawInclude>,
    local_unresolved: Vec<String>,
}

/// Resolved cross-file facts for every Python module in a scan.
pub(crate) struct ProjectIndex {
    modules: BTreeMap<PathBuf, ProjectModule>,
    router_mounts: BTreeMap<RouterRef, Vec<RouterMount>>,
    unresolved_includes: Vec<String>,
}

impl ProjectIndex {
    /// Build module exports to a fixed point and resolve every router mount.
    pub(crate) fn build(inputs: Vec<ModuleInput>, policy: &PolicySpec) -> Self {
        let mut modules = BTreeMap::new();
        for input in inputs {
            let ModuleInput {
                relative,
                source,
                tree,
            } = input;
            let mut module = ProjectModule {
                source,
                tree: None,
                own_symbols: BTreeMap::new(),
                imports: Vec::new(),
                exports: ModuleExports::default(),
                routers: BTreeMap::new(),
                raw_includes: Vec::new(),
                local_unresolved: Vec::new(),
            };
            if let Some(parsed) = tree {
                let root = parsed.root_node();
                let text = module.source.as_str();
                let (models, body_models) = context::collect_classes(root, text);
                let functions = context::collect_functions(root, text);
                let service_info = service::analyze(root, text, &functions);
                let aliases = exports::collect_aliases(root, text, policy);
                let routers = routes::collect_routers(root, text, policy);
                let (raw_includes, local_unresolved) =
                    routes::collect_raw_includes(root, text, policy);
                module.own_symbols = exports::own_symbols(
                    &models,
                    &body_models,
                    &functions,
                    &service_info,
                    &routers,
                    &aliases,
                    &relative,
                );
                module.imports = imports::parse_imports(root, text);
                module.routers = routers;
                module.raw_includes = raw_includes;
                module.local_unresolved = local_unresolved;
                module.tree = Some(parsed);
            }
            modules.insert(relative, module);
        }
        let module_names = imports::ModuleTable::build(modules.keys());
        let mut snapshot: BTreeMap<PathBuf, ModuleExports> = modules
            .iter()
            .map(|(path, module)| {
                (
                    path.clone(),
                    ModuleExports {
                        symbols: module.own_symbols.clone(),
                        ambiguous: BTreeSet::new(),
                    },
                )
            })
            .collect();
        let max_iterations = modules.len().saturating_mul(4).saturating_add(8).max(1);
        for _ in 0..max_iterations {
            let next: BTreeMap<PathBuf, ModuleExports> = modules
                .iter()
                .map(|(path, module)| {
                    let resolved = exports::resolve_module_exports(
                        path,
                        &module.own_symbols,
                        &module.imports,
                        &snapshot,
                        &module_names,
                    );
                    (path.clone(), resolved)
                })
                .collect();
            let converged = next == snapshot;
            snapshot = next;
            if converged {
                break;
            }
        }
        for (path, module) in &mut modules {
            if let Some(resolved) = snapshot.get(path) {
                module.exports = resolved.clone();
            }
        }
        let mut index = ProjectIndex {
            modules,
            router_mounts: BTreeMap::new(),
            unresolved_includes: Vec::new(),
        };
        index.resolve_routers();
        index
    }

    fn resolve_routers(&mut self) {
        let mut unresolved: Vec<String> = self
            .modules
            .values()
            .flat_map(|module| module.local_unresolved.iter().cloned())
            .collect();
        let mut routers: BTreeMap<RouterRef, RouterDef> = BTreeMap::new();
        for (file, module) in &self.modules {
            for (name, definition) in &module.routers {
                routers.insert(
                    RouterRef {
                        file: file.clone(),
                        name: name.clone(),
                    },
                    definition.clone(),
                );
            }
        }
        let mut edges: BTreeMap<RouterRef, Vec<RouterEdge>> = BTreeMap::new();
        for module in self.modules.values() {
            for include in &module.raw_includes {
                let parent_path = [include.parent.clone()];
                let Some(parent) = resolve_router_ref(&module.exports, &parent_path, &self.modules)
                else {
                    unresolved.push(format!(
                        "router `{}` is not defined in this module; prefix and dependencies cannot be resolved",
                        include.parent
                    ));
                    continue;
                };
                let Some(child) =
                    resolve_router_ref(&module.exports, &include.child, &self.modules)
                else {
                    unresolved.push(format!(
                        "include_router target `{}` is not defined in this module; cross-file or dynamic router mounting cannot be modeled statically",
                        include.child.join(".")
                    ));
                    continue;
                };
                edges.entry(child).or_default().push(RouterEdge {
                    parent,
                    prefix: include.prefix.clone(),
                    guards: include.guards.clone(),
                    notes: include.notes.clone(),
                });
            }
        }
        for router in routers.keys() {
            let mut mounts = resolve_router_mounts(router, &routers, &edges, &mut HashSet::new());
            let definition = routers.get(router);
            let is_root = definition.is_some_and(|definition| definition.is_root);
            if !is_root && !router_reaches_root(router, &routers, &edges, &mut HashSet::new()) {
                let note = format!(
                    "router `{}` is not mounted on a FastAPI application in this workspace; effective prefix and dependencies cannot be verified",
                    router.name
                );
                for mount in &mut mounts {
                    if !mount.2.contains(&note) {
                        mount.2.push(note.clone());
                    }
                }
            }
            self.router_mounts.insert(router.clone(), mounts);
        }
        unresolved.sort();
        unresolved.dedup();
        self.unresolved_includes = unresolved;
    }

    /// Paths of modules that parsed successfully, in deterministic order.
    pub(crate) fn files(&self) -> Vec<PathBuf> {
        self.modules
            .iter()
            .filter(|(_, module)| module.tree.is_some())
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// Source text of a parsed module.
    pub(crate) fn source(&self, file: &Path) -> Option<&str> {
        self.modules
            .get(file)
            .filter(|module| module.tree.is_some())
            .map(|module| module.source.as_str())
    }

    /// Root syntax node of a successfully parsed module.
    pub(crate) fn root(&self, file: &Path) -> Option<Node<'_>> {
        self.modules
            .get(file)?
            .tree
            .as_ref()
            .map(|tree| tree.root_node())
    }

    /// Resolved exports for a module.
    pub(crate) fn exports(&self, file: &Path) -> Option<&ModuleExports> {
        self.modules.get(file).map(|module| &module.exports)
    }

    /// Mounts resolved for one router definition.
    pub(crate) fn router_mounts(&self, router: &RouterRef) -> Option<&[RouterMount]> {
        self.router_mounts.get(router).map(Vec::as_slice)
    }

    /// Router definition for a resolved router reference.
    pub(crate) fn router_def(&self, router: &RouterRef) -> Option<&RouterDef> {
        self.modules.get(&router.file)?.routers.get(&router.name)
    }

    /// Workspace-wide unresolved router mounting and dynamic include notes.
    pub(crate) fn unresolved_includes(&self) -> &[String] {
        &self.unresolved_includes
    }
}

fn resolve_router_ref(
    start_exports: &ModuleExports,
    path: &[String],
    modules: &BTreeMap<PathBuf, ProjectModule>,
) -> Option<RouterRef> {
    let first = path.first()?;
    if start_exports.ambiguous.contains(first) {
        return None;
    }
    if path.len() == 1 {
        return start_exports
            .symbols
            .get(first)
            .and_then(|symbol| symbol.router.clone());
    }
    let mut module_path = start_exports
        .symbols
        .get(first)
        .and_then(|symbol| symbol.module.clone())?;
    for (index, segment) in path.iter().enumerate().skip(1) {
        let module = modules.get(&module_path)?;
        if module.exports.ambiguous.contains(segment) {
            return None;
        }
        let symbol = module.exports.symbols.get(segment)?;
        if index + 1 == path.len() {
            return symbol.router.clone();
        }
        module_path = symbol.module.clone()?;
    }
    None
}

fn resolve_router_mounts(
    target: &RouterRef,
    routers: &BTreeMap<RouterRef, RouterDef>,
    edges: &BTreeMap<RouterRef, Vec<RouterEdge>>,
    visiting: &mut HashSet<RouterRef>,
) -> Vec<RouterMount> {
    let Some(router) = routers.get(target) else {
        return vec![(
            String::new(),
            Vec::new(),
            vec![format!(
                "router `{}` is not defined; prefix and dependencies cannot be resolved",
                target.name
            )],
        )];
    };
    let base_prefix = router.prefix.clone();
    let base_guards = router.guards.clone();
    let base_notes = router.notes.clone();
    if !visiting.insert(target.clone()) {
        return vec![(
            base_prefix,
            base_guards,
            vec![format!("cyclic include_router involving `{}`", target.name)],
        )];
    }
    let incoming = edges.get(target).map(Vec::as_slice).unwrap_or_default();
    let mounts = if incoming.is_empty() {
        vec![(base_prefix, base_guards, base_notes)]
    } else {
        let mut mounts: Vec<RouterMount> = Vec::new();
        for edge in incoming {
            let parent_mounts = resolve_router_mounts(&edge.parent, routers, edges, visiting);
            for (parent_prefix, parent_guards, parent_notes) in parent_mounts {
                let prefix = routes::join_path(
                    &routes::join_path(&parent_prefix, &edge.prefix),
                    &base_prefix,
                );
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
    visiting.remove(target);
    mounts
}

fn router_reaches_root(
    target: &RouterRef,
    routers: &BTreeMap<RouterRef, RouterDef>,
    edges: &BTreeMap<RouterRef, Vec<RouterEdge>>,
    visiting: &mut HashSet<RouterRef>,
) -> bool {
    if routers.get(target).is_some_and(|router| router.is_root) {
        return true;
    }
    if !visiting.insert(target.clone()) {
        return false;
    }
    let rooted = edges.get(target).is_some_and(|incoming| {
        incoming
            .iter()
            .any(|edge| router_reaches_root(&edge.parent, routers, edges, visiting))
    });
    visiting.remove(target);
    rooted
}
