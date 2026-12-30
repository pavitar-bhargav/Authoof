//! Static project scanning used to draft `authoof.yaml` for `authoof init`.
//!
//! Discovery is best-effort policy drafting, not verification: it reuses the
//! same Python and SQL extraction as the verifier, but returns candidate
//! tables, routes, and roles without proving anything about them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use authproof_ir::{
    AuthGuard, FieldRef, HttpMethod, PolicySpec, Predicate, SUPPORTED_POLICY_VERSION,
};
use tree_sitter::Node;
use walkdir::{DirEntry, WalkDir};

use crate::python::{self, ast};
use crate::sql::{self, PolicyChange, TableEvent};
use crate::{ParseError, ParseOptions};

const TENANT_COLUMNS: &[&str] = &[
    "org_id",
    "tenant_id",
    "workspace_id",
    "account_id",
    "team_id",
];
const OWNER_COLUMNS: &[&str] = &["owner_id"];
const ROLE_KEYWORDS: &[&str] = &["role", "roles", "allowed_roles", "required_roles"];

/// Where a discovered table definition came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableSource {
    Sql,
    SqlAlchemy,
}

/// A `FastAPI` route discovered for policy drafting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRoute {
    pub id: String,
    pub method: HttpMethod,
    pub path: String,
    pub handler_name: String,
    pub guards: Vec<AuthGuard>,
    /// Reasons this route could not be modeled soundly; callers must not
    /// draft authoritative policy rules for it.
    pub notes: Vec<String>,
    pub file: PathBuf,
    pub line: usize,
}

/// A table discovered from SQL DDL or a `SQLAlchemy` model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTable {
    pub name: String,
    pub columns: Vec<String>,
    pub tenant_column: Option<String>,
    pub owner_column: Option<String>,
    pub source: TableSource,
    pub rls_enabled: bool,
}

/// Candidate policy inputs gathered from one repository.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProjectDiscovery {
    pub routes: Vec<DiscoveredRoute>,
    pub tables: Vec<DiscoveredTable>,
    pub roles: Vec<String>,
    /// Workspace-level router mounting and dynamic include notes.
    pub router_notes: Vec<String>,
    /// Session GUC names referenced by SQL RLS policy predicates, sorted.
    ///
    /// These are hints for policy drafting only; detection never trusts a GUC.
    pub rls_gucs: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum SourceKind {
    Python,
    Sql,
}

struct SourceFile {
    relative: PathBuf,
    full: PathBuf,
    kind: SourceKind,
}

#[derive(Debug)]
struct TableAccumulator {
    columns: Vec<String>,
    source: TableSource,
    rls_enabled: bool,
}

/// Scan `root` for routes, tables, tenant columns, and role names.
pub fn discover_project(root: &Path) -> Result<ProjectDiscovery, ParseError> {
    let files = collect_files(root)?;
    let mut roles = BTreeSet::new();
    let mut models: BTreeMap<String, TableAccumulator> = BTreeMap::new();
    let mut rls_gucs = BTreeSet::new();
    for file in files
        .iter()
        .filter(|file| matches!(file.kind, SourceKind::Python))
    {
        let source = read_source(file)?;
        let tree = python::parse_tree(&file.relative, &source)?;
        scan_roles(tree.root_node(), &source, &mut roles);
        scan_models(tree.root_node(), &source, &mut models);
    }
    for file in files
        .iter()
        .filter(|file| matches!(file.kind, SourceKind::Sql))
    {
        let source = read_source(file)?;
        let extraction = sql::extract_file(&file.relative, &source)?;
        for table in extraction.tables {
            let entry = models
                .entry(table.name)
                .or_insert_with(|| TableAccumulator {
                    columns: Vec::new(),
                    source: TableSource::Sql,
                    rls_enabled: false,
                });
            entry.source = TableSource::Sql;
            for event in table.events {
                match event {
                    TableEvent::Create { columns } => {
                        for column in columns {
                            if !entry.columns.contains(&column) {
                                entry.columns.push(column);
                            }
                        }
                    }
                    TableEvent::Drop => {
                        entry.columns.clear();
                        entry.rls_enabled = false;
                    }
                    TableEvent::SetRlsEnabled(enabled) => entry.rls_enabled = enabled,
                    TableEvent::SetRlsForced(_) => {}
                    TableEvent::Policy(change) => collect_policy_gucs(&change, &mut rls_gucs),
                }
            }
        }
    }

    let (routes, router_notes) = discover_routes(&files, &roles)?;
    let tables = models
        .into_iter()
        .map(|(name, accumulator)| DiscoveredTable {
            tenant_column: TENANT_COLUMNS
                .iter()
                .find(|column| accumulator.columns.iter().any(|name| name == *column))
                .map(|column| (*column).to_string()),
            owner_column: OWNER_COLUMNS
                .iter()
                .find(|column| accumulator.columns.iter().any(|name| name == *column))
                .map(|column| (*column).to_string()),
            name,
            columns: accumulator.columns,
            source: accumulator.source,
            rls_enabled: accumulator.rls_enabled,
        })
        .collect();

    Ok(ProjectDiscovery {
        routes,
        tables,
        roles: roles.into_iter().collect(),
        router_notes,
        rls_gucs: rls_gucs.into_iter().collect(),
    })
}

fn collect_policy_gucs(change: &PolicyChange, names: &mut BTreeSet<String>) {
    match change {
        PolicyChange::Upsert(policy) => {
            if let Some(predicate) = policy.using_expr.as_ref() {
                collect_predicate_gucs(predicate, names);
            }
            if let Some(predicate) = policy.with_check_expr.as_ref() {
                collect_predicate_gucs(predicate, names);
            }
        }
        PolicyChange::Alter {
            using_expr,
            with_check_expr,
            ..
        } => {
            if let Some(predicate) = using_expr.as_ref() {
                collect_predicate_gucs(predicate, names);
            }
            if let Some(predicate) = with_check_expr.as_ref() {
                collect_predicate_gucs(predicate, names);
            }
        }
        PolicyChange::Remove { .. } | PolicyChange::Rename { .. } => {}
    }
}

fn collect_predicate_gucs(predicate: &Predicate, names: &mut BTreeSet<String>) {
    match predicate {
        Predicate::Eq(left, right) | Predicate::Neq(left, right) => {
            collect_field_guc(left, names);
            collect_field_guc(right, names);
        }
        Predicate::In(field, _) => collect_field_guc(field, names),
        Predicate::And(items) | Predicate::Or(items) => {
            for item in items {
                collect_predicate_gucs(item, names);
            }
        }
        Predicate::Not(inner) => collect_predicate_gucs(inner, names),
        Predicate::Const(_) | Predicate::Opaque(_) => {}
    }
}

fn collect_field_guc(field: &FieldRef, names: &mut BTreeSet<String>) {
    if let FieldRef::Guc(name) = field {
        names.insert(name.clone());
    }
}

fn collect_files(root: &Path) -> Result<Vec<SourceFile>, ParseError> {
    let options = ParseOptions::default();
    let mut files = Vec::new();
    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| !is_ignored(entry, root, &options.ignored_dirs));
    for entry in walker {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(kind) = source_kind(entry.path()) else {
            continue;
        };
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_path_buf();
        files.push(SourceFile {
            relative,
            full: entry.path().to_path_buf(),
            kind,
        });
    }
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

fn is_ignored(entry: &DirEntry, root: &Path, ignored_dirs: &[String]) -> bool {
    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    let relative = entry
        .path()
        .strip_prefix(root)
        .unwrap_or(entry.path())
        .to_string_lossy()
        .replace('\\', "/");
    ignored_dirs.iter().any(|ignored| {
        let normalized = ignored.trim().trim_matches('/');
        !normalized.is_empty()
            && (name == normalized
                || relative == normalized
                || relative.starts_with(&format!("{normalized}/")))
    })
}

fn source_kind(path: &Path) -> Option<SourceKind> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "py" => Some(SourceKind::Python),
        "sql" => Some(SourceKind::Sql),
        _ => None,
    }
}

fn read_source(file: &SourceFile) -> Result<String, ParseError> {
    fs::read_to_string(&file.full).map_err(|source| ParseError::Io {
        path: file.full.clone(),
        source,
    })
}

fn discover_routes(
    files: &[SourceFile],
    discovered_roles: &BTreeSet<String>,
) -> Result<(Vec<DiscoveredRoute>, Vec<String>), ParseError> {
    let roles: Vec<String> = discovered_roles.iter().cloned().collect();
    let policy = PolicySpec {
        version: SUPPORTED_POLICY_VERSION,
        admin_role: roles
            .iter()
            .any(|role| role == "admin")
            .then(|| "admin".to_string()),
        roles,
        role_hierarchy: Vec::new(),
        tenant_tables: Vec::new(),
        route_rules: Vec::new(),
        custom_invariants: Vec::new(),
        custom_guards: Vec::new(),
        trusted_session_gucs: Vec::new(),
    };
    let mut inputs = Vec::new();
    for file in files
        .iter()
        .filter(|file| matches!(file.kind, SourceKind::Python))
    {
        let source = read_source(file)?;
        let tree = python::parse_tree(&file.relative, &source)?;
        inputs.push(python::ModuleInput {
            relative: file.relative.clone(),
            source,
            tree: Some(tree),
        });
    }
    let extraction = python::extract_project(inputs, &policy, None);
    let router_notes = extraction.router_notes;
    let mut routes = Vec::new();
    for endpoints in extraction.endpoints.into_values() {
        for extracted in endpoints {
            let endpoint = extracted.endpoint;
            let mut notes = endpoint.unmodeled_notes;
            if extracted.router_backed {
                // Why: mirror the verifier's workspace accumulator, which marks
                // every router-backed endpoint when any include is unresolved.
                for note in &router_notes {
                    if !notes.contains(note) {
                        notes.push(note.clone());
                    }
                }
            }
            notes.sort();
            notes.dedup();
            routes.push(DiscoveredRoute {
                id: endpoint.id,
                method: endpoint.method,
                path: endpoint.path,
                handler_name: endpoint.handler_name,
                guards: endpoint.guards,
                notes,
                file: endpoint.span.file,
                line: endpoint.span.line,
            });
        }
    }
    routes.sort_by(|left, right| {
        left.file
            .cmp(&right.file)
            .then(left.line.cmp(&right.line))
            .then(left.id.cmp(&right.id))
    });
    Ok((routes, router_notes))
}

fn scan_roles(root: Node<'_>, source: &str, roles: &mut BTreeSet<String>) {
    ast::walk_tree(root, &mut |node| match node.kind() {
        "keyword_argument" => {
            if let (Some(name), Some(value)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                let key = ast::text(name, source);
                if ROLE_KEYWORDS.contains(&key) || key.ends_with("_role") || key.ends_with("_roles")
                {
                    collect_string_values(value, source, roles);
                }
            }
        }
        "call" => scan_call(node, source, roles),
        "function_definition" => {
            if let Some(name) = node.child_by_field_name("name") {
                add_role_from_function_name(ast::text(name, source), roles);
            }
        }
        "comparison_operator" | "binary_operator" => {
            if ast::text(node, source).contains("role") {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    collect_string_values(child, source, roles);
                }
            }
        }
        "assignment" => {
            if let Some(left) = node.child_by_field_name("left") {
                let name = ast::text(left, source).to_ascii_lowercase();
                let is_role = name == "role"
                    || name
                        .rsplit('.')
                        .next()
                        .is_some_and(|attribute| attribute == "role")
                    || name.contains("roles");
                if is_role && let Some(right) = node.child_by_field_name("right") {
                    collect_string_values(right, source, roles);
                }
            }
        }
        _ => {}
    });
}

fn scan_call(node: Node<'_>, source: &str, roles: &mut BTreeSet<String>) {
    let Some(callee) = ast::callee_name(node, source) else {
        return;
    };
    let lower = callee.to_ascii_lowercase();
    if lower == "depends" || lower == "security" {
        let target = ast::positional_args(node)
            .into_iter()
            .next()
            .or_else(|| ast::keyword_value(node, "dependency", source));
        if let Some(target) = target {
            let target = ast::unwrap_parentheses(target);
            let name = if target.kind() == "call" {
                ast::call_function(target).map_or("", |function| ast::text(function, source))
            } else {
                ast::text(target, source)
            };
            add_role_from_function_name(name, roles);
        }
    }
    if lower.contains("role") {
        for argument in ast::positional_args(node) {
            collect_string_values(argument, source, roles);
        }
        for (name, value) in ast::keyword_args(node) {
            let key = ast::text(name, source);
            if key.contains("role") {
                collect_string_values(value, source, roles);
            }
        }
    }
}

fn add_role_from_function_name(name: &str, roles: &mut BTreeSet<String>) {
    let short = name
        .rsplit('.')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    let candidate = short
        .strip_prefix("require_")
        .or_else(|| short.strip_suffix("_required"))
        .or_else(|| short.strip_suffix("_only"));
    let Some(candidate) = candidate else {
        return;
    };
    if candidate.contains("role")
        || ["auth", "login", "user", "token", "access", "check"]
            .iter()
            .any(|word| candidate.contains(word))
    {
        return;
    }
    insert_role(candidate, roles);
}

fn collect_string_values(node: Node<'_>, source: &str, roles: &mut BTreeSet<String>) {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "list" | "tuple" | "set" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_string_values(child, source, roles);
            }
        }
        "string" | "concatenated_string" => {
            if let Some(value) = ast::string_literal(node, source) {
                insert_role(value.as_str(), roles);
            }
        }
        _ => {}
    }
}

fn insert_role(raw: &str, roles: &mut BTreeSet<String>) {
    let role = raw.trim();
    if role.is_empty() || role.len() > 48 || matches!(role, "role" | "roles" | "anonymous") {
        return;
    }
    let mut chars = role.chars();
    let Some(first) = chars.next() else {
        return;
    };
    if !first.is_ascii_alphabetic()
        || !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return;
    }
    roles.insert(role.to_string());
}

fn scan_models(root: Node<'_>, source: &str, models: &mut BTreeMap<String, TableAccumulator>) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() != "class_definition" {
            continue;
        }
        let Some(body) = child.child_by_field_name("body") else {
            continue;
        };
        let assignments = class_assignments(body);
        let table_name = assignments.iter().find_map(|assignment| {
            let left = assignment.child_by_field_name("left")?;
            let right = assignment.child_by_field_name("right")?;
            (left.kind() == "identifier" && ast::text(left, source) == "__tablename__")
                .then(|| ast::string_literal(right, source))
                .flatten()
        });
        let Some(table_name) = table_name else {
            continue;
        };
        let entry = models
            .entry(table_name)
            .or_insert_with(|| TableAccumulator {
                columns: Vec::new(),
                source: TableSource::SqlAlchemy,
                rls_enabled: false,
            });
        for assignment in assignments {
            let Some(left) = assignment.child_by_field_name("left") else {
                continue;
            };
            if left.kind() != "identifier" {
                continue;
            }
            let column = ast::text(left, source);
            if column.starts_with("__") {
                continue;
            }
            let Some(right) = assignment.child_by_field_name("right") else {
                continue;
            };
            let right = ast::unwrap_parentheses(right);
            if right.kind() != "call" {
                continue;
            }
            let Some(callee) = ast::callee_name(right, source) else {
                continue;
            };
            if matches!(callee.as_str(), "Column" | "mapped_column")
                && !entry.columns.iter().any(|existing| existing == column)
            {
                entry.columns.push(column.to_string());
            }
        }
    }
}

fn class_assignments(body: Node<'_>) -> Vec<Node<'_>> {
    let mut assignments = Vec::new();
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        match child.kind() {
            "assignment" => assignments.push(child),
            "expression_statement" => {
                let mut inner = child.walk();
                if let Some(assignment) = child
                    .named_children(&mut inner)
                    .find(|node| node.kind() == "assignment")
                {
                    assignments.push(assignment);
                }
            }
            _ => {}
        }
    }
    assignments
}
