//! Parallel `tree-sitter` and `sqlparser` extractors that lower source files
//! into `authproof-ir`.
//!
//! Parsing stops at the IR boundary: this crate never generates SMT-LIB2 or
//! talks to an SMT solver.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod discover;
mod python;
mod sql;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use authproof_ir::{EndpointIr, PolicySpec, TableSchema, WorkspaceIr};
use rayon::prelude::*;
use thiserror::Error;
use walkdir::{DirEntry, WalkDir};

pub use discover::{
    DiscoveredRoute, DiscoveredTable, ProjectDiscovery, TableSource, discover_project,
};

use crate::sql::{FunctionChange, PolicyChange, SqlExtraction, TableDelta};

/// Options controlling workspace discovery.
#[derive(Debug, Clone)]
pub struct ParseOptions {
    /// Directory names (or workspace-relative directory paths) to skip.
    pub ignored_dirs: Vec<String>,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            ignored_dirs: [
                ".venv",
                "venv",
                "node_modules",
                "__pycache__",
                ".git",
                "tests",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }
}

/// Structured failures raised while discovering or parsing a workspace.
#[derive(Debug, Error)]
pub enum ParseError {
    /// A workspace file could not be read.
    #[error("failed to read `{path}`: {source}")]
    Io {
        /// File that could not be read.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },
    /// Walking the workspace tree failed.
    #[error("failed to walk workspace: {0}")]
    Walk(#[from] walkdir::Error),
    /// Python source contained a syntax error.
    #[error("{path}:{line}:{column}: Python syntax error: {message}")]
    PythonSyntax {
        /// Source file containing the error.
        path: PathBuf,
        /// One-based line number.
        line: usize,
        /// One-based column number.
        column: usize,
        /// Description of the unexpected or missing syntax.
        message: String,
    },
    /// SQL source could not be parsed.
    #[error("{path}:{line}: SQL parse error: {message}")]
    Sql {
        /// Source file containing the error.
        path: PathBuf,
        /// One-based line where the offending statement starts.
        line: usize,
        /// Parser diagnostic.
        message: String,
    },
    /// A bundled parser grammar failed to initialize.
    #[error("failed to initialize the {parser} parser: {message}")]
    ParserSetup {
        /// Parser language name.
        parser: &'static str,
        /// Grammar loading error.
        message: String,
    },
    /// A single-file parse target is not a Python source file.
    #[error("{path}: expected a Python source file (.py)")]
    UnsupportedFile {
        /// Requested file path.
        path: PathBuf,
    },
    /// A single-file parse target lies outside the workspace root.
    #[error("{path}: file is outside the workspace root `{root}`")]
    OutsideRoot {
        /// Requested file path.
        path: PathBuf,
        /// Workspace root that should contain the file.
        root: PathBuf,
    },
}

/// Parse every Python and SQL file under `root` into deterministic workspace IR.
///
/// Endpoints are ordered by source location and id; tables are ordered by name;
/// security-definer functions are sorted and deduplicated.
pub fn parse_workspace(root: &Path, policy: &PolicySpec) -> Result<WorkspaceIr, ParseError> {
    parse_workspace_with_options(root, policy, &ParseOptions::default())
}

/// Parse a workspace using an explicit discovery configuration.
pub fn parse_workspace_with_options(
    root: &Path,
    policy: &PolicySpec,
    options: &ParseOptions,
) -> Result<WorkspaceIr, ParseError> {
    let files = discover_files(root, options)?;
    extract_files(&files, policy)
}

/// Parse one Python file together with every SQL schema file under `root`.
///
/// Unrelated Python files are skipped, so this supports fast incremental
/// verification of a single edited file while keeping the schema context that
/// governs its tables.
pub fn parse_file_with_schemas(
    root: &Path,
    file: &Path,
    policy: &PolicySpec,
) -> Result<WorkspaceIr, ParseError> {
    parse_file_with_schemas_with_options(root, file, policy, &ParseOptions::default())
}

/// Parse one Python file plus SQL schemas using explicit discovery options.
pub fn parse_file_with_schemas_with_options(
    root: &Path,
    file: &Path,
    policy: &PolicySpec,
    options: &ParseOptions,
) -> Result<WorkspaceIr, ParseError> {
    let target = target_source_file(root, file)?;
    let mut files: Vec<SourceFile> = discover_files(root, options)?
        .into_iter()
        .filter(|candidate| {
            matches!(candidate.kind, SourceKind::Sql) && candidate.relative != target.relative
        })
        .collect();
    files.push(target);
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    extract_files(&files, policy)
}

fn extract_files(files: &[SourceFile], policy: &PolicySpec) -> Result<WorkspaceIr, ParseError> {
    let results: Vec<Result<FileExtraction, ParseError>> = files
        .par_iter()
        .map(|file| extract_file(file, policy))
        .collect();
    let mut accumulator = Accumulator::default();
    for result in results {
        accumulator.add(result?);
    }
    Ok(accumulator.finish())
}

fn target_source_file(root: &Path, file: &Path) -> Result<SourceFile, ParseError> {
    let normalized_root = normalize_lexical(root);
    let joined = if file.is_absolute() {
        file.to_path_buf()
    } else {
        normalized_root.join(file)
    };
    let full = normalize_lexical(&joined);
    let (full, relative) = if let Ok(relative) = full.strip_prefix(&normalized_root) {
        let relative = normalize_lexical(relative);
        (full, relative)
    } else {
        let canonical_root = fs::canonicalize(root).map_err(|source| ParseError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let canonical_file = fs::canonicalize(&full).map_err(|source| ParseError::Io {
            path: full.clone(),
            source,
        })?;
        let relative = canonical_file
            .strip_prefix(&canonical_root)
            .map(Path::to_path_buf)
            .map_err(|_| ParseError::OutsideRoot {
                path: file.to_path_buf(),
                root: root.to_path_buf(),
            })?;
        (canonical_file, normalize_lexical(&relative))
    };
    let is_python = relative
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("py"));
    if !is_python {
        return Err(ParseError::UnsupportedFile {
            path: file.to_path_buf(),
        });
    }
    Ok(SourceFile {
        relative,
        full,
        kind: SourceKind::Python,
    })
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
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

fn discover_files(root: &Path, options: &ParseOptions) -> Result<Vec<SourceFile>, ParseError> {
    let mut files = Vec::new();
    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| !is_ignored_directory(entry, root, options));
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

fn source_kind(path: &Path) -> Option<SourceKind> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    match extension.as_str() {
        "py" => Some(SourceKind::Python),
        "sql" => Some(SourceKind::Sql),
        _ => None,
    }
}

fn is_ignored_directory(entry: &DirEntry, root: &Path, options: &ParseOptions) -> bool {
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
    options.ignored_dirs.iter().any(|ignored| {
        let normalized = ignored.trim().trim_matches('/');
        if normalized.is_empty() {
            return false;
        }
        name == normalized
            || relative == normalized
            || relative.starts_with(&format!("{normalized}/"))
    })
}

#[derive(Default)]
struct FileExtraction {
    endpoints: Vec<python::ExtractedEndpoint>,
    router_notes: Vec<String>,
    tables: Vec<TableDelta>,
    function_changes: Vec<FunctionChange>,
}

fn extract_file(file: &SourceFile, policy: &PolicySpec) -> Result<FileExtraction, ParseError> {
    let source = fs::read_to_string(&file.full).map_err(|source| ParseError::Io {
        path: file.full.clone(),
        source,
    })?;
    match file.kind {
        SourceKind::Python => {
            let extraction = python::extract_file_detailed(&file.relative, &source, policy)?;
            Ok(FileExtraction {
                endpoints: extraction.endpoints,
                router_notes: extraction.unresolved_includes,
                ..FileExtraction::default()
            })
        }
        SourceKind::Sql => {
            let SqlExtraction {
                tables,
                function_changes,
            } = sql::extract_file(&file.relative, &source)?;
            Ok(FileExtraction {
                tables,
                function_changes,
                ..FileExtraction::default()
            })
        }
    }
}

#[derive(Default)]
struct Accumulator {
    endpoints: Vec<python::ExtractedEndpoint>,
    router_notes: Vec<String>,
    tables: BTreeMap<String, TableSchema>,
    security_definer_functions: BTreeSet<String>,
}

impl Accumulator {
    fn add(&mut self, extraction: FileExtraction) {
        self.endpoints.extend(extraction.endpoints);
        self.router_notes.extend(extraction.router_notes);
        for table in extraction.tables {
            self.merge_table(table);
        }
        for change in extraction.function_changes {
            self.apply_function_change(change);
        }
    }

    fn apply_function_change(&mut self, change: FunctionChange) {
        match change {
            FunctionChange::SetDefiner { name, definer } => {
                if definer {
                    self.security_definer_functions.insert(name);
                } else {
                    self.security_definer_functions.remove(&name);
                }
            }
            FunctionChange::Rename { from, to } => {
                if self.security_definer_functions.remove(&from) {
                    self.security_definer_functions.insert(to);
                }
            }
        }
    }

    fn merge_table(&mut self, delta: TableDelta) {
        let TableDelta {
            name,
            columns,
            rls_enabled,
            rls_forced,
            policy_changes,
            span,
        } = delta;
        let existing = self
            .tables
            .entry(name.clone())
            .or_insert_with(|| TableSchema {
                name,
                columns: Vec::new(),
                rls_enabled: false,
                rls_forced: false,
                policies: Vec::new(),
                span,
            });
        for column in columns {
            if !existing.columns.contains(&column) {
                existing.columns.push(column);
            }
        }
        if let Some(enabled) = rls_enabled {
            existing.rls_enabled = enabled;
        }
        if let Some(forced) = rls_forced {
            existing.rls_forced = forced;
        }
        for change in policy_changes {
            apply_policy_change(existing, change);
        }
    }

    fn finish(mut self) -> WorkspaceIr {
        self.router_notes.sort();
        self.router_notes.dedup();
        if !self.router_notes.is_empty() {
            // A router included from another module cannot be resolved from
            // per-file syntax, so every router-backed endpoint is conservatively
            // left unmodeled until cross-file resolution exists.
            for extracted in &mut self.endpoints {
                if !extracted.router_backed {
                    continue;
                }
                for note in &self.router_notes {
                    if !extracted.endpoint.unmodeled_notes.contains(note) {
                        extracted.endpoint.unmodeled_notes.push(note.clone());
                    }
                }
            }
        }
        let mut endpoints: Vec<EndpointIr> = self
            .endpoints
            .into_iter()
            .map(|extracted| extracted.endpoint)
            .collect();
        endpoints.sort_by(|left, right| {
            left.span
                .file
                .cmp(&right.span.file)
                .then(left.span.line.cmp(&right.span.line))
                .then(left.span.column.cmp(&right.span.column))
                .then(left.id.cmp(&right.id))
        });
        WorkspaceIr {
            endpoints,
            tables: self.tables.into_values().collect(),
            security_definer_functions: self.security_definer_functions.into_iter().collect(),
        }
    }
}

fn apply_policy_change(table: &mut TableSchema, change: PolicyChange) {
    match change {
        PolicyChange::Upsert(policy) => {
            if let Some(existing) = table
                .policies
                .iter_mut()
                .find(|existing| existing.name == policy.name)
            {
                *existing = policy;
            } else {
                table.policies.push(policy);
            }
        }
        PolicyChange::Remove { name } => {
            table.policies.retain(|policy| policy.name != name);
        }
        PolicyChange::Rename { from, to } => {
            if let Some(policy) = table.policies.iter_mut().find(|policy| policy.name == from) {
                policy.name = to;
            }
        }
        PolicyChange::Alter {
            name,
            using_expr,
            with_check_expr,
            roles,
            span,
        } => {
            if let Some(policy) = table.policies.iter_mut().find(|policy| policy.name == name) {
                if let Some(expr) = using_expr {
                    policy.using_expr = Some(expr);
                }
                if let Some(expr) = with_check_expr {
                    policy.with_check_expr = Some(expr);
                }
                if let Some(roles) = roles {
                    policy.roles = roles;
                }
                policy.span = span;
            }
        }
    }
}
