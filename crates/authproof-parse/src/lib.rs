//! Parallel `tree-sitter` and `sqlparser` extractors that lower source files
//! into `authproof-ir`.
//!
//! Parsing stops at the IR boundary: this crate never generates SMT-LIB2 or
//! talks to an SMT solver.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod accumulate;
mod discover;
mod python;
mod sql;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use authproof_ir::{PolicySpec, WorkspaceIr};
use rayon::prelude::*;
use thiserror::Error;
use walkdir::{DirEntry, WalkDir};

pub use discover::{
    DiscoveredRoute, DiscoveredTable, ProjectDiscovery, TableSource, discover_project,
};

use crate::accumulate::{Accumulator, FileExtraction, extract_file};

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
/// security-definer functions are sorted and deduplicated. SQL files outside
/// migration directories are applied before files inside them, and each group
/// is ordered by relative path; ambiguous migration ordering and overlapping
/// top-level/migration schema changes are surfaced as unmodeled notes.
pub fn parse_workspace(root: &Path, policy: &PolicySpec) -> Result<WorkspaceIr, ParseError> {
    parse_workspace_with_options(root, policy, &ParseOptions::default())
}

/// Parse a workspace using an explicit discovery configuration.
pub fn parse_workspace_with_options(
    root: &Path,
    policy: &PolicySpec,
    options: &ParseOptions,
) -> Result<WorkspaceIr, ParseError> {
    let mut files = discover_files(root, options)?;
    extract_files(&mut files, policy)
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
    extract_files(&mut files, policy)
}

fn extract_files(files: &mut [SourceFile], policy: &PolicySpec) -> Result<WorkspaceIr, ParseError> {
    files.sort_by(compare_source_files);
    let ordering_note = migration_ordering_note(files);
    let results: Vec<Result<FileExtraction, ParseError>> = files
        .par_iter()
        .map(|file| extract_file(file, policy))
        .collect();
    let mut accumulator = Accumulator::default();
    for (file, result) in files.iter().zip(results) {
        accumulator.add(result?, in_migrations_path(&file.relative));
    }
    if let Some(note) = ordering_note {
        accumulator.add_schema_note(note);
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
    files.sort_by(compare_source_files);
    Ok(files)
}

fn compare_source_files(left: &SourceFile, right: &SourceFile) -> std::cmp::Ordering {
    source_order_key(left).cmp(&source_order_key(right))
}

fn source_order_key(file: &SourceFile) -> (u8, &Path) {
    (
        u8::from(in_migrations_path(&file.relative)),
        file.relative.as_path(),
    )
}

fn in_migrations_path(path: &Path) -> bool {
    path.components().any(|component| {
        component.as_os_str().to_str().is_some_and(|name| {
            name.eq_ignore_ascii_case("migrations") || name.eq_ignore_ascii_case("migration")
        })
    })
}

fn migration_ordering_note(files: &[SourceFile]) -> Option<String> {
    let mut by_directory: BTreeMap<&Path, Vec<&SourceFile>> = BTreeMap::new();
    for file in files {
        if matches!(file.kind, SourceKind::Sql) && in_migrations_path(&file.relative) {
            let directory = file.relative.parent().unwrap_or_else(|| Path::new(""));
            by_directory.entry(directory).or_default().push(file);
        }
    }
    for group in by_directory.values() {
        for (index, left) in group.iter().enumerate() {
            let Some(left_prefix) = numeric_prefix(&left.relative) else {
                continue;
            };
            for right in &group[index + 1..] {
                let Some(right_prefix) = numeric_prefix(&right.relative) else {
                    continue;
                };
                if compare_numeric_prefixes(left_prefix, right_prefix) != Ordering::Less {
                    return Some(format!(
                        "migration file ordering is ambiguous between `{}` and `{}`: lexical order conflicts with (or does not resolve) their numeric prefixes, so the applied schema depends on migration order",
                        left.relative.display(),
                        right.relative.display()
                    ));
                }
            }
        }
    }
    None
}

fn numeric_prefix(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    let length = name.bytes().take_while(u8::is_ascii_digit).count();
    if length == 0 {
        return None;
    }
    let trimmed = name[..length].trim_start_matches('0');
    Some(if trimmed.is_empty() { "0" } else { trimmed })
}

fn compare_numeric_prefixes(left: &str, right: &str) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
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
