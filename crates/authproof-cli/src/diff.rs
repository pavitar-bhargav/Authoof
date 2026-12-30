//! Git-backed change scoping for `authoof check --diff`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use authproof_ir::WorkspaceIr;

use crate::error::CliError;
use crate::git::run_git;

/// Restrict `workspace.endpoints` to endpoints affected by files changed since `diff_ref`.
///
/// An endpoint is affected when its source file changed, when a data-access
/// source file changed, when the schema file of a table it touches changed, or
/// when the policy configuration changed (in which case every endpoint is checked).
/// Any changed Python or SQL file outside those recorded spans may alter resolved
/// models, guards, or helpers for every endpoint, so verification conservatively
/// falls back to the full workspace instead of skipping endpoints soundness cannot
/// prove unaffected.
pub fn filter_workspace_for_diff(
    root: &Path,
    config_path: &Path,
    diff_ref: &str,
    workspace: &mut WorkspaceIr,
) -> Result<(), CliError> {
    let diff_ref = diff_ref.trim();
    if diff_ref.is_empty() {
        return Err(CliError::Git {
            message: "`--diff` requires a non-empty git ref".to_owned(),
        });
    }
    if diff_ref.starts_with('-') {
        return Err(CliError::Git {
            message: format!("invalid git ref `{diff_ref}`: refs must not start with `-`"),
        });
    }

    let repo_root = repo_root(root)?;
    let canonical_root = canonicalize(root)?;
    let canonical_config = canonicalize(config_path)?;
    let mut changed: HashSet<PathBuf> = HashSet::new();
    for relative in changed_files(&repo_root, diff_ref)? {
        changed.insert(repo_root.join(relative));
    }
    if changed.contains(&canonical_config) {
        return Ok(());
    }

    let table_spans: Vec<(String, PathBuf)> = workspace
        .tables
        .iter()
        .map(|table| (table.name.clone(), canonical_root.join(&table.span.file)))
        .collect();
    if has_unscoped_source_change(&changed, &canonical_root, workspace) {
        return Ok(());
    }
    let mut affected = Vec::new();
    for (index, endpoint) in workspace.endpoints.iter().enumerate() {
        let endpoint_changed = changed.contains(&canonical_root.join(&endpoint.span.file));
        let access_changed = endpoint.accesses.iter().any(|access| {
            changed.contains(&canonical_root.join(&access.span.file))
                || table_spans
                    .iter()
                    .any(|(name, span)| *name == access.table && changed.contains(span))
        });
        if endpoint_changed || access_changed {
            affected.push(index);
        }
    }
    let mut endpoint_index = 0;
    workspace.endpoints.retain(|_| {
        let keep = affected.binary_search(&endpoint_index).is_ok();
        endpoint_index += 1;
        keep
    });
    Ok(())
}

fn has_unscoped_source_change(
    changed: &HashSet<PathBuf>,
    canonical_root: &Path,
    workspace: &WorkspaceIr,
) -> bool {
    let known_paths: HashSet<PathBuf> = workspace
        .endpoints
        .iter()
        .flat_map(|endpoint| {
            std::iter::once(endpoint.span.file.as_path()).chain(
                endpoint
                    .accesses
                    .iter()
                    .map(|access| access.span.file.as_path()),
            )
        })
        .chain(
            workspace
                .tables
                .iter()
                .map(|table| table.span.file.as_path()),
        )
        .map(|file| canonical_root.join(file))
        .collect();
    changed.iter().any(|path| {
        path.starts_with(canonical_root) && is_modeled_source(path) && !known_paths.contains(path)
    })
}

fn is_modeled_source(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension.to_ascii_lowercase().as_str(), "py" | "sql"))
}

fn repo_root(root: &Path) -> Result<PathBuf, CliError> {
    let output = run_git(root, &["rev-parse", "--show-toplevel"])?;
    let text = String::from_utf8_lossy(&output);
    let top = text.trim();
    if top.is_empty() {
        return Err(CliError::Git {
            message: "`git rev-parse --show-toplevel` returned no path".to_owned(),
        });
    }
    canonicalize(Path::new(top))
}

fn changed_files(root: &Path, diff_ref: &str) -> Result<Vec<PathBuf>, CliError> {
    let mut files = Vec::new();
    let diff = run_git(root, &["diff", "--name-only", "-z", diff_ref, "--"])?;
    let untracked = run_git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    for output in [diff, untracked] {
        let text = String::from_utf8_lossy(&output);
        files.extend(
            text.split('\0')
                .filter(|entry| !entry.is_empty())
                .map(PathBuf::from),
        );
    }
    Ok(files)
}

fn canonicalize(path: &Path) -> Result<PathBuf, CliError> {
    fs::canonicalize(path).map_err(|source| CliError::PathIo {
        path: path.to_path_buf(),
        source,
    })
}
