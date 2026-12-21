//! Git command execution and repository provenance helpers.

use std::path::Path;
use std::process::Command;

use crate::error::CliError;

/// Repository provenance captured for a proof bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitInfo {
    pub commit_sha: String,
    pub dirty: bool,
}

/// Execute `git -C root <args>` and return its standard output.
pub fn run_git(root: &Path, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|source| CliError::Git {
            message: format!("failed to execute `git`: {source}"),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        let detail = if detail.is_empty() {
            "git exited with a non-zero status"
        } else {
            detail
        };
        return Err(CliError::Git {
            message: format!("`git {}` failed: {detail}", args.join(" ")),
        });
    }
    Ok(output.stdout)
}

/// Read the current `HEAD` commit and whether the worktree has local changes.
pub fn commit_info(root: &Path) -> Result<CommitInfo, CliError> {
    let sha = run_git(root, &["rev-parse", "HEAD"])?;
    let commit_sha = String::from_utf8_lossy(&sha).trim().to_owned();
    if commit_sha.is_empty() {
        return Err(CliError::Git {
            message: "`git rev-parse HEAD` returned no commit SHA".to_owned(),
        });
    }
    let status = run_git(root, &["status", "--porcelain"])?;
    Ok(CommitInfo {
        commit_sha,
        dirty: !status.is_empty(),
    })
}
