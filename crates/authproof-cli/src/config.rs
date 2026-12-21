//! Project root validation and policy loading.

use std::fs;
use std::path::{Path, PathBuf};

use authproof_ir::PolicySpec;

use crate::error::CliError;

/// Ensure `root` names an existing directory.
pub fn validate_root(root: &Path) -> Result<(), CliError> {
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        _ => Err(CliError::InvalidProjectPath {
            path: root.to_path_buf(),
        }),
    }
}

/// Resolve the explicit `--config` path, or default to `<root>/authoof.yaml`.
///
/// Projects created before the `authoof` rename store their policy in
/// `<root>/authproof.yaml`; when `authoof.yaml` is absent we transparently use
/// that legacy file so existing fixtures and repositories keep working.
pub fn resolve_config_path(root: &Path, config: Option<&Path>) -> PathBuf {
    if let Some(config) = config {
        return config.to_path_buf();
    }
    let default = root.join("authoof.yaml");
    if default.exists() {
        return default;
    }
    let legacy = root.join("authproof.yaml");
    if legacy.exists() {
        return legacy;
    }
    default
}

/// Load and validate the project policy, returning it with the path it came from.
pub fn load_policy(root: &Path, config: Option<&Path>) -> Result<(PolicySpec, PathBuf), CliError> {
    validate_root(root)?;
    let path = resolve_config_path(root, config);
    let source = fs::read_to_string(&path).map_err(|source| CliError::ConfigRead {
        path: path.clone(),
        source,
    })?;
    let policy = PolicySpec::from_str(&source).map_err(|error| CliError::ConfigInvalid {
        path: path.clone(),
        message: error.to_string(),
    })?;
    Ok((policy, path))
}
