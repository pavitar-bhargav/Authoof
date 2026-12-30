//! Stable violation fingerprints and `.authoof-baseline.json` persistence.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use authproof_ir::{EndpointVerdict, VerificationOutcome, VerificationReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CliError;

/// File name written by `authoof baseline` inside the project root.
pub const BASELINE_FILE_NAME: &str = ".authoof-baseline.json";

const BASELINE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineDocument {
    version: u32,
    fingerprints: Vec<BaselineEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineEntry {
    fingerprint: String,
    file: String,
    endpoint_id: String,
    rule_id: String,
}

/// Load the set of baselined violation fingerprints from `path`.
pub fn load_baseline(path: &Path) -> Result<HashSet<String>, CliError> {
    let source = fs::read_to_string(path).map_err(|source| CliError::BaselineRead {
        path: path.to_path_buf(),
        source,
    })?;
    let document: BaselineDocument =
        serde_json::from_str(&source).map_err(|error| CliError::BaselineInvalid {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    if document.version != BASELINE_VERSION {
        return Err(CliError::BaselineInvalid {
            path: path.to_path_buf(),
            message: format!(
                "unsupported baseline version {}; expected {BASELINE_VERSION}",
                document.version
            ),
        });
    }
    Ok(document
        .fingerprints
        .into_iter()
        .map(|entry| entry.fingerprint)
        .collect())
}

/// Write a baseline for every current violation into `<root>/.authoof-baseline.json`.
///
/// Returns the written path and the number of distinct fingerprints recorded.
pub fn write_baseline(
    root: &Path,
    report: &VerificationReport,
) -> Result<(PathBuf, usize), CliError> {
    let path = root.join(BASELINE_FILE_NAME);
    let mut entries: Vec<BaselineEntry> = report
        .verdicts
        .iter()
        .filter_map(|verdict| match &verdict.outcome {
            VerificationOutcome::ProvenViolation { rule_id, .. } => {
                let file = normalize_file(&verdict.span.file);
                Some(BaselineEntry {
                    fingerprint: fingerprint_parts(&file, &verdict.endpoint_id, rule_id),
                    file,
                    endpoint_id: verdict.endpoint_id.clone(),
                    rule_id: rule_id.clone(),
                })
            }
            VerificationOutcome::ProvenSafe | VerificationOutcome::Unmodeled { .. } => None,
        })
        .collect();
    entries.sort_by(|left, right| {
        left.file
            .cmp(&right.file)
            .then(left.endpoint_id.cmp(&right.endpoint_id))
            .then(left.rule_id.cmp(&right.rule_id))
            .then(left.fingerprint.cmp(&right.fingerprint))
    });
    entries.dedup_by(|left, right| left.fingerprint == right.fingerprint);
    let count = entries.len();
    let document = BaselineDocument {
        version: BASELINE_VERSION,
        fingerprints: entries,
    };
    let json =
        serde_json::to_string_pretty(&document).map_err(|error| CliError::BaselineInvalid {
            path: path.clone(),
            message: format!("failed to serialize baseline: {error}"),
        })?;
    fs::write(&path, format!("{json}\n")).map_err(|source| CliError::BaselineWrite {
        path: path.clone(),
        source,
    })?;
    Ok((path, count))
}

/// Stable fingerprint for one violation: SHA-256 of `file + endpoint_id + rule_id`.
pub fn violation_fingerprint(verdict: &EndpointVerdict, rule_id: &str) -> String {
    let file = normalize_file(&verdict.span.file);
    fingerprint_parts(&file, &verdict.endpoint_id, rule_id)
}

fn fingerprint_parts(normalized_file: &str, endpoint_id: &str, rule_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(normalized_file.as_bytes());
    hasher.update(endpoint_id.as_bytes());
    hasher.update(rule_id.as_bytes());
    hex::encode(hasher.finalize())
}

/// Normalize a source path for stable cross-platform fingerprints.
pub fn normalize_file(file: &Path) -> String {
    let raw = file.to_string_lossy().replace('\\', "/");
    raw.strip_prefix("./").unwrap_or(&raw).to_owned()
}
