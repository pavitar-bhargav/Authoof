//! Signed compliance proof bundles and offline bundle verification.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use authproof_ir::{EndpointIr, VerificationOutcome};
use authproof_smt::compile_endpoint_scripts;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::baseline::normalize_file;
use crate::error::CliError;
use crate::fs_safety;
use crate::git::CommitInfo;
use crate::keys;
use crate::pipeline::Evaluation;

/// Schema version of the signed proof-bundle payload.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofBundle {
    payload: Value,
    signature: String,
    public_key_fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    schema_version: u32,
    tool_version: String,
    generated_at: String,
    git: GitProvenance,
    policy_sha256: String,
    endpoints: Vec<EndpointProof>,
    summary: SummaryProof,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitProvenance {
    commit_sha: String,
    dirty: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointProof {
    endpoint_id: String,
    file: String,
    line: usize,
    verdict: ProofVerdict,
    rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_rule_ids: Vec<String>,
    smt2_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProofVerdict {
    ProvenSafe,
    ProvenViolation,
    Unmodeled,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SummaryProof {
    proven_safe: usize,
    violations: usize,
    unmodeled: usize,
    total: usize,
}

/// Verify a workspace, build a canonical proof payload, and write its signed bundle.
pub fn write_bundle(
    path: &Path,
    project_root: &Path,
    evaluation: &Evaluation,
    config_path: &Path,
    commit: &CommitInfo,
    signing_key: &SigningKey,
) -> Result<(), CliError> {
    let policy_bytes = fs::read(config_path).map_err(|source| CliError::ConfigRead {
        path: config_path.to_path_buf(),
        source,
    })?;
    let policy_sha256 = hex::encode(Sha256::digest(&policy_bytes));
    let payload = build_payload(evaluation, policy_sha256, commit)?;
    let canonical = canonical_json(&payload);
    let bundle = ProofBundle {
        payload,
        signature: keys::sign(signing_key, canonical.as_bytes()),
        public_key_fingerprint: keys::fingerprint(&signing_key.verifying_key()),
    };
    let mut serialized =
        serde_json::to_string_pretty(&bundle).map_err(|error| CliError::Serialization {
            message: format!("failed to serialize proof bundle: {error}"),
        })?;
    serialized.push('\n');
    fs_safety::ensure_parent_dir(path, project_root).map_err(|source| CliError::BundleWrite {
        path: path.to_path_buf(),
        source,
    })?;
    fs_safety::write_file(path, &serialized).map_err(|source| CliError::BundleWrite {
        path: path.to_path_buf(),
        source,
    })
}

fn rfc3339_utc_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    format_rfc3339_utc(seconds)
}

/// Format Unix seconds as a UTC RFC 3339 timestamp with second precision.
fn format_rfc3339_utc(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let time_of_day = u32::try_from(seconds % 86_400).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// Why: Howard Hinnant's civil-from-days algorithm keeps UTC formatting
// dependency-free, avoiding the unmaintained chrono advisory.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    if month <= 2 {
        year += 1;
    }
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

fn build_payload(
    evaluation: &Evaluation,
    policy_sha256: String,
    commit: &CommitInfo,
) -> Result<Value, CliError> {
    let mut endpoints = Vec::with_capacity(evaluation.report.verdicts.len());
    for verdict in &evaluation.report.verdicts {
        let (proof_verdict, rule_id, additional_rule_ids) = match &verdict.outcome {
            VerificationOutcome::ProvenSafe => (ProofVerdict::ProvenSafe, None, Vec::new()),
            VerificationOutcome::ProvenViolation { rule_id, .. } => (
                ProofVerdict::ProvenViolation,
                Some(rule_id.clone()),
                verdict.outcome.violation_rule_ids()[1..]
                    .iter()
                    .map(|id| (*id).to_owned())
                    .collect(),
            ),
            VerificationOutcome::Unmodeled { .. } => (ProofVerdict::Unmodeled, None, Vec::new()),
        };
        let endpoint = evaluation
            .endpoint_for(verdict)
            .ok_or_else(|| CliError::Serialization {
                message: format!(
                    "verification report references unknown endpoint `{}`",
                    verdict.endpoint_id
                ),
            })?;
        endpoints.push(EndpointProof {
            endpoint_id: verdict.endpoint_id.clone(),
            file: normalize_file(&verdict.span.file),
            line: verdict.span.line,
            verdict: proof_verdict,
            rule_id,
            additional_rule_ids,
            smt2_sha256: smt2_sha256(evaluation, endpoint),
        });
    }
    if endpoints.is_empty() {
        return Err(CliError::NoEndpoints);
    }
    let summary = evaluation.summary();
    let payload = Payload {
        schema_version: SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: rfc3339_utc_now(),
        git: GitProvenance {
            commit_sha: commit.commit_sha.clone(),
            dirty: commit.dirty,
        },
        policy_sha256,
        endpoints,
        summary: SummaryProof {
            proven_safe: summary.proven_safe,
            violations: summary.violations,
            unmodeled: summary.unmodeled,
            total: summary.total,
        },
    };
    serde_json::to_value(payload).map_err(|error| CliError::Serialization {
        message: format!("failed to serialize proof payload: {error}"),
    })
}

fn smt2_sha256(evaluation: &Evaluation, endpoint: &EndpointIr) -> String {
    let scripts = compile_endpoint_scripts(
        endpoint,
        &evaluation.workspace,
        &evaluation.policy,
        evaluation.timeout_ms,
    );
    let mut hasher = Sha256::new();
    for script in scripts {
        let bytes = script.script.as_bytes();
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        hasher.update(length.to_le_bytes());
        hasher.update(bytes);
    }
    hex::encode(hasher.finalize())
}

/// Verify a serialized proof bundle offline against `verifying_key`.
///
/// The signature is checked over the canonicalized parsed payload, so any byte
/// change to a signed field invalidates the bundle. A bundle is accepted only
/// when it verifies, has zero violations, and records a clean worktree.
pub fn verify_bundle(bytes: &[u8], verifying_key: &VerifyingKey) -> Result<(), String> {
    let bundle: ProofBundle = serde_json::from_slice(bytes)
        .map_err(|error| format!("bundle is not valid JSON or has unexpected fields: {error}"))?;
    let canonical = canonical_json(&bundle.payload);
    let expected_fingerprint = keys::fingerprint(verifying_key);
    if bundle.public_key_fingerprint != expected_fingerprint {
        return Err(format!(
            "bundle public key fingerprint `{}` does not match supplied public key `{expected_fingerprint}`",
            bundle.public_key_fingerprint
        ));
    }
    keys::verify_signature(verifying_key, canonical.as_bytes(), &bundle.signature)?;
    let payload: Payload = serde_json::from_value(bundle.payload)
        .map_err(|error| format!("signed bundle payload is malformed: {error}"))?;
    validate_payload(&payload)
}

fn validate_payload(payload: &Payload) -> Result<(), String> {
    if payload.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported bundle schema_version {} (supported: {SCHEMA_VERSION})",
            payload.schema_version
        ));
    }
    if payload.endpoints.is_empty() {
        return Err(
            "bundle contains no endpoint verdicts; a clean proof requires at least one endpoint"
                .to_owned(),
        );
    }
    let mut proven_safe = 0;
    let mut violations = 0;
    let mut unmodeled = 0;
    for endpoint in &payload.endpoints {
        match endpoint.verdict {
            ProofVerdict::ProvenSafe => proven_safe += 1,
            ProofVerdict::ProvenViolation => violations += 1,
            ProofVerdict::Unmodeled => unmodeled += 1,
        }
        if matches!(endpoint.verdict, ProofVerdict::ProvenViolation) != endpoint.rule_id.is_some() {
            return Err(format!(
                "endpoint `{}` has an inconsistent verdict and rule_id",
                endpoint.endpoint_id
            ));
        }
        if endpoint.additional_rule_ids.iter().any(String::is_empty) {
            return Err(format!(
                "endpoint `{}` has an empty additional rule_id",
                endpoint.endpoint_id
            ));
        }
        if !matches!(endpoint.verdict, ProofVerdict::ProvenViolation)
            && !endpoint.additional_rule_ids.is_empty()
        {
            return Err(format!(
                "endpoint `{}` lists additional rule ids without a proven violation",
                endpoint.endpoint_id
            ));
        }
    }
    if payload.summary.proven_safe != proven_safe
        || payload.summary.violations != violations
        || payload.summary.unmodeled != unmodeled
        || payload.summary.total != payload.endpoints.len()
    {
        return Err("bundle summary counts do not match its endpoint verdicts".to_owned());
    }
    if payload.summary.violations != 0 {
        return Err(format!(
            "bundle records {} proven violation(s); a clean proof requires zero",
            payload.summary.violations
        ));
    }
    if payload.git.dirty {
        return Err(
            "repository was dirty when the proof was generated; commit or stash changes and re-run `authoof prove`"
                .to_owned(),
        );
    }
    Ok(())
}

/// Render `value` as canonical JSON: sorted object keys, no whitespace.
fn canonical_json(value: &Value) -> String {
    let mut output = String::new();
    write_canonical(value, &mut output);
    output
}

fn write_canonical(value: &Value, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => output.push_str(&number.to_string()),
        Value::String(string) => output.push_str(&Value::String(string.clone()).to_string()),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical(item, output);
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            output.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&Value::String(key.clone()).to_string());
                output.push(':');
                if let Some(item) = map.get(key) {
                    write_canonical(item, output);
                }
            }
            output.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{canonical_json, format_rfc3339_utc};

    #[test]
    fn formats_utc_timestamps_including_leap_days() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_rfc3339_utc(4_102_444_800), "2100-01-01T00:00:00Z");
    }

    #[test]
    fn canonical_json_sorts_keys_without_whitespace() {
        let value = json!({"b": [2, {"z": 1, "a": 0}], "a": "x\ny"});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":"x\ny","b":[2,{"a":0,"z":1}]}"#
        );
    }
}
