//! Signed compliance proof bundles and offline bundle verification.

use std::fs;
use std::path::Path;

use authproof_ir::{EndpointIr, VerificationOutcome};
use authproof_smt::compile_endpoint_scripts;
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::baseline::normalize_file;
use crate::error::CliError;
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
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::BundleWrite {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    fs::write(path, serialized).map_err(|source| CliError::BundleWrite {
        path: path.to_path_buf(),
        source,
    })
}

fn build_payload(
    evaluation: &Evaluation,
    policy_sha256: String,
    commit: &CommitInfo,
) -> Result<Value, CliError> {
    let mut endpoints = Vec::with_capacity(evaluation.report.verdicts.len());
    for verdict in &evaluation.report.verdicts {
        let (proof_verdict, rule_id) = match &verdict.outcome {
            VerificationOutcome::ProvenSafe => (ProofVerdict::ProvenSafe, None),
            VerificationOutcome::ProvenViolation { rule_id, .. } => {
                (ProofVerdict::ProvenViolation, Some(rule_id.clone()))
            }
            VerificationOutcome::Unmodeled { .. } => (ProofVerdict::Unmodeled, None),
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
        generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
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

    use super::canonical_json;

    #[test]
    fn canonical_json_sorts_keys_without_whitespace() {
        let value = json!({"b": [2, {"z": 1, "a": 0}], "a": "x\ny"});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":"x\ny","b":[2,{"a":0,"z":1}]}"#
        );
    }
}
