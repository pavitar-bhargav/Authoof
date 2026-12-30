//! SARIF 2.1.0 output for `authoof check --format sarif`.

use std::fmt::Write as _;
use std::path::Path;

use authproof_ir::{EndpointVerdict, VerificationOutcome};
use serde_json::{Value, json};

use crate::baseline::{normalize_file, violation_fingerprint};
use crate::error::CliError;
use crate::pipeline::Evaluation;
use crate::rules::{
    RULE_IDS, format_counter_example, format_guards, metadata, primary_table, remediation,
    tables_touched,
};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

/// Render the verified evaluation as a SARIF 2.1.0 document.
pub fn render_sarif(evaluation: &Evaluation) -> Result<String, CliError> {
    let mut rule_ids: Vec<&str> = RULE_IDS.to_vec();
    for verdict in &evaluation.report.verdicts {
        for rule_id in verdict.outcome.violation_rule_ids() {
            if !rule_ids.contains(&rule_id) {
                rule_ids.push(rule_id);
            }
        }
    }
    let rules: Vec<Value> = rule_ids
        .iter()
        .map(|rule_id| {
            let meta = metadata(rule_id);
            let level = if *rule_id == "unmodeled" {
                "warning"
            } else {
                "error"
            };
            json!({
                "id": rule_id,
                "name": meta.name,
                "shortDescription": { "text": meta.short_description },
                "fullDescription": { "text": meta.full_description },
                "help": { "text": remediation(rule_id) },
                "defaultConfiguration": { "level": level },
                "properties": { "tags": ["security", rule_id] }
            })
        })
        .collect();

    let results = results(evaluation, &rule_ids);

    let document = json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "authoof",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&document).map_err(|error| CliError::Serialization {
        message: error.to_string(),
    })
}

fn results(evaluation: &Evaluation, rule_ids: &[&str]) -> Vec<Value> {
    let mut results = Vec::new();
    for verdict in &evaluation.report.verdicts {
        if evaluation.is_baselined(verdict) {
            continue;
        }
        let endpoint = evaluation.endpoint_for(verdict);
        match &verdict.outcome {
            VerificationOutcome::ProvenSafe => {}
            VerificationOutcome::ProvenViolation { .. } => {
                for violation in verdict.outcome.violations() {
                    let counter_text =
                        format_counter_example(&violation.counter_example, primary_table(endpoint));
                    let message = format!(
                        "{}\nCounter-example: {counter_text}\nRemediation: {}",
                        violation.summary,
                        remediation(&violation.rule_id)
                    );
                    let rule_index = rule_ids
                        .iter()
                        .position(|candidate| *candidate == violation.rule_id.as_str());
                    results.push(json!({
                        "ruleId": violation.rule_id,
                        "ruleIndex": rule_index,
                        "level": "error",
                        "message": { "text": message },
                        "locations": [location(verdict)],
                        "partialFingerprints": {
                            "authoof/v1": violation_fingerprint(verdict, &violation.rule_id)
                        },
                        "properties": properties(evaluation, verdict)
                    }));
                }
            }
            VerificationOutcome::Unmodeled { reason } => {
                let rule_index = rule_ids
                    .iter()
                    .position(|candidate| *candidate == "unmodeled");
                let message = format!(
                    "{} could not be modeled soundly: {reason}\nRemediation: {}",
                    verdict.endpoint_id,
                    remediation("unmodeled")
                );
                results.push(json!({
                    "ruleId": "unmodeled",
                    "ruleIndex": rule_index,
                    "level": "warning",
                    "message": { "text": message },
                    "locations": [location(verdict)],
                    "partialFingerprints": {
                        "authoof/v1": violation_fingerprint(verdict, "unmodeled")
                    },
                    "properties": properties(evaluation, verdict)
                }));
            }
        }
    }
    results
}

fn location(verdict: &EndpointVerdict) -> Value {
    json!({
        "physicalLocation": {
            "artifactLocation": { "uri": artifact_uri(&verdict.span.file) },
            "region": {
                "startLine": verdict.span.line.max(1),
                "startColumn": verdict.span.column.max(1)
            }
        }
    })
}

fn properties(evaluation: &Evaluation, verdict: &EndpointVerdict) -> Value {
    let endpoint = evaluation.endpoint_for(verdict);
    let guards = endpoint.map_or_else(
        || "none".to_owned(),
        |endpoint| format_guards(&endpoint.guards),
    );
    json!({
        "endpoint": verdict.endpoint_id,
        "file": normalize_file(&verdict.span.file),
        "guards": guards,
        "tables": tables_touched(endpoint)
    })
}

fn artifact_uri(file: &Path) -> String {
    let normalized = normalize_file(file);
    let mut uri = String::with_capacity(normalized.len());
    for byte in normalized.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}
