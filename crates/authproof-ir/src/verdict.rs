//! Verification outcomes and deterministic report ordering.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::span::SourceSpan;

/// A concrete assignment that falsifies a policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterExample {
    pub user_authenticated: bool,
    pub user_role: String,
    pub user_org_id: i64,
    pub resource_org_id: i64,
    pub extra_bindings: BTreeMap<String, String>,
}

/// One rule violation together with the witness that falsifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    pub rule_id: String,
    pub summary: String,
    pub counter_example: CounterExample,
    pub smt_trace: String,
}

/// The soundness-preserving result of verifying one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum VerificationOutcome {
    /// The endpoint satisfies every applicable rule for all inputs.
    ProvenSafe,
    /// A solver found an input that violates a rule.
    ProvenViolation {
        rule_id: String,
        summary: String,
        counter_example: CounterExample,
        smt_trace: String,
        /// Further independent violations found for the same endpoint, in
        /// deterministic check order. Omitted from JSON when empty so the
        /// original single-violation shape stays backward compatible.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_violations: Vec<Violation>,
    },
    /// The endpoint could not be modeled soundly and is not claimed safe.
    Unmodeled { reason: String },
}

impl VerificationOutcome {
    /// Rule ids of every proven violation for this outcome, primary first.
    #[must_use]
    pub fn violation_rule_ids(&self) -> Vec<&str> {
        match self {
            Self::ProvenViolation {
                rule_id,
                additional_violations,
                ..
            } => {
                let mut ids = Vec::with_capacity(1 + additional_violations.len());
                ids.push(rule_id.as_str());
                ids.extend(
                    additional_violations
                        .iter()
                        .map(|violation| violation.rule_id.as_str()),
                );
                ids
            }
            Self::ProvenSafe | Self::Unmodeled { .. } => Vec::new(),
        }
    }

    /// Every proven violation for this outcome, primary first.
    #[must_use]
    pub fn violations(&self) -> Vec<Violation> {
        match self {
            Self::ProvenViolation {
                rule_id,
                summary,
                counter_example,
                smt_trace,
                additional_violations,
            } => {
                let mut violations = Vec::with_capacity(1 + additional_violations.len());
                violations.push(Violation {
                    rule_id: rule_id.clone(),
                    summary: summary.clone(),
                    counter_example: counter_example.clone(),
                    smt_trace: smt_trace.clone(),
                });
                violations.extend(additional_violations.iter().cloned());
                violations
            }
            Self::ProvenSafe | Self::Unmodeled { .. } => Vec::new(),
        }
    }
}

/// The verification result for one endpoint, anchored to its source location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointVerdict {
    pub endpoint_id: String,
    pub span: SourceSpan,
    pub outcome: VerificationOutcome,
}

impl EndpointVerdict {
    fn sort_key(&self) -> (&Path, usize, &str) {
        (
            self.span.file.as_path(),
            self.span.line,
            self.endpoint_id.as_str(),
        )
    }
}

/// A collection of endpoint verdicts in deterministic order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VerificationReport {
    pub verdicts: Vec<EndpointVerdict>,
}

impl VerificationReport {
    /// Build a report ordered by `(file, line, endpoint_id)`.
    #[must_use]
    pub fn new(mut verdicts: Vec<EndpointVerdict>) -> Self {
        verdicts.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
        Self { verdicts }
    }

    /// Sort verdicts in place by `(file, line, endpoint_id)`.
    pub fn sort(&mut self) {
        self.verdicts
            .sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
    }
}
