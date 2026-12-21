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
    },
    /// The endpoint could not be modeled soundly and is not claimed safe.
    Unmodeled { reason: String },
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
