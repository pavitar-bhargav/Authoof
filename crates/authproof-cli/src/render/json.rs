//! JSON output for `authoof check --format json`.

use authproof_ir::{CounterExample, EndpointVerdict, VerificationOutcome};
use serde::Serialize;

use crate::baseline::normalize_file;
use crate::error::CliError;
use crate::pipeline::Evaluation;
use crate::rules::{
    format_counter_example, format_guards, method_str, primary_table, remediation, tables_touched,
};

const OUTPUT_VERSION: u32 = 1;

#[derive(Serialize)]
struct JsonReport<'a> {
    version: u32,
    tool: ToolInfo<'a>,
    summary: JsonSummary,
    verdicts: Vec<JsonVerdict<'a>>,
}

#[derive(Serialize)]
struct ToolInfo<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct JsonSummary {
    proven_safe: usize,
    violations: usize,
    unmodeled: usize,
    baselined: usize,
    new_violations: usize,
    total: usize,
    coverage_percent: f64,
    duration_ms: u64,
    parse_ms: u64,
    verify_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache: Option<JsonCache>,
}

#[derive(Serialize)]
struct JsonCache {
    hits: usize,
    misses: usize,
}

#[derive(Serialize)]
struct JsonViolation {
    rule_id: String,
    summary: String,
    counter_example: CounterExample,
    counter_example_text: String,
    remediation: &'static str,
    smt_trace: String,
}

#[derive(Serialize)]
struct JsonVerdict<'a> {
    endpoint_id: &'a str,
    method: Option<&'static str>,
    path: Option<&'a str>,
    handler: Option<&'a str>,
    file: String,
    line: usize,
    column: usize,
    outcome: &'a str,
    rule_id: Option<&'a str>,
    summary: Option<&'a str>,
    counter_example: Option<&'a CounterExample>,
    counter_example_text: Option<String>,
    remediation: Option<&'static str>,
    smt_trace: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    additional_violations: Vec<JsonViolation>,
    unmodeled_reason: Option<&'a str>,
    baselined: bool,
    guards: Vec<String>,
    tables: Vec<String>,
}

/// Render the verified evaluation as pretty-printed JSON.
pub fn render_json(evaluation: &Evaluation) -> Result<String, CliError> {
    let summary = evaluation.summary();
    let coverage = (summary.coverage_percent() * 10.0).round() / 10.0;
    let verdicts = evaluation
        .report
        .verdicts
        .iter()
        .map(|verdict| verdict_json(evaluation, verdict))
        .collect();
    let document = JsonReport {
        version: OUTPUT_VERSION,
        tool: ToolInfo {
            name: "authoof",
            version: env!("CARGO_PKG_VERSION"),
        },
        summary: JsonSummary {
            proven_safe: summary.proven_safe,
            violations: summary.violations,
            unmodeled: summary.unmodeled,
            baselined: summary.baselined,
            new_violations: summary.new_violations,
            total: summary.total,
            coverage_percent: coverage,
            duration_ms: evaluation.elapsed_ms,
            parse_ms: evaluation.parse_ms,
            verify_ms: evaluation.verify_ms,
            cache: evaluation.cache_stats.map(|stats| JsonCache {
                hits: stats.hits,
                misses: stats.misses,
            }),
        },
        verdicts,
    };
    serde_json::to_string_pretty(&document).map_err(|error| CliError::Serialization {
        message: error.to_string(),
    })
}

fn verdict_json<'a>(evaluation: &'a Evaluation, verdict: &'a EndpointVerdict) -> JsonVerdict<'a> {
    let endpoint = evaluation.endpoint_for(verdict);
    let mut view = JsonVerdict {
        endpoint_id: &verdict.endpoint_id,
        method: endpoint.map(|endpoint| method_str(endpoint.method)),
        path: endpoint.map(|endpoint| endpoint.path.as_str()),
        handler: endpoint.map(|endpoint| endpoint.handler_name.as_str()),
        file: normalize_file(&verdict.span.file),
        line: verdict.span.line,
        column: verdict.span.column,
        outcome: "proven_safe",
        rule_id: None,
        summary: None,
        counter_example: None,
        counter_example_text: None,
        remediation: None,
        smt_trace: None,
        additional_violations: Vec::new(),
        unmodeled_reason: None,
        baselined: false,
        guards: Vec::new(),
        tables: Vec::new(),
    };
    if let Some(endpoint) = endpoint {
        view.guards.push(format_guards(&endpoint.guards));
        view.tables = tables_touched(Some(endpoint));
    }
    match &verdict.outcome {
        VerificationOutcome::ProvenSafe => {}
        VerificationOutcome::ProvenViolation {
            rule_id,
            summary,
            counter_example,
            smt_trace,
            additional_violations,
        } => {
            view.outcome = "proven_violation";
            view.rule_id = Some(rule_id);
            view.summary = Some(summary);
            view.counter_example = Some(counter_example);
            view.counter_example_text = Some(format_counter_example(
                counter_example,
                primary_table(endpoint),
            ));
            view.remediation = Some(remediation(rule_id));
            view.smt_trace = Some(smt_trace);
            view.additional_violations = additional_violations
                .iter()
                .map(|violation| JsonViolation {
                    rule_id: violation.rule_id.clone(),
                    summary: violation.summary.clone(),
                    counter_example_text: format_counter_example(
                        &violation.counter_example,
                        primary_table(endpoint),
                    ),
                    counter_example: violation.counter_example.clone(),
                    remediation: remediation(&violation.rule_id),
                    smt_trace: violation.smt_trace.clone(),
                })
                .collect();
            view.baselined = evaluation.is_baselined(verdict);
        }
        VerificationOutcome::Unmodeled { reason } => {
            view.outcome = "unmodeled";
            view.unmodeled_reason = Some(reason);
            view.remediation = Some(remediation("unmodeled"));
        }
    }
    view
}
