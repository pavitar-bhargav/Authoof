//! Tool implementations exposed by the stdio MCP server.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use authproof_ir::{
    CounterExample, EndpointVerdict, PolicySpec, VerificationOutcome, VerificationReport,
    WorkspaceIr,
};
use authproof_parse::{parse_file_with_schemas, parse_workspace};
use authproof_smt::{
    CachedEndpointVerdict, CachedReport, IrCache, VerifyOptions,
    verify_workspace_cached_with_options,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::baseline::normalize_file;
use crate::pipeline::{Evaluation, Summary};
use crate::regen_tests;
use crate::rules::{
    format_counter_example, format_guards, method_str, primary_table, remediation, tables_touched,
};

/// Tool-level failure surfaced as an MCP tool error or invalid params.
pub(super) enum ToolError {
    /// Arguments did not satisfy the tool's input schema.
    InvalidArguments(String),
    /// The tool ran but could not complete (parse, policy, or solver failure).
    Failed(String),
}

/// Mutable per-session server state shared by all tool calls.
pub(super) struct ServerState {
    root: PathBuf,
    config_path: PathBuf,
    timeout_ms: u64,
    cache: IrCache,
}

impl ServerState {
    pub(super) fn new(
        root: PathBuf,
        config_path: PathBuf,
        timeout_ms: u64,
        cache: IrCache,
    ) -> Self {
        Self {
            root,
            config_path,
            timeout_ms,
            cache,
        }
    }

    fn load_policy(&self) -> Result<PolicySpec, ToolError> {
        let source = fs::read_to_string(&self.config_path).map_err(|error| {
            ToolError::Failed(format!(
                "failed to read configuration `{}`: {error}",
                self.config_path.display()
            ))
        })?;
        PolicySpec::from_str(&source).map_err(|error| {
            ToolError::Failed(format!(
                "invalid configuration `{}`: {error}",
                self.config_path.display()
            ))
        })
    }

    fn verify_parsed(
        &self,
        workspace: &WorkspaceIr,
        policy: &PolicySpec,
    ) -> Result<CachedReport, ToolError> {
        verify_workspace_cached_with_options(
            workspace,
            policy,
            &VerifyOptions {
                timeout_ms: self.timeout_ms,
            },
            &self.cache,
        )
        .map_err(|error| ToolError::Failed(format!("verification failed: {error}")))
    }

    fn verify_workspace(&self) -> Result<(WorkspaceIr, PolicySpec, CachedReport, u64), ToolError> {
        let started = Instant::now();
        let policy = self.load_policy()?;
        let workspace = parse_workspace(&self.root, &policy)
            .map_err(|error| ToolError::Failed(format!("failed to parse workspace: {error}")))?;
        let cached = self.verify_parsed(&workspace, &policy)?;
        Ok((workspace, policy, cached, elapsed_ms(started)))
    }
}

#[derive(Serialize)]
struct VerifyOutput<'a> {
    summary: VerifySummary,
    cache: CacheSummary,
    duration_ms: u64,
    verdicts: Vec<VerdictOutput<'a>>,
}

#[derive(Serialize)]
struct VerifySummary {
    total: usize,
    proven_safe: usize,
    violations: usize,
    unmodeled: usize,
    coverage_percent: f64,
}

#[derive(Serialize)]
struct CacheSummary {
    hits: usize,
    misses: usize,
}

#[derive(Serialize)]
struct McpViolation {
    rule_id: String,
    summary: String,
    counter_example: CounterExample,
    counter_example_text: String,
    remediation: &'static str,
}

#[derive(Serialize)]
struct VerdictOutput<'a> {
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    additional_violations: Vec<McpViolation>,
    unmodeled_reason: Option<&'a str>,
    guards: Vec<String>,
    tables: Vec<String>,
    cache_hit: bool,
}

#[derive(Serialize)]
struct UnmodeledOutput<'a> {
    count: usize,
    unmodeled: Vec<UnmodeledItem<'a>>,
    cache: CacheSummary,
    duration_ms: u64,
}

#[derive(Serialize)]
struct UnmodeledItem<'a> {
    endpoint_id: &'a str,
    file: String,
    line: usize,
    column: usize,
    location: String,
    reason: &'a str,
    remediation: &'static str,
    cache_hit: bool,
}

#[derive(Serialize)]
struct RegressionTestOutput<'a> {
    endpoint_id: &'a str,
    generated: bool,
    outcome: &'a str,
    rule_id: Option<&'a str>,
    cache_hit: bool,
    filename: Option<&'static str>,
    test: Option<String>,
    message: Option<String>,
}

/// JSON schema descriptions for `tools/list`.
pub(super) fn descriptions() -> Value {
    json!([
        {
            "name": "verify_workspace",
            "description": "Verify every endpoint in the workspace using the incremental IR cache. Returns structured verdicts with counter-examples, remediation hints, and a coverage summary.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "verify_file",
            "description": "Parse and verify only the endpoints in one Python file alongside all SQL schema files. Cached endpoints return without invoking Z3.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Python source file to verify, relative to the project root or absolute."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_unmodeled",
            "description": "List every endpoint that could not be modeled soundly, with exact file:line locations and reasons.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "generate_regression_test",
            "description": "Generate a ready-to-paste pytest regression test from the Z3 counter-example for a given endpoint_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "endpoint_id": {
                        "type": "string",
                        "description": "Endpoint id reported by verify_workspace or verify_file."
                    }
                },
                "required": ["endpoint_id"],
                "additionalProperties": false
            }
        }
    ])
}

/// Dispatch one `tools/call` request by tool name.
pub(super) fn call(state: &ServerState, name: &str, arguments: &Value) -> Result<Value, ToolError> {
    match name {
        "verify_workspace" => {
            reject_unknown_keys(name, arguments, &[])?;
            verify_workspace(state)
        }
        "verify_file" => {
            reject_unknown_keys(name, arguments, &["path"])?;
            verify_file(state, arguments)
        }
        "list_unmodeled" => {
            reject_unknown_keys(name, arguments, &[])?;
            list_unmodeled(state)
        }
        "generate_regression_test" => {
            reject_unknown_keys(name, arguments, &["endpoint_id"])?;
            generate_regression_test(state, arguments)
        }
        other => Err(ToolError::InvalidArguments(format!(
            "unknown tool `{other}`"
        ))),
    }
}

fn verify_workspace(state: &ServerState) -> Result<Value, ToolError> {
    let (workspace, _policy, cached, duration_ms) = state.verify_workspace()?;
    verify_payload(&workspace, &cached, duration_ms)
}

fn verify_file(state: &ServerState, arguments: &Value) -> Result<Value, ToolError> {
    let raw_path = require_string(arguments, "path")?;
    let relative = resolve_file_path(&state.root, raw_path)?;
    let started = Instant::now();
    let policy = state.load_policy()?;
    let workspace = parse_file_with_schemas(&state.root, &relative, &policy)
        .map_err(|error| ToolError::Failed(format!("failed to parse `{raw_path}`: {error}")))?;
    let cached = state.verify_parsed(&workspace, &policy)?;
    verify_payload(&workspace, &cached, elapsed_ms(started))
}

fn list_unmodeled(state: &ServerState) -> Result<Value, ToolError> {
    let (_workspace, _policy, cached, duration_ms) = state.verify_workspace()?;
    let mut items = Vec::new();
    for entry in &cached.verdicts {
        let verdict = &entry.verdict;
        if let VerificationOutcome::Unmodeled { reason } = &verdict.outcome {
            let file = normalize_file(&verdict.span.file);
            items.push(UnmodeledItem {
                endpoint_id: &verdict.endpoint_id,
                file: file.clone(),
                line: verdict.span.line,
                column: verdict.span.column,
                location: format!("{file}:{}", verdict.span.line),
                reason,
                remediation: remediation("unmodeled"),
                cache_hit: entry.cache_hit,
            });
        }
    }
    serialize(&UnmodeledOutput {
        count: items.len(),
        unmodeled: items,
        cache: CacheSummary {
            hits: cached.cache_hits,
            misses: cached.cache_misses,
        },
        duration_ms,
    })
}

fn generate_regression_test(state: &ServerState, arguments: &Value) -> Result<Value, ToolError> {
    let endpoint_id = require_string(arguments, "endpoint_id")?;
    let (workspace, policy, cached, _duration_ms) = state.verify_workspace()?;
    let Some(entry) = cached
        .verdicts
        .iter()
        .find(|entry| entry.verdict.endpoint_id == endpoint_id)
    else {
        return Err(ToolError::Failed(format!(
            "endpoint `{endpoint_id}` was not found in the workspace"
        )));
    };
    let verdict = entry.verdict.clone();
    let cache_hit = entry.cache_hit;
    let output = match &verdict.outcome {
        VerificationOutcome::ProvenViolation { rule_id, .. } => {
            let evaluation = Evaluation {
                root: state.root.clone(),
                workspace,
                policy,
                report: VerificationReport::new(vec![verdict.clone()]),
                baseline: None,
                timeout_ms: state.timeout_ms,
                elapsed_ms: 0,
                parse_ms: 0,
                verify_ms: 0,
                cache_stats: None,
            };
            let test = regen_tests::render_tests(&evaluation).map_err(|error| {
                ToolError::Failed(format!("failed to generate regression test: {error}"))
            })?;
            RegressionTestOutput {
                endpoint_id,
                generated: true,
                outcome: "proven_violation",
                rule_id: Some(rule_id),
                cache_hit,
                filename: Some("test_authoof_regressions.py"),
                test: Some(test),
                message: None,
            }
        }
        VerificationOutcome::ProvenSafe => RegressionTestOutput {
            endpoint_id,
            generated: false,
            outcome: "proven_safe",
            rule_id: None,
            cache_hit,
            filename: None,
            test: None,
            message: Some(format!(
                "Endpoint `{endpoint_id}` is proven safe; there is no counter-example to turn into a regression test."
            )),
        },
        VerificationOutcome::Unmodeled { reason } => RegressionTestOutput {
            endpoint_id,
            generated: false,
            outcome: "unmodeled",
            rule_id: None,
            cache_hit,
            filename: None,
            test: None,
            message: Some(format!(
                "Endpoint `{endpoint_id}` is unmodeled ({reason}); no counter-example is available."
            )),
        },
    };
    serialize(&output)
}

fn verify_payload(
    workspace: &WorkspaceIr,
    cached: &CachedReport,
    duration_ms: u64,
) -> Result<Value, ToolError> {
    let mut summary = Summary {
        total: cached.verdicts.len(),
        ..Summary::default()
    };
    for entry in &cached.verdicts {
        match &entry.verdict.outcome {
            VerificationOutcome::ProvenSafe => summary.proven_safe += 1,
            VerificationOutcome::ProvenViolation { .. } => summary.violations += 1,
            VerificationOutcome::Unmodeled { .. } => summary.unmodeled += 1,
        }
    }
    let coverage = (summary.coverage_percent() * 10.0).round() / 10.0;
    let output = VerifyOutput {
        summary: VerifySummary {
            total: summary.total,
            proven_safe: summary.proven_safe,
            violations: summary.violations,
            unmodeled: summary.unmodeled,
            coverage_percent: coverage,
        },
        cache: CacheSummary {
            hits: cached.cache_hits,
            misses: cached.cache_misses,
        },
        duration_ms,
        verdicts: cached
            .verdicts
            .iter()
            .map(|entry| verdict_output(workspace, entry))
            .collect(),
    };
    serialize(&output)
}

fn verdict_output<'a>(
    workspace: &'a WorkspaceIr,
    entry: &'a CachedEndpointVerdict,
) -> VerdictOutput<'a> {
    let verdict: &'a EndpointVerdict = &entry.verdict;
    let endpoint = workspace
        .endpoints
        .iter()
        .find(|endpoint| endpoint.id == verdict.endpoint_id);
    let mut output = VerdictOutput {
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
        additional_violations: Vec::new(),
        unmodeled_reason: None,
        guards: endpoint
            .map(|endpoint| vec![format_guards(&endpoint.guards)])
            .unwrap_or_default(),
        tables: tables_touched(endpoint),
        cache_hit: entry.cache_hit,
    };
    match &verdict.outcome {
        VerificationOutcome::ProvenSafe => {}
        VerificationOutcome::ProvenViolation {
            rule_id,
            summary,
            counter_example,
            additional_violations,
            ..
        } => {
            output.outcome = "proven_violation";
            output.rule_id = Some(rule_id);
            output.summary = Some(summary);
            output.counter_example = Some(counter_example);
            output.counter_example_text = Some(format_counter_example(
                counter_example,
                primary_table(endpoint),
            ));
            output.remediation = Some(remediation(rule_id));
            output.additional_violations = additional_violations
                .iter()
                .map(|violation| McpViolation {
                    rule_id: violation.rule_id.clone(),
                    summary: violation.summary.clone(),
                    counter_example: violation.counter_example.clone(),
                    counter_example_text: format_counter_example(
                        &violation.counter_example,
                        primary_table(endpoint),
                    ),
                    remediation: remediation(&violation.rule_id),
                })
                .collect();
        }
        VerificationOutcome::Unmodeled { reason } => {
            output.outcome = "unmodeled";
            output.unmodeled_reason = Some(reason);
            output.remediation = Some(remediation("unmodeled"));
        }
    }
    output
}

fn resolve_file_path(root: &Path, raw: &str) -> Result<PathBuf, ToolError> {
    let requested = Path::new(raw);
    let candidate = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        root.join(requested)
    };
    let canonical_root = fs::canonicalize(root).map_err(|error| {
        ToolError::Failed(format!(
            "failed to resolve project root `{}`: {error}",
            root.display()
        ))
    })?;
    let canonical_file = fs::canonicalize(&candidate)
        .map_err(|error| ToolError::Failed(format!("failed to resolve file `{raw}`: {error}")))?;
    let relative = canonical_file.strip_prefix(&canonical_root).map_err(|_| {
        ToolError::Failed(format!(
            "file `{raw}` is outside project root `{}`",
            root.display()
        ))
    })?;
    Ok(relative.to_path_buf())
}

fn reject_unknown_keys(tool: &str, arguments: &Value, allowed: &[&str]) -> Result<(), ToolError> {
    let Some(object) = arguments.as_object() else {
        return Err(ToolError::InvalidArguments(format!(
            "arguments for `{tool}` must be an object"
        )));
    };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ToolError::InvalidArguments(format!(
                "unknown argument `{key}` for tool `{tool}`"
            )));
        }
    }
    Ok(())
}

fn require_string<'a>(arguments: &'a Value, field: &str) -> Result<&'a str, ToolError> {
    arguments.get(field).and_then(Value::as_str).ok_or_else(|| {
        ToolError::InvalidArguments(format!("missing required string argument `{field}`"))
    })
}

fn serialize<T: Serialize>(value: &T) -> Result<Value, ToolError> {
    serde_json::to_value(value)
        .map_err(|error| ToolError::Failed(format!("failed to serialize tool result: {error}")))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
