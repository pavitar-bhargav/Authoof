//! Executable pytest regression-test generation from Z3 counter-examples.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use authproof_ir::{
    CounterExample, EndpointIr, EndpointVerdict, LiteralValue, VerificationOutcome,
};

use crate::error::CliError;
use crate::fs_safety;
use crate::pipeline::Evaluation;
use crate::regen_plan::{TestPlan, build_plan};

const TEST_FILE_NAME: &str = "test_authoof_regressions.py";
const PRELUDE: &str = include_str!("pytest_prelude.py");

/// Render a standalone pytest module for every proven violation in `evaluation`.
pub fn render_tests(evaluation: &Evaluation) -> Result<String, CliError> {
    let mut output = String::from(PRELUDE);
    let mut used_names = HashSet::new();
    let mut emitted = false;
    for verdict in &evaluation.report.verdicts {
        if !matches!(verdict.outcome, VerificationOutcome::ProvenViolation { .. }) {
            continue;
        }
        let endpoint = evaluation.endpoint_for(verdict);
        for violation in verdict.outcome.violations() {
            emitted = true;
            let name =
                unique_function_name(&verdict.endpoint_id, &violation.rule_id, &mut used_names);
            output.push_str("\n\n");
            output.push_str(&render_test(
                &name,
                evaluation,
                endpoint,
                verdict,
                &violation.rule_id,
                &violation.summary,
                &violation.counter_example,
            )?);
        }
    }
    if !emitted {
        output.push_str("\n\n# No proven violations: there are no regression tests to generate.\n");
    }
    Ok(output)
}

/// Write `test_authoof_regressions.py` into `dir`.
pub fn write_tests(dir: &Path, evaluation: &Evaluation) -> Result<PathBuf, CliError> {
    let contents = render_tests(evaluation)?;
    fs_safety::create_dir_all(dir).map_err(|source| CliError::EmitTestsDir {
        path: dir.to_path_buf(),
        source,
    })?;
    let path = dir.join(TEST_FILE_NAME);
    fs_safety::write_file(&path, &contents).map_err(|source| CliError::EmitTestsWrite {
        path: path.clone(),
        source,
    })?;
    Ok(path)
}

#[derive(Clone)]
pub(super) enum PyValue {
    Int(i64),
    Bool(bool),
    Str(String),
    Null,
    Expr(&'static str),
}

impl PyValue {
    pub(super) fn from_literal(literal: &LiteralValue) -> Self {
        match literal {
            LiteralValue::String(value) => Self::Str(value.clone()),
            LiteralValue::Integer(value) => Self::Int(*value),
            LiteralValue::Bool(value) => Self::Bool(*value),
            LiteralValue::Null => Self::Null,
        }
    }

    fn render(&self) -> String {
        match self {
            Self::Int(value) => value.to_string(),
            Self::Bool(value) => if *value { "True" } else { "False" }.to_owned(),
            Self::Str(value) => py_string(value),
            Self::Null => "None".to_owned(),
            Self::Expr(expression) => (*expression).to_owned(),
        }
    }
}

fn render_test(
    name: &str,
    evaluation: &Evaluation,
    endpoint: Option<&EndpointIr>,
    verdict: &EndpointVerdict,
    rule_id: &str,
    summary: &str,
    counter_example: &CounterExample,
) -> Result<String, CliError> {
    let plan = build_plan(evaluation, endpoint, verdict);
    let counter_json =
        serde_json::to_string_pretty(counter_example).map_err(|error| CliError::Serialization {
            message: format!("failed to serialize counter-example: {error}"),
        })?;

    let mut output = String::new();
    let _ = writeln!(output, "def {name}():");
    render_docstring(&mut output, verdict, rule_id, summary, &plan, &counter_json);
    render_setup(&mut output, &plan, counter_example);
    render_request_body(&mut output, &plan, counter_example);
    render_client(&mut output, &plan);
    Ok(output)
}

fn render_docstring(
    output: &mut String,
    verdict: &EndpointVerdict,
    rule_id: &str,
    summary: &str,
    plan: &TestPlan,
    counter_json: &str,
) {
    output.push_str("    \"\"\"");
    output.push_str(&docstring_escape(&format!(
        "{} violates `{rule_id}`.",
        verdict.endpoint_id
    )));
    output.push_str("\n\n");
    for line in [
        format!("Summary: {summary}"),
        format!("Source: {}:{}", plan.file, plan.line),
        format!("Endpoint: {}", verdict.endpoint_id),
        format!("Handler: {}", plan.handler),
        format!("Rule: {rule_id}"),
    ] {
        let _ = writeln!(output, "    {}", docstring_escape(&line));
    }
    output.push_str("    Z3 counter-example:\n");
    for line in counter_json.lines() {
        let _ = writeln!(output, "    {}", docstring_escape(line));
    }
    output.push_str("    \"\"\"\n");
}

fn render_setup(output: &mut String, plan: &TestPlan, counter_example: &CounterExample) {
    let _ = writeln!(
        output,
        "    app_module = _load_app({})",
        py_string(&plan.file)
    );
    let _ = writeln!(
        output,
        "    attacker_org_id = {}",
        counter_example.user_org_id
    );
    let _ = writeln!(
        output,
        "    victim_org_id = {}",
        counter_example.resource_org_id
    );
    let _ = writeln!(
        output,
        "    role = {}",
        py_string(&counter_example.user_role)
    );
    let _ = writeln!(
        output,
        "    authenticated = {}",
        if counter_example.user_authenticated {
            "True"
        } else {
            "False"
        }
    );
    output.push_str(
        "    user = (\n\
         \x20       types.SimpleNamespace(\n\
         \x20           id=1,\n\
         \x20           org_id=attacker_org_id,\n\
         \x20           role=role,\n\
         \x20           authenticated=authenticated,\n\
         \x20       )\n\
         \x20       if authenticated\n\
         \x20       else None\n\
         \x20   )\n",
    );
    let _ = writeln!(output, "    session = _seed_session(");
    let _ = writeln!(output, "        app_module,");
    let _ = writeln!(output, "        table={},", py_string(&plan.table));
    let _ = writeln!(
        output,
        "        tenant_column={},",
        py_string(&plan.tenant_column)
    );
    let _ = writeln!(output, "        attacker_org_id=attacker_org_id,");
    let _ = writeln!(output, "        victim_org_id=victim_org_id,");
    let _ = writeln!(
        output,
        "        row_overrides={},",
        render_dict(&plan.row_overrides)
    );
    output.push_str("    )\n");
}

fn render_request_body(output: &mut String, plan: &TestPlan, counter_example: &CounterExample) {
    let dynamic =
        plan.request_body.is_empty() && matches!(plan.method.as_str(), "POST" | "PUT" | "PATCH");
    let uses_body_org = dynamic
        || plan
            .request_body
            .values()
            .any(|value| matches!(value, PyValue::Expr("request_body_org_id")));
    if uses_body_org {
        let body_org_id = counter_example
            .extra_bindings
            .get("request_body_org_id")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(counter_example.resource_org_id);
        let _ = writeln!(output, "    request_body_org_id = {body_org_id}");
    }
    if !plan.request_body.is_empty() {
        let _ = writeln!(
            output,
            "    request_body = {}",
            render_dict(&plan.request_body)
        );
    } else if dynamic {
        let _ = writeln!(
            output,
            "    request_body = _build_request_body(app_module, {}, {}, request_body_org_id)",
            py_string(&plan.method),
            py_string(&plan.path)
        );
    }
}

fn render_client(output: &mut String, plan: &TestPlan) {
    let _ = writeln!(output, "    client = _make_client(");
    let _ = writeln!(output, "        app_module,");
    let _ = writeln!(output, "        method={},", py_string(&plan.method));
    let _ = writeln!(output, "        path={},", py_string(&plan.path));
    let _ = writeln!(output, "        user=user,");
    let _ = writeln!(output, "        session=session,");
    let _ = writeln!(output, "    )");
    let sends_body =
        !plan.request_body.is_empty() || matches!(plan.method.as_str(), "POST" | "PUT" | "PATCH");
    if sends_body {
        let _ = writeln!(
            output,
            "    response = client.request({}, {}, json=request_body)",
            py_string(&plan.method),
            py_string(&plan.url)
        );
    } else {
        let _ = writeln!(
            output,
            "    response = client.request({}, {})",
            py_string(&plan.method),
            py_string(&plan.url)
        );
    }
    output.push_str(
        "    assert response.status_code in (403, 404), (\n\
         \x20       f\"Expected 403 or 404 for the authoof counter-example, got \"\n\
         \x20       f\"{response.status_code}: {response.text}\"\n\
         \x20   )\n",
    );
}

fn render_dict(values: &BTreeMap<String, PyValue>) -> String {
    let entries: Vec<String> = values
        .iter()
        .map(|(key, value)| format!("{}: {}", py_string(key), value.render()))
        .collect();
    format!("{{{}}}", entries.join(", "))
}

fn unique_function_name(endpoint_id: &str, rule_id: &str, used: &mut HashSet<String>) -> String {
    let base = format!("test_{}_{}", slug(endpoint_id), slug(rule_id));
    let mut candidate = base.clone();
    let mut suffix = 2;
    while !used.insert(candidate.clone()) {
        candidate = format!("{base}_{suffix}");
        suffix += 1;
    }
    candidate
}

fn slug(input: &str) -> String {
    let mut output = String::new();
    let mut pending_separator = false;
    for character in input.chars() {
        if character.is_ascii_alphanumeric() {
            if pending_separator && !output.is_empty() {
                output.push('_');
            }
            pending_separator = false;
            output.push(character.to_ascii_lowercase());
        } else {
            pending_separator = true;
        }
    }
    if output.is_empty() {
        "endpoint".to_owned()
    } else {
        output
    }
}

fn docstring_escape(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace("\"\"\"", "\\\"\\\"\\\"")
}

fn py_string(input: &str) -> String {
    let mut output = String::from("\"");
    for character in input.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            value if value.is_control() => {
                let _ = write!(output, "\\u{:04x}", u32::from(value));
            }
            value => output.push(value),
        }
    }
    output.push('"');
    output
}
