//! Compiler-style human diagnostics powered by `miette`.

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use authproof_ir::{SourceSpan as IrSpan, VerificationOutcome};
use miette::{
    Diagnostic, GraphicalReportHandler, GraphicalTheme, LabeledSpan, NamedSource, Severity,
};
use thiserror::Error;

use crate::error::CliError;
use crate::pipeline::Evaluation;
use crate::rules::{format_counter_example, primary_table, remediation};

/// Render any `miette` diagnostic without ANSI color for deterministic output.
pub fn render_diagnostic<D: Diagnostic>(diagnostic: &D) -> String {
    let handler =
        GraphicalReportHandler::new_themed(GraphicalTheme::unicode_nocolor()).with_width(100);
    let mut output = String::new();
    if handler.render_report(&mut output, diagnostic).is_err() {
        let _ = writeln!(output, "error: {diagnostic}");
    }
    output
}

/// Render fatal CLI errors for stderr.
pub fn render_error(error: &CliError) -> String {
    render_diagnostic(error)
}

/// Render human-check output: diagnostics for non-baselined findings plus footer.
pub fn render_human(evaluation: &Evaluation) -> String {
    let mut output = String::new();
    let mut source_cache: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    for verdict in &evaluation.report.verdicts {
        if evaluation.is_baselined(verdict) {
            continue;
        }
        let endpoint = evaluation.endpoint_for(verdict);
        let source_path = evaluation.root.join(&verdict.span.file);
        let source = source_cache
            .entry(source_path.clone())
            .or_insert_with(|| fs::read_to_string(&source_path).ok());
        let findings = match &verdict.outcome {
            VerificationOutcome::ProvenSafe => continue,
            VerificationOutcome::ProvenViolation { .. } => verdict
                .outcome
                .violations()
                .into_iter()
                .map(|violation| {
                    let counter_text =
                        format_counter_example(&violation.counter_example, primary_table(endpoint));
                    FindingDiagnostic {
                        message: format!(
                            "{} violates `{}`: {}",
                            verdict.endpoint_id, violation.rule_id, violation.summary
                        ),
                        code: violation.rule_id.clone(),
                        severity: Severity::Error,
                        label: format!("counter-example: {counter_text}"),
                        snippet: build_snippet(
                            &verdict.span.file,
                            source.as_deref(),
                            &verdict.span,
                        ),
                        help: Some(remediation(&violation.rule_id).to_owned()),
                    }
                })
                .collect::<Vec<_>>(),
            VerificationOutcome::Unmodeled { reason } => vec![FindingDiagnostic {
                message: format!(
                    "{} could not be modeled soundly: {reason}",
                    verdict.endpoint_id
                ),
                code: "unmodeled".to_owned(),
                severity: Severity::Warning,
                label: "not proven safe".to_owned(),
                snippet: build_snippet(&verdict.span.file, source.as_deref(), &verdict.span),
                help: Some(remediation("unmodeled").to_owned()),
            }],
        };
        for diagnostic in findings {
            output.push_str(&render_diagnostic(&diagnostic));
            if !output.ends_with('\n') {
                output.push('\n');
            }
            output.push('\n');
        }
    }
    let summary = evaluation.summary();
    let _ = write!(
        output,
        "Proven Safe (UNSAT): {} | Violations (SAT): {} | Unmodeled: {} | Time: {}ms (parse {}ms, verify {}ms)",
        summary.proven_safe,
        summary.violations,
        summary.unmodeled,
        evaluation.elapsed_ms,
        evaluation.parse_ms,
        evaluation.verify_ms
    );
    if evaluation.baseline.is_some() {
        let _ = write!(output, " | Baselined: {}", summary.baselined);
    }
    if let Some(cache) = evaluation.cache_stats {
        let _ = write!(
            output,
            " | Cache: {} hit(s), {} miss(es)",
            cache.hits, cache.misses
        );
    }
    output.push('\n');
    output
}

#[derive(Debug)]
struct Snippet {
    named_source: NamedSource<String>,
    span: miette::SourceSpan,
}

fn build_snippet(file: &std::path::Path, source: Option<&str>, span: &IrSpan) -> Option<Snippet> {
    let source = source?;
    Some(Snippet {
        named_source: NamedSource::new(file.display().to_string(), source.to_owned()),
        span: clamp_span(source, span),
    })
}

fn clamp_span(source: &str, span: &IrSpan) -> miette::SourceSpan {
    let length = source.len();
    let mut start = span.byte_start.min(length);
    while start > 0 && !source.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = span.byte_end.min(length).max(start);
    while end < length && !source.is_char_boundary(end) {
        end += 1;
    }
    (start, end.saturating_sub(start)).into()
}

#[derive(Debug, Error)]
#[error("{message}")]
struct FindingDiagnostic {
    message: String,
    code: String,
    severity: Severity,
    label: String,
    snippet: Option<Snippet>,
    help: Option<String>,
}

impl Diagnostic for FindingDiagnostic {
    fn code(&self) -> Option<Box<dyn fmt::Display + '_>> {
        Some(Box::new(self.code.clone()))
    }

    fn severity(&self) -> Option<Severity> {
        Some(self.severity)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let snippet = self.snippet.as_ref()?;
        Some(Box::new(std::iter::once(LabeledSpan::new_with_span(
            Some(self.label.clone()),
            snippet.span,
        ))))
    }

    fn source_code(&self) -> Option<&dyn miette::SourceCode> {
        self.snippet
            .as_ref()
            .map(|snippet| &snippet.named_source as &dyn miette::SourceCode)
    }

    fn help(&self) -> Option<Box<dyn fmt::Display + '_>> {
        self.help
            .as_ref()
            .map(|help| Box::new(help.clone()) as Box<dyn fmt::Display>)
    }
}
