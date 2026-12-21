//! Shared parse -> diff-filter -> verify pipeline and evaluated result model.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use authproof_ir::{
    EndpointIr, EndpointVerdict, PolicySpec, VerificationOutcome, VerificationReport, WorkspaceIr,
};
use authproof_parse::parse_workspace;
use authproof_smt::{
    CachedVerifyError, IrCache, VerifyOptions, compile_endpoint_scripts,
    verify_workspace_cached_with_options, verify_workspace_with_options,
};

use crate::baseline::violation_fingerprint;
use crate::diff::filter_workspace_for_diff;
use crate::error::CliError;

/// Outcome counts for one verification run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    pub proven_safe: usize,
    pub violations: usize,
    pub unmodeled: usize,
    pub baselined: usize,
    pub new_violations: usize,
    pub total: usize,
}

impl Summary {
    /// Percentage of endpoints that were fully modeled (safe plus violations).
    #[must_use]
    pub fn coverage_percent(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let total = u32::try_from(self.total).unwrap_or(u32::MAX);
        let modeled = u32::try_from(self.proven_safe + self.violations).unwrap_or(u32::MAX);
        f64::from(modeled) / f64::from(total) * 100.0
    }
}

/// Verified workspace plus policy, baseline, and timing context.
pub struct Evaluation {
    pub root: PathBuf,
    pub workspace: WorkspaceIr,
    pub policy: PolicySpec,
    pub report: VerificationReport,
    pub baseline: Option<HashSet<String>>,
    pub timeout_ms: u64,
    pub elapsed_ms: u64,
}

impl Evaluation {
    /// Count verdicts into the three outcome buckets and baseline buckets.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let mut summary = Summary {
            total: self.report.verdicts.len(),
            ..Summary::default()
        };
        for verdict in &self.report.verdicts {
            match &verdict.outcome {
                VerificationOutcome::ProvenSafe => summary.proven_safe += 1,
                VerificationOutcome::ProvenViolation { .. } => {
                    summary.violations += 1;
                    if self.is_baselined(verdict) {
                        summary.baselined += 1;
                    }
                }
                VerificationOutcome::Unmodeled { .. } => summary.unmodeled += 1,
            }
        }
        summary.new_violations = summary.violations - summary.baselined;
        summary
    }

    /// Whether `verdict` is a violation whose fingerprint is in the loaded baseline.
    #[must_use]
    pub fn is_baselined(&self, verdict: &EndpointVerdict) -> bool {
        let Some(baseline) = &self.baseline else {
            return false;
        };
        match &verdict.outcome {
            VerificationOutcome::ProvenViolation { rule_id, .. } => {
                baseline.contains(&violation_fingerprint(verdict, rule_id))
            }
            VerificationOutcome::ProvenSafe | VerificationOutcome::Unmodeled { .. } => false,
        }
    }

    /// Look up the IR endpoint corresponding to `verdict`.
    #[must_use]
    pub fn endpoint_for(&self, verdict: &EndpointVerdict) -> Option<&EndpointIr> {
        self.workspace
            .endpoints
            .iter()
            .find(|endpoint| endpoint.id == verdict.endpoint_id)
    }

    /// Write compiled SMT-LIB2 scripts for every checked endpoint into `dir`.
    pub fn dump_smt(&self, dir: &Path) -> Result<(), CliError> {
        fs::create_dir_all(dir).map_err(|source| CliError::DumpDir {
            path: dir.to_path_buf(),
            source,
        })?;
        for (endpoint_index, endpoint) in self.workspace.endpoints.iter().enumerate() {
            let scripts =
                compile_endpoint_scripts(endpoint, &self.workspace, &self.policy, self.timeout_ms);
            let endpoint_slug = sanitize_component(&endpoint.id);
            for (script_index, script) in scripts.iter().enumerate() {
                let kind = script.rule_id.as_deref().unwrap_or("vacuity");
                let kind_slug = sanitize_component(kind);
                let filename = format!(
                    "{endpoint_index:03}-{endpoint_slug}-{kind_slug}-{script_index:02}.smt2"
                );
                let path = dir.join(filename);
                fs::write(&path, &script.script)
                    .map_err(|source| CliError::DumpWrite { path, source })?;
            }
        }
        Ok(())
    }
}

/// Parse, optionally scope to a git diff, and verify `root`.
pub fn evaluate(
    root: &Path,
    config_path: &Path,
    policy: &PolicySpec,
    timeout_ms: u64,
    diff: Option<&str>,
    baseline: Option<HashSet<String>>,
) -> Result<Evaluation, CliError> {
    evaluate_with_cache(root, config_path, policy, timeout_ms, diff, baseline, None)
}

/// Parse, optionally scope to a git diff, and verify `root` reusing `cache`.
pub fn evaluate_cached(
    root: &Path,
    config_path: &Path,
    policy: &PolicySpec,
    timeout_ms: u64,
    diff: Option<&str>,
    baseline: Option<HashSet<String>>,
    cache: &IrCache,
) -> Result<Evaluation, CliError> {
    evaluate_with_cache(
        root,
        config_path,
        policy,
        timeout_ms,
        diff,
        baseline,
        Some(cache),
    )
}

fn evaluate_with_cache(
    root: &Path,
    config_path: &Path,
    policy: &PolicySpec,
    timeout_ms: u64,
    diff: Option<&str>,
    baseline: Option<HashSet<String>>,
    cache: Option<&IrCache>,
) -> Result<Evaluation, CliError> {
    let started = Instant::now();
    let mut workspace = parse_workspace(root, policy)?;
    if let Some(diff_ref) = diff {
        filter_workspace_for_diff(root, config_path, diff_ref, &mut workspace)?;
    }
    let options = VerifyOptions { timeout_ms };
    let report = match cache {
        Some(cache) => verify_workspace_cached_with_options(&workspace, policy, &options, cache)
            .map_err(cached_verify_error)?
            .report(),
        None => verify_workspace_with_options(&workspace, policy, &options)?,
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(Evaluation {
        root: root.to_path_buf(),
        workspace,
        policy: policy.clone(),
        report,
        baseline,
        timeout_ms,
        elapsed_ms,
    })
}

fn cached_verify_error(error: CachedVerifyError) -> CliError {
    match error {
        CachedVerifyError::Solver(error) => CliError::Solver(error),
        CachedVerifyError::Cache(error) => CliError::Cache(error),
    }
}

fn sanitize_component(input: &str) -> String {
    let mut output = String::new();
    let mut pending_dash = false;
    for character in input.chars() {
        if character.is_ascii_alphanumeric() {
            if pending_dash && !output.is_empty() {
                output.push('-');
            }
            pending_dash = false;
            output.push(character.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
        if output.len() >= 80 {
            break;
        }
    }
    if output.is_empty() {
        "endpoint".to_owned()
    } else {
        output
    }
}
