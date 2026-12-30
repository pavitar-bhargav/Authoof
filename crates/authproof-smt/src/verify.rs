//! Endpoint and workspace verification on top of compiled SMT-LIB2 checks.

use std::cell::RefCell;

use authproof_ir::{
    EndpointIr, EndpointVerdict, PolicySpec, VerificationOutcome, VerificationReport, Violation,
    WorkspaceIr,
};
use rayon::prelude::*;
use thiserror::Error;

use crate::cache::{CacheError, IrCache, endpoint_cache_key};
use crate::compiler::compile_endpoint;
use crate::expr::Query;
use crate::model::{MODEL_SYMBOLS, translate_model};
use crate::solver::{QueryOutcome, Solver, SolverError};

/// Default per-query Z3 timeout in milliseconds.
pub const DEFAULT_SOLVER_TIMEOUT_MS: u64 = 2000;

/// Options controlling solver execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Per-query Z3 timeout in milliseconds.
    pub timeout_ms: u64,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_SOLVER_TIMEOUT_MS,
        }
    }
}

thread_local! {
    static SOLVER: RefCell<Solver> = RefCell::new(Solver::new());
}

/// Failure while verifying through the IR cache.
#[derive(Debug, Error)]
pub enum CachedVerifyError {
    /// Z3 invocation failed.
    #[error(transparent)]
    Solver(#[from] SolverError),
    /// Cache key construction or storage failed.
    #[error(transparent)]
    Cache(#[from] CacheError),
}

/// One endpoint verdict plus whether it was served from the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedEndpointVerdict {
    /// Verified endpoint verdict.
    pub verdict: EndpointVerdict,
    /// True when the verdict came from the cache without invoking Z3.
    pub cache_hit: bool,
}

/// Cached workspace verification result with hit/miss counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedReport {
    /// Verdicts in deterministic source order.
    pub verdicts: Vec<CachedEndpointVerdict>,
    /// Number of endpoints served from the cache.
    pub cache_hits: usize,
    /// Number of endpoints that invoked the solver.
    pub cache_misses: usize,
}

impl CachedReport {
    /// Collect the verdicts into a deterministic [`VerificationReport`].
    #[must_use]
    pub fn report(&self) -> VerificationReport {
        VerificationReport::new(
            self.verdicts
                .iter()
                .map(|entry| entry.verdict.clone())
                .collect(),
        )
    }
}

/// Verify every endpoint in `workspace` against `policy`.
///
/// Endpoints are checked in parallel, with one persistent Z3 worker per thread.
/// Verdicts are returned in deterministic source order.
pub fn verify_workspace(
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
) -> Result<VerificationReport, SolverError> {
    verify_workspace_with_options(workspace, policy, &VerifyOptions::default())
}

/// Verify every endpoint while reusing verdicts from `cache`.
pub fn verify_workspace_cached(
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    cache: &IrCache,
) -> Result<CachedReport, CachedVerifyError> {
    verify_workspace_cached_with_options(workspace, policy, &VerifyOptions::default(), cache)
}

/// Verify every endpoint using explicit solver options and an IR cache.
pub fn verify_workspace_cached_with_options(
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    options: &VerifyOptions,
    cache: &IrCache,
) -> Result<CachedReport, CachedVerifyError> {
    let mut verdicts: Vec<CachedEndpointVerdict> = workspace
        .endpoints
        .par_iter()
        .map(|endpoint| {
            verify_endpoint_cached_with_options(endpoint, workspace, policy, options, cache)
        })
        .collect::<Result<Vec<_>, CachedVerifyError>>()?;
    verdicts.sort_by(|left, right| {
        let left_verdict = &left.verdict;
        let right_verdict = &right.verdict;
        left_verdict
            .span
            .file
            .cmp(&right_verdict.span.file)
            .then(left_verdict.span.line.cmp(&right_verdict.span.line))
            .then(left_verdict.endpoint_id.cmp(&right_verdict.endpoint_id))
    });
    let cache_hits = verdicts.iter().filter(|entry| entry.cache_hit).count();
    Ok(CachedReport {
        cache_misses: verdicts.len() - cache_hits,
        verdicts,
        cache_hits,
    })
}

/// Verify every endpoint using explicit solver options.
pub fn verify_workspace_with_options(
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    options: &VerifyOptions,
) -> Result<VerificationReport, SolverError> {
    let verdicts: Result<Vec<EndpointVerdict>, SolverError> = workspace
        .endpoints
        .par_iter()
        .map(|endpoint| {
            let outcome = verify_endpoint_with_options(endpoint, workspace, policy, options)?;
            Ok(EndpointVerdict {
                endpoint_id: endpoint.id.clone(),
                span: endpoint.span.clone(),
                outcome,
            })
        })
        .collect();
    Ok(VerificationReport::new(verdicts?))
}

/// Verify one endpoint using the default solver timeout.
pub fn verify_endpoint(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
) -> Result<VerificationOutcome, SolverError> {
    verify_endpoint_with_options(endpoint, workspace, policy, &VerifyOptions::default())
}

/// Verify one endpoint while reusing a verdict from `cache` when possible.
pub fn verify_endpoint_cached(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    cache: &IrCache,
) -> Result<CachedEndpointVerdict, CachedVerifyError> {
    verify_endpoint_cached_with_options(
        endpoint,
        workspace,
        policy,
        &VerifyOptions::default(),
        cache,
    )
}

/// Verify one endpoint using explicit solver options and an IR cache.
///
/// A cache hit returns without compiling SMT-LIB2 or invoking Z3.
pub fn verify_endpoint_cached_with_options(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    options: &VerifyOptions,
    cache: &IrCache,
) -> Result<CachedEndpointVerdict, CachedVerifyError> {
    let key = endpoint_cache_key(endpoint, workspace, policy)?;
    if let Some(verdict) = cache.get(&key) {
        return Ok(CachedEndpointVerdict {
            verdict,
            cache_hit: true,
        });
    }
    let outcome = verify_endpoint_with_options(endpoint, workspace, policy, options)?;
    let verdict = EndpointVerdict {
        endpoint_id: endpoint.id.clone(),
        span: endpoint.span.clone(),
        outcome,
    };
    cache.insert(key, verdict.clone());
    Ok(CachedEndpointVerdict {
        verdict,
        cache_hit: false,
    })
}

/// Verify one endpoint using explicit solver options.
pub fn verify_endpoint_with_options(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    options: &VerifyOptions,
) -> Result<VerificationOutcome, SolverError> {
    SOLVER.with(|cell| {
        let mut solver = cell.borrow_mut();
        execute_endpoint(endpoint, workspace, policy, &mut solver, options.timeout_ms)
    })
}

pub(crate) fn execute_endpoint(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
    solver: &mut Solver,
    timeout_ms: u64,
) -> Result<VerificationOutcome, SolverError> {
    let compiled = compile_endpoint(endpoint, workspace, policy);
    let mut timed_out = false;
    let mut unknowns = Vec::new();
    let mut violations: Vec<Violation> = Vec::new();

    for check in &compiled.violation_checks {
        if let Some(rule_id) = check.rule_id.as_deref() {
            // Why: one rule can produce several checks for an endpoint (for
            // example two queries against the same table); a single
            // counter-example per rule keeps reports, SARIF fingerprints, and
            // baselines consistent.
            if violations
                .iter()
                .any(|violation| violation.rule_id.as_str() == rule_id)
            {
                continue;
            }
        }
        match run_query(solver, &check.query, MODEL_SYMBOLS, timeout_ms)? {
            QueryOutcome::Sat(model) => {
                let rule_id = check.rule_id.clone().ok_or_else(|| {
                    SolverError::Protocol("violation check is missing a rule id".to_owned())
                })?;
                let counter_example = translate_model(&model, policy)?;
                violations.push(Violation {
                    rule_id,
                    summary: check.summary.clone(),
                    counter_example,
                    smt_trace: check.query.render_smt2(&check.label, timeout_ms),
                });
            }
            QueryOutcome::Unsat => {}
            QueryOutcome::Unknown {
                reason,
                timed_out: check_timed_out,
            } => {
                if check_timed_out {
                    timed_out = true;
                } else {
                    unknowns.push(format!("{}: {reason}", check.label));
                }
            }
        }
    }

    if let Some((primary, additional)) = violations.split_first() {
        return Ok(VerificationOutcome::ProvenViolation {
            rule_id: primary.rule_id.clone(),
            summary: primary.summary.clone(),
            counter_example: primary.counter_example.clone(),
            smt_trace: primary.smt_trace.clone(),
            additional_violations: additional.to_vec(),
        });
    }

    if timed_out {
        return Ok(VerificationOutcome::Unmodeled {
            reason: "solver timeout".to_owned(),
        });
    }
    if !compiled.issues.is_empty() {
        return Ok(VerificationOutcome::Unmodeled {
            reason: compiled.issues.join("; "),
        });
    }
    if !unknowns.is_empty() {
        return Ok(VerificationOutcome::Unmodeled {
            reason: format!("solver returned unknown: {}", unknowns.join("; ")),
        });
    }

    for check in &compiled.vacuity_checks {
        match run_query(solver, &check.query, &[], timeout_ms)? {
            QueryOutcome::Sat(_) => {}
            QueryOutcome::Unsat => {
                return Ok(VerificationOutcome::Unmodeled {
                    reason: format!(
                        "vacuity check failed: CodeAllows is unsatisfiable for `{}`; refusing to report safe because the encoded path constraints are contradictory",
                        check.label
                    ),
                });
            }
            QueryOutcome::Unknown {
                reason,
                timed_out: check_timed_out,
            } => {
                if check_timed_out {
                    return Ok(VerificationOutcome::Unmodeled {
                        reason: "solver timeout".to_owned(),
                    });
                }
                return Ok(VerificationOutcome::Unmodeled {
                    reason: format!("vacuity check `{}` returned unknown: {reason}", check.label),
                });
            }
        }
    }

    Ok(VerificationOutcome::ProvenSafe)
}

fn run_query(
    solver: &mut Solver,
    query: &Query,
    model_symbols: &[&str],
    timeout_ms: u64,
) -> Result<QueryOutcome, SolverError> {
    solver.check(query, model_symbols, timeout_ms)
}
