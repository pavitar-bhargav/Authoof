//! Endpoint and workspace verification on top of compiled SMT-LIB2 checks.

use std::cell::RefCell;

use authproof_ir::{
    EndpointIr, EndpointVerdict, PolicySpec, VerificationOutcome, VerificationReport, WorkspaceIr,
};
use rayon::prelude::*;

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

    for check in &compiled.violation_checks {
        match run_query(solver, &check.query, MODEL_SYMBOLS, timeout_ms)? {
            QueryOutcome::Sat(model) => {
                let rule_id = check.rule_id.ok_or_else(|| {
                    SolverError::Protocol("violation check is missing a rule id".to_owned())
                })?;
                let counter_example = translate_model(&model, policy)?;
                return Ok(VerificationOutcome::ProvenViolation {
                    rule_id: rule_id.to_owned(),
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
