//! Persistent Z3 worker process and response handling.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::expr::Query;
use crate::response::{self, CheckStatus, ModelValue, SExpr};

/// Wall-clock grace added on top of Z3's internal timeout before the worker is
/// presumed wedged and killed.
const WALL_CLOCK_GRACE_MS: u64 = 500;

/// Errors raised while creating or speaking to the Z3 process.
#[derive(Debug, Error)]
pub enum SolverError {
    #[error(
        "Z3 was not found on PATH. Install it with `brew install z3` (macOS) or \
         `apt-get install z3` (Debian/Ubuntu), or download a release from \
         https://github.com/Z3Prover/z3/releases and ensure `z3` is on your PATH."
    )]
    Z3NotFound,
    #[error("failed to spawn Z3 (`{program}`): {source}")]
    Spawn {
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to start Z3 worker I/O: {0}")]
    Io(#[from] io::Error),
    #[error("Z3 protocol error: {0}")]
    Protocol(String),
}

/// The result of one `(check-sat)` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QueryOutcome {
    Sat(BTreeMap<String, ModelValue>),
    Unsat,
    Unknown { reason: String, timed_out: bool },
}

/// A lazily spawned persistent Z3 process.
pub(crate) struct Solver {
    program: String,
    worker: Option<Worker>,
}

impl Solver {
    pub(crate) fn new() -> Self {
        Self {
            program: "z3".to_owned(),
            worker: None,
        }
    }

    #[cfg(test)]
    fn with_program(program: &str) -> Self {
        Self {
            program: program.to_owned(),
            worker: None,
        }
    }

    /// Run one query, reusing the worker and restarting it once if it crashes.
    ///
    /// `model_symbols` are requested with `(get-value ...)` when the answer is
    /// `sat`.
    pub(crate) fn check(
        &mut self,
        query: &Query,
        model_symbols: &[&str],
        timeout_ms: u64,
    ) -> Result<QueryOutcome, SolverError> {
        let mut script = query.render_setup(timeout_ms);
        script.push_str("(check-sat)\n");
        let wall_clock_budget =
            Duration::from_millis(timeout_ms.saturating_add(WALL_CLOCK_GRACE_MS));
        let mut last_crash = String::new();

        for _ in 0..2 {
            self.ensure_worker()?;
            let deadline = Instant::now() + wall_clock_budget;
            let Some(worker) = self.worker.as_mut() else {
                return Err(SolverError::Protocol(
                    "Z3 worker was not initialized".to_owned(),
                ));
            };
            match run_on_worker(worker, &script, model_symbols, deadline) {
                Ok(outcome) => {
                    if matches!(
                        &outcome,
                        QueryOutcome::Unknown {
                            timed_out: true,
                            ..
                        }
                    ) {
                        // Why: a timed-out Z3 context can leave canceled scopes
                        // behind; replace the worker before the next query.
                        self.invalidate();
                    }
                    return Ok(outcome);
                }
                Err(WorkerFailure::Timeout) => {
                    self.invalidate();
                    return Ok(QueryOutcome::Unknown {
                        reason: "solver timeout".to_owned(),
                        timed_out: true,
                    });
                }
                Err(WorkerFailure::Protocol(message)) => {
                    self.invalidate();
                    return Err(SolverError::Protocol(message));
                }
                Err(WorkerFailure::Crashed(detail)) => {
                    self.invalidate();
                    last_crash = detail;
                }
            }
        }
        Ok(QueryOutcome::Unknown {
            reason: format!("solver worker crashed: {last_crash}"),
            timed_out: false,
        })
    }

    fn ensure_worker(&mut self) -> Result<(), SolverError> {
        if self.worker.is_none() {
            self.worker = Some(Worker::spawn(&self.program)?);
        }
        Ok(())
    }

    fn invalidate(&mut self) {
        self.worker = None;
    }
}

impl Default for Solver {
    fn default() -> Self {
        Self::new()
    }
}

enum WorkerFailure {
    Timeout,
    Crashed(String),
    Protocol(String),
}

fn run_on_worker(
    worker: &mut Worker,
    script: &str,
    model_symbols: &[&str],
    deadline: Instant,
) -> Result<QueryOutcome, WorkerFailure> {
    worker.send(script)?;
    let status_expr = worker.read_expr(deadline)?;
    let status = response::parse_check_status(&status_expr).map_err(WorkerFailure::Protocol)?;
    match status {
        CheckStatus::Sat => {
            let model = if model_symbols.is_empty() {
                BTreeMap::new()
            } else {
                let command = format!("(get-value ({}))\n", model_symbols.join(" "));
                worker.send(&command)?;
                let model_expr = worker.read_expr(deadline)?;
                response::parse_model(&model_expr).map_err(WorkerFailure::Protocol)?
            };
            worker.send("(pop 1)\n")?;
            Ok(QueryOutcome::Sat(model))
        }
        CheckStatus::Unsat => {
            worker.send("(pop 1)\n")?;
            Ok(QueryOutcome::Unsat)
        }
        CheckStatus::Unknown => {
            worker.send("(get-info :reason-unknown)\n")?;
            let reason_expr = worker.read_expr(deadline)?;
            let reason = parse_unknown_reason(&reason_expr).unwrap_or_else(|| "unknown".to_owned());
            let normalized = reason.to_ascii_lowercase();
            // Why: newer Z3 versions report a `:timeout` cancellation as
            // "canceled" rather than "timeout".
            let timed_out = normalized.contains("timeout") || normalized == "canceled";
            worker.send("(pop 1)\n")?;
            Ok(QueryOutcome::Unknown { reason, timed_out })
        }
    }
}

fn parse_unknown_reason(expr: &SExpr) -> Option<String> {
    let SExpr::List(items) = expr else {
        return None;
    };
    if response::is_error_list(items) {
        return None;
    }
    let [SExpr::Atom(key), value] = items.as_slice() else {
        return None;
    };
    if key != ":reason-unknown" {
        return None;
    }
    match value {
        SExpr::StringLit(text) | SExpr::Atom(text) => Some(text.clone()),
        SExpr::List(_) => None,
    }
}

struct Worker {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<Result<String, io::Error>>,
    buffer: String,
}

impl Worker {
    fn spawn(program: &str) -> Result<Self, SolverError> {
        let mut child = Command::new(program)
            .args(["-in", "-smt2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| {
                if source.kind() == io::ErrorKind::NotFound {
                    SolverError::Z3NotFound
                } else {
                    SolverError::Spawn {
                        program: program.to_owned(),
                        source,
                    }
                }
            })?;

        let Some(stdin) = child.stdin.take() else {
            terminate(&mut child);
            return Err(SolverError::Protocol(
                "Z3 stdin pipe was unavailable".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            terminate(&mut child);
            return Err(SolverError::Protocol(
                "Z3 stdout pipe was unavailable".to_owned(),
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            terminate(&mut child);
            return Err(SolverError::Protocol(
                "Z3 stderr pipe was unavailable".to_owned(),
            ));
        };

        let (tx, lines) = mpsc::channel();
        if let Err(source) = thread::Builder::new()
            .name("authproof-z3-stdout".to_owned())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if tx.send(Ok(line)).is_err() {
                                break;
                            }
                        }
                        Err(error) => {
                            let _ = tx.send(Err(error));
                            break;
                        }
                    }
                }
            })
        {
            terminate(&mut child);
            return Err(SolverError::Io(source));
        }

        let _ = thread::Builder::new()
            .name("authproof-z3-stderr".to_owned())
            .spawn(move || {
                let mut reader = BufReader::new(stderr);
                let _ = io::copy(&mut reader, &mut io::sink());
            });

        Ok(Self {
            child,
            stdin,
            lines,
            buffer: String::new(),
        })
    }

    fn send(&mut self, text: &str) -> Result<(), WorkerFailure> {
        self.stdin
            .write_all(text.as_bytes())
            .and_then(|()| self.stdin.flush())
            .map_err(|error| WorkerFailure::Crashed(format!("write failed: {error}")))
    }

    fn read_expr(&mut self, deadline: Instant) -> Result<SExpr, WorkerFailure> {
        loop {
            match response::parse_prefix(&self.buffer) {
                Ok(Some((expr, consumed))) => {
                    self.buffer.drain(..consumed);
                    return Ok(expr);
                }
                Ok(None) => {}
                Err(error) => return Err(WorkerFailure::Protocol(error)),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WorkerFailure::Timeout);
            }
            let remaining = deadline.saturating_duration_since(now);
            match self.lines.recv_timeout(remaining) {
                Ok(Ok(line)) => self.buffer.push_str(&line),
                Ok(Err(error)) => {
                    return Err(WorkerFailure::Crashed(format!(
                        "stdout read failed: {error}"
                    )));
                }
                Err(RecvTimeoutError::Timeout) => return Err(WorkerFailure::Timeout),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(WorkerFailure::Crashed(
                        "Z3 process exited unexpectedly".to_owned(),
                    ));
                }
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        terminate(&mut self.child);
    }
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::{QueryOutcome, Solver, SolverError};
    use crate::expr::{Query, Sort};
    use crate::response::ModelValue;

    fn int_query(check_assertions: &[&str]) -> Query {
        Query {
            declarations: vec![("x".to_owned(), Sort::Int)],
            base_assertions: vec![],
            check_assertions: check_assertions
                .iter()
                .map(|assertion| (*assertion).to_owned())
                .collect(),
        }
    }

    #[test]
    fn missing_z3_reports_install_instructions() {
        let mut solver = Solver::with_program("authproof-missing-z3-binary");
        let error = solver
            .check(&int_query(&[]), &["x"], 50)
            .expect_err("missing binary must error");
        assert!(matches!(error, SolverError::Z3NotFound));
        let message = error.to_string();
        assert!(message.contains("brew install z3"));
        assert!(message.contains("apt-get install z3"));
        assert!(message.contains("github.com/Z3Prover/z3/releases"));
        assert!(message.contains("PATH"));
    }

    #[test]
    fn reuses_worker_for_sat_and_unsat() {
        let mut solver = Solver::new();
        let sat = solver
            .check(&int_query(&["(> x 5)"]), &["x"], 2_000)
            .unwrap();
        let QueryOutcome::Sat(model) = sat else {
            panic!("expected sat, got {sat:?}");
        };
        assert_eq!(
            model.get("x"),
            Some(&ModelValue::Int(6)),
            "Z3 should pick the smallest positive value"
        );

        let unsat = solver
            .check(&int_query(&["(< x 1)", "(> x 0)"]), &["x"], 2_000)
            .unwrap();
        assert_eq!(unsat, QueryOutcome::Unsat);

        let next = solver
            .check(&int_query(&["(= x 3)"]), &["x"], 2_000)
            .unwrap();
        assert!(matches!(next, QueryOutcome::Sat(_)));
    }

    #[test]
    fn extracts_negative_integers_from_models() {
        let mut solver = Solver::new();
        let outcome = solver
            .check(&int_query(&["(= x (- 5))"]), &["x"], 2_000)
            .unwrap();
        let QueryOutcome::Sat(model) = outcome else {
            panic!("expected sat, got {outcome:?}");
        };
        assert_eq!(model.get("x"), Some(&ModelValue::Int(-5)));
    }

    /// Encode the Pigeonhole Principle `PHP(pigeons, holes)` using only `Bool`
    /// variables and propositional clauses.
    ///
    /// Why: the SAT solver is complete on pure `Bool`, so it can never bail out
    /// with `(incomplete (theory arithmetic))`; it must either decide the
    /// formula or obey `:timeout`. That makes the timeout test deterministic
    /// across Z3 builds and operating systems.
    fn pigeonhole_query(pigeons: usize, holes: usize) -> Query {
        let var = |pigeon: usize, hole: usize| format!("p{pigeon}_h{hole}");
        let mut declarations = Vec::with_capacity(pigeons * holes);
        for pigeon in 0..pigeons {
            for hole in 0..holes {
                declarations.push((var(pigeon, hole), Sort::Bool));
            }
        }
        let at_most_one = holes * pigeons * pigeons.saturating_sub(1) / 2;
        let mut check_assertions = Vec::with_capacity(pigeons + at_most_one);
        for pigeon in 0..pigeons {
            let literals: Vec<String> = (0..holes).map(|hole| var(pigeon, hole)).collect();
            check_assertions.push(format!("(or {})", literals.join(" ")));
        }
        for hole in 0..holes {
            for first in 0..pigeons {
                for second in (first + 1)..pigeons {
                    check_assertions.push(format!(
                        "(not (and {} {}))",
                        var(first, hole),
                        var(second, hole)
                    ));
                }
            }
        }
        Query {
            declarations,
            base_assertions: Vec::new(),
            check_assertions,
        }
    }

    #[test]
    fn solver_timeout_returns_unknown_timed_out() {
        let mut solver = Solver::new();
        let query = pigeonhole_query(12, 11);
        let outcome = solver.check(&query, &[], 1).unwrap();
        match outcome {
            QueryOutcome::Unknown { timed_out, reason } => {
                assert!(timed_out, "expected timeout reason, got {reason}");
            }
            other => panic!("expected unknown timeout, got {other:?}"),
        }
    }

    #[test]
    fn recovers_after_worker_is_killed() {
        let mut solver = Solver::new();
        let first = solver
            .check(&int_query(&["(= x 1)"]), &["x"], 2_000)
            .unwrap();
        assert!(matches!(first, QueryOutcome::Sat(_)));

        let worker = solver.worker.as_mut().expect("worker was spawned");
        worker.child.kill().expect("kill test worker");
        worker.child.wait().expect("reap test worker");

        let recovered = solver
            .check(&int_query(&["(= x 2)"]), &["x"], 2_000)
            .unwrap();
        let QueryOutcome::Sat(model) = recovered else {
            panic!("expected recovered sat, got {recovered:?}");
        };
        assert_eq!(model.get("x"), Some(&ModelValue::Int(2)));
    }
}
