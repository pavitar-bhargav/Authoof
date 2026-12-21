//! SMT-LIB2 compiler, persistent Z3 worker pool, vacuity checker, and
//! counter-example extractor for `authproof-ir`.
//!
//! Solver code consumes the IR and never parses application source.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod cache;
mod compiler;
mod expr;
mod model;
mod response;
mod rls;
mod rules;
mod solver;
mod verify;

pub use cache::{CACHE_FILE_NAME, CacheError, IrCache, endpoint_cache_key, is_cacheable};
pub use compiler::{CompiledScript, compile_endpoint_scripts};
pub use solver::SolverError;
pub use verify::{
    CachedEndpointVerdict, CachedReport, CachedVerifyError, DEFAULT_SOLVER_TIMEOUT_MS,
    VerifyOptions, verify_endpoint, verify_endpoint_cached, verify_endpoint_cached_with_options,
    verify_endpoint_with_options, verify_workspace, verify_workspace_cached,
    verify_workspace_cached_with_options, verify_workspace_with_options,
};
