//! Language-agnostic authorization IR, policy schema, spans, and verdict types.
//!
//! This crate sits at the bottom of the dependency graph and depends on no other
//! `authproof` crate.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod model;
pub mod policy;
pub mod span;
pub mod verdict;

pub use model::{
    AuthGuard, DataAccess, EndpointIr, FieldRef, HttpMethod, LiteralValue, Predicate, QueryOp,
    RlsPolicy, SessionGucBinding, SessionGucValue, TableSchema, WorkspaceIr,
};
pub use policy::{
    CustomGuardRule, InvariantRule, PolicyError, PolicySpec, PolicyValidationError, RoleHierarchy,
    RouteRule, SUPPORTED_POLICY_VERSION, TenantTableRule,
};
pub use span::SourceSpan;
pub use verdict::{
    CounterExample, EndpointVerdict, VerificationOutcome, VerificationReport, Violation,
};
