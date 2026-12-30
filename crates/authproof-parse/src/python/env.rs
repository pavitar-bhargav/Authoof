//! Per-handler variable provenance and `SQLAlchemy` query-builder state.

use std::collections::HashMap;

use authproof_ir::{FieldRef, Predicate, QueryOp};

/// What a local Python variable represents for provenance tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VarKind {
    /// The authenticated user object supplied by an auth dependency.
    User,
    /// A parsed request body (Pydantic model instance).
    Body,
    /// A scalar route path parameter.
    PathParam(String),
    /// A scalar bound from a query string or other non-path source.
    Scalar(String),
    /// A field reference passed through a helper-call argument.
    Field(FieldRef),
    /// A database session, possibly using an RLS-bypassing role.
    DbSession { uses_service_role: bool },
    /// A dependency result we cannot classify.
    Other,
}

/// An in-progress `SQLAlchemy` query and the predicates collected so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuerySpec {
    pub table: String,
    pub op: QueryOp,
    pub filters: Vec<Predicate>,
    pub uses_service_role: bool,
    /// Additional tables joined or selected by this query.
    pub extra_tables: Vec<String>,
    pub dynamic: bool,
    /// Concrete explanation recorded when the builder could not be modeled.
    pub dynamic_note: Option<String>,
}

/// A `SQLAlchemy` `text(...)` argument captured for `session.execute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SqlText {
    pub sql: String,
    pub dynamic: bool,
}

/// A model constructor call captured for an eventual `db.add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModelInsert {
    pub table: String,
    pub assignments: Vec<Predicate>,
}

/// The table and filters behind an executed lookup result loaded into a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueryResult {
    pub table: String,
    pub filters: Vec<Predicate>,
    pub uses_service_role: bool,
}

/// Local variables visible to one handler or helper analysis pass.
#[derive(Debug, Clone, Default)]
pub(crate) struct LocalEnv {
    pub vars: HashMap<String, VarKind>,
    pub queries: HashMap<String, QuerySpec>,
    pub instances: HashMap<String, ModelInsert>,
    pub results: HashMap<String, QueryResult>,
    pub texts: HashMap<String, SqlText>,
}

impl LocalEnv {
    /// Drop any previous binding for `name` before a new assignment overwrites it.
    pub(crate) fn clear(&mut self, name: &str) {
        self.vars.remove(name);
        self.queries.remove(name);
        self.instances.remove(name);
        self.results.remove(name);
        self.texts.remove(name);
    }
}
