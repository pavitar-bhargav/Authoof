//! Language-agnostic authorization IR lowered from application source and schema.

use serde::{Deserialize, Serialize};

use crate::span::SourceSpan;

/// An HTTP method an endpoint accepts; `Any` matches every method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Trace,
    Any,
}

/// An authentication or authorization guard attached to an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthGuard {
    /// The request must carry a valid authenticated user.
    RequiresAuth,
    /// The authenticated user must hold every listed role.
    RequiresRole(Vec<String>),
    /// The authenticated user must hold at least one listed role.
    RequiresAnyRole(Vec<String>),
    /// A project-specific guard that must be modeled explicitly by the analyzer.
    CustomGuard(String),
    /// The endpoint is intentionally reachable without authentication.
    Public,
}

/// A value that resolves to a scalar at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiteralValue {
    String(String),
    Integer(i64),
    Bool(bool),
    Null,
}

/// A reference to a value in a predicate, such as a column or request field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRef {
    /// A claim or attribute of the authenticated user, such as `org_id`.
    UserField(String),
    /// A column on a database table.
    ResourceField { table: String, column: String },
    /// A path parameter extracted from the route.
    PathParam(String),
    /// A field read from the parsed request body.
    RequestBodyField(String),
    /// A PostgreSQL session setting read through `current_setting(...)`.
    Guc(String),
    /// A constant embedded in the filter expression.
    Literal(LiteralValue),
}

/// A boolean condition over runtime values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Predicate {
    Eq(FieldRef, FieldRef),
    Neq(FieldRef, FieldRef),
    In(FieldRef, Vec<LiteralValue>),
    And(Vec<Predicate>),
    Or(Vec<Predicate>),
    Not(Box<Predicate>),
    /// A constant boolean condition.
    Const(bool),
    /// An expression that could not be modeled without unsafe assumptions.
    Opaque(String),
}

/// The kind of database operation an access performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryOp {
    Select,
    Insert,
    Update,
    Delete,
    /// A row-level security policy that applies to every command.
    All,
}

/// A single database access performed while serving an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataAccess {
    /// The table or view being accessed.
    pub table: String,
    /// The operation performed against the table.
    pub op: QueryOp,
    /// Row filters applied to the operation.
    pub filters: Vec<Predicate>,
    /// Whether the connection uses a role that bypasses row-level security.
    pub uses_service_role: bool,
    /// Whether the statement is assembled dynamically and cannot be inspected statically.
    pub is_raw_dynamic_sql: bool,
    /// Source location of the access.
    pub span: SourceSpan,
}

/// Where a handler assigns a PostgreSQL session GUC used by RLS policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionGucValue {
    /// The GUC is assigned from an attribute of the authenticated user.
    UserField(String),
    /// The GUC is assigned from a parsed request body field.
    RequestBodyField(String),
    /// The GUC is assigned from a route path parameter.
    PathParam(String),
    /// The GUC is assigned from request-controlled or otherwise untrusted data.
    Untrusted,
}

/// A session GUC assigned by a route handler before issuing queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGucBinding {
    /// Setting name as referenced by `current_setting`, for example `app.org_id`.
    pub name: String,
    /// Provenance of the value assigned to the setting.
    pub value: SessionGucValue,
}

/// A route handler and the authorization facts observed in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointIr {
    /// Stable endpoint identifier, conventionally `"<METHOD> <path>"`.
    pub id: String,
    pub method: HttpMethod,
    pub path: String,
    pub handler_name: String,
    pub guards: Vec<AuthGuard>,
    pub accesses: Vec<DataAccess>,
    pub span: SourceSpan,
    /// Constructs in the handler that could not be modeled soundly.
    pub unmodeled_notes: Vec<String>,
    /// Session GUCs assigned by the handler before issuing queries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_gucs: Vec<SessionGucBinding>,
    /// SQL functions referenced by the handler's raw SQL or query expressions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_functions: Vec<String>,
}

/// A PostgreSQL row-level security policy attached to a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlsPolicy {
    pub name: String,
    pub table: String,
    pub command: QueryOp,
    pub using_expr: Option<Predicate>,
    pub with_check_expr: Option<Predicate>,
    pub is_permissive: bool,
    /// Roles the policy applies to; empty means `PUBLIC` (all roles).
    #[serde(default)]
    pub roles: Vec<String>,
    pub span: SourceSpan,
}

/// A database table and its row-level security configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<String>,
    pub rls_enabled: bool,
    pub rls_forced: bool,
    pub policies: Vec<RlsPolicy>,
    pub span: SourceSpan,
}

/// The complete IR extracted from one application workspace.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkspaceIr {
    pub endpoints: Vec<EndpointIr>,
    pub tables: Vec<TableSchema>,
    pub security_definer_functions: Vec<String>,
}
