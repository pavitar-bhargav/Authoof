//! Symbolic SMT-LIB2 state and expression lowering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use authproof_ir::{
    FieldRef, LiteralValue, PolicySpec, Predicate, SessionGucBinding, SessionGucValue, TableSchema,
    TenantTableRule, WorkspaceIr,
};

/// SMT-LIB2 sorts used by the symbolic model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sort {
    Bool,
    Int,
}

impl Sort {
    const fn as_smt(self) -> &'static str {
        match self {
            Self::Bool => "Bool",
            Self::Int => "Int",
        }
    }
}

/// The base symbolic constants representing request and database state.
pub(crate) const BASE_DECLARATIONS: &[(&str, Sort)] = &[
    ("user_authenticated", Sort::Bool),
    ("user_role", Sort::Int),
    ("user_org_id", Sort::Int),
    ("user_id", Sort::Int),
    ("resource_org_id", Sort::Int),
    ("resource_owner_id", Sort::Int),
    ("request_body_org_id", Sort::Int),
    ("db_bypasses_rls", Sort::Bool),
];

const BASE_POSITIVE_IDS: &[&str] = &[
    "user_org_id",
    "user_id",
    "resource_org_id",
    "resource_owner_id",
    "request_body_org_id",
];

const STRING_LITERAL_BASE: i64 = -1_000_000_000;
const BOOL_FALSE: i64 = -2_000_000_000;
const BOOL_TRUE: i64 = -2_000_000_001;
const NULL_LITERAL: i64 = -2_000_000_002;

/// Shared compilation context for one endpoint.
#[derive(Debug)]
pub(crate) struct SymbolicContext<'a> {
    pub(crate) policy: &'a PolicySpec,
    pub(crate) allow_other_role: bool,
    tenant_rules: BTreeMap<&'a str, &'a TenantTableRule>,
    table_schemas: BTreeMap<&'a str, &'a TableSchema>,
    session_gucs: BTreeMap<&'a str, &'a SessionGucValue>,
}

impl<'a> SymbolicContext<'a> {
    pub(crate) fn new(
        policy: &'a PolicySpec,
        workspace: &'a WorkspaceIr,
        allow_other_role: bool,
        session_gucs: &'a [SessionGucBinding],
    ) -> Self {
        let tenant_rules = policy
            .tenant_tables
            .iter()
            .map(|rule| (rule.table.as_str(), rule))
            .collect();
        let table_schemas = workspace
            .tables
            .iter()
            .map(|table| (table.name.as_str(), table))
            .collect();
        let session_gucs = session_gucs
            .iter()
            .map(|binding| (binding.name.as_str(), &binding.value))
            .collect();
        Self {
            policy,
            allow_other_role,
            tenant_rules,
            table_schemas,
            session_gucs,
        }
    }

    pub(crate) fn session_guc_value(&self, name: &str) -> Option<&'a SessionGucValue> {
        self.session_gucs
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    pub(crate) fn trusted_session_guc(&self, name: &str) -> bool {
        self.policy
            .trusted_session_gucs
            .iter()
            .any(|candidate| candidate.trim().eq_ignore_ascii_case(name.trim()))
    }

    pub(crate) fn session_guc_is_resolved(&self, name: &str) -> bool {
        self.session_guc_value(name).is_some() || self.trusted_session_guc(name)
    }

    pub(crate) fn tenant_rule(&self, table: &str) -> Option<&'a TenantTableRule> {
        self.tenant_rules.get(table).copied()
    }

    pub(crate) fn table_schema(&self, table: &str) -> Option<&'a TableSchema> {
        self.table_schemas.get(table).copied()
    }

    pub(crate) fn role_id(&self, role: &str) -> Option<i64> {
        self.policy
            .roles
            .iter()
            .position(|candidate| candidate == role)
            .and_then(|index| i64::try_from(index + 1).ok())
    }

    fn other_role_id(&self) -> i64 {
        i64::try_from(self.policy.roles.len() + 1).unwrap_or(i64::MAX)
    }

    fn role_inherits(&self, candidate: &str, target: &str) -> bool {
        let mut stack = vec![candidate.to_owned()];
        let mut seen = BTreeSet::new();
        while let Some(current) = stack.pop() {
            if !seen.insert(current.clone()) {
                continue;
            }
            if current == target {
                return true;
            }
            for entry in &self.policy.role_hierarchy {
                if entry.role == current {
                    stack.extend(entry.inherits.iter().cloned());
                }
            }
        }
        false
    }

    fn satisfying_ids(&self, roles: &[String]) -> BTreeSet<i64> {
        let mut ids = BTreeSet::new();
        for required in roles {
            if self.role_id(required).is_some() {
                for candidate in &self.policy.roles {
                    if self.role_inherits(candidate, required) {
                        if let Some(id) = self.role_id(candidate) {
                            ids.insert(id);
                        }
                    }
                }
            } else if self.allow_other_role {
                ids.insert(self.other_role_id());
            }
        }
        ids
    }

    fn role_id_disjunction(ids: &BTreeSet<i64>) -> String {
        let parts: Vec<String> = ids.iter().map(|id| format!("(= user_role {id})")).collect();
        disjoin(parts)
    }

    pub(crate) fn has_role_expr(&self, role: &str) -> String {
        let roles = [role.to_owned()];
        Self::role_id_disjunction(&self.satisfying_ids(&roles))
    }

    pub(crate) fn has_any_role_expr(&self, roles: &[String]) -> String {
        Self::role_id_disjunction(&self.satisfying_ids(roles))
    }

    fn role_domain_expr(&self) -> String {
        let max_role_id = i64::try_from(self.policy.roles.len()).unwrap_or(i64::MAX);
        let mut ids: BTreeSet<i64> = (0..=max_role_id).collect();
        if self.allow_other_role {
            ids.insert(self.other_role_id());
        }
        Self::role_id_disjunction(&ids)
    }
}

/// A complete SMT query ready to be rendered or sent to a persistent worker.
#[derive(Debug, Clone)]
pub(crate) struct Query {
    pub(crate) declarations: Vec<(String, Sort)>,
    pub(crate) base_assertions: Vec<String>,
    pub(crate) check_assertions: Vec<String>,
}

impl Query {
    /// Render the options, scoped declarations, and assertions sent before
    /// `(check-sat)`. The persistent worker appends `(check-sat)` itself so it
    /// can query models before issuing `(pop 1)`.
    pub(crate) fn render_setup(&self, timeout_ms: u64) -> String {
        let mut out = String::new();
        out.push_str("(set-option :produce-models true)\n");
        out.push_str("(set-option :print-success false)\n");
        let _ = writeln!(out, "(set-option :timeout {timeout_ms})");
        out.push_str("(push 1)\n");
        for (name, sort) in &self.declarations {
            let _ = writeln!(out, "(declare-const {name} {})", sort.as_smt());
        }
        out.push_str("; base symbolic state\n");
        for assertion in &self.base_assertions {
            let _ = writeln!(out, "(assert {assertion})");
        }
        if !self.check_assertions.is_empty() {
            out.push_str("; check-specific constraints\n");
            for assertion in &self.check_assertions {
                let _ = writeln!(out, "(assert {assertion})");
            }
        }
        out
    }

    pub(crate) fn render_smt2(&self, title: &str, timeout_ms: u64) -> String {
        let mut out = String::new();
        out.push_str("; authoof-smt check: ");
        out.push_str(title);
        out.push('\n');
        out.push_str(&self.render_setup(timeout_ms));
        out.push_str("(check-sat)\n");
        out.push_str("(pop 1)\n");
        out
    }
}

/// Builder that registers declarations and base constraints for one check.
#[derive(Debug, Clone)]
pub(crate) struct QueryBuilder<'a> {
    ctx: &'a SymbolicContext<'a>,
    db_bypasses_rls: bool,
    extra_declarations: BTreeMap<String, Sort>,
    extra_positive_ids: BTreeSet<String>,
    string_literals: BTreeMap<String, i64>,
    check_assertions: Vec<String>,
}

impl<'a> QueryBuilder<'a> {
    pub(crate) fn new(ctx: &'a SymbolicContext<'a>, db_bypasses_rls: bool) -> Self {
        Self {
            ctx,
            db_bypasses_rls,
            extra_declarations: BTreeMap::new(),
            extra_positive_ids: BTreeSet::new(),
            string_literals: BTreeMap::new(),
            check_assertions: Vec::new(),
        }
    }

    pub(crate) fn assert_expr(&mut self, expr: impl Into<String>) {
        let expr = expr.into();
        if expr != "true" {
            self.check_assertions.push(expr);
        }
    }

    fn declare_extra(&mut self, name: &str, positive_id: bool) {
        self.extra_declarations
            .entry(name.to_owned())
            .or_insert(Sort::Int);
        if positive_id {
            self.extra_positive_ids.insert(name.to_owned());
        }
    }

    fn string_literal(&mut self, value: &str) -> String {
        let literal = if let Some(existing) = self.string_literals.get(value) {
            *existing
        } else {
            let next = i64::try_from(self.string_literals.len())
                .unwrap_or(i64::MAX)
                .saturating_add(STRING_LITERAL_BASE);
            self.string_literals.insert(value.to_owned(), next);
            next
        };
        smt_int(literal)
    }

    pub(crate) fn literal_expr(&mut self, value: &LiteralValue) -> String {
        match value {
            LiteralValue::String(text) => self.string_literal(text),
            LiteralValue::Integer(number) => smt_int(*number),
            LiteralValue::Bool(true) => smt_int(BOOL_TRUE),
            LiteralValue::Bool(false) => smt_int(BOOL_FALSE),
            LiteralValue::Null => smt_int(NULL_LITERAL),
        }
    }

    pub(crate) fn field_expr(&mut self, field: &FieldRef) -> String {
        match field {
            FieldRef::UserField(field) => match field.as_str() {
                "org_id" => "user_org_id".to_owned(),
                "id" => "user_id".to_owned(),
                other => {
                    let name = format!("user_field_{}", sanitize(other));
                    self.declare_extra(&name, is_identifier(other));
                    name
                }
            },
            FieldRef::ResourceField { table, column } => {
                if let Some(rule) = self.ctx.tenant_rule(table) {
                    if rule.tenant_column == *column {
                        return "resource_org_id".to_owned();
                    }
                    if rule.owner_column.as_deref() == Some(column.as_str()) {
                        return "resource_owner_id".to_owned();
                    }
                    if column == "id" {
                        self.declare_extra("resource_id", true);
                        return "resource_id".to_owned();
                    }
                    // Why: on a tenant table, only the configured tenant/owner
                    // columns may map to the shared base symbols. Other columns
                    // such as a literal `org_id` are unrelated data and must not
                    // be mistaken for tenant predicates.
                    let sanitized = sanitize(column);
                    let generic = format!("resource_{sanitized}");
                    let name = if matches!(
                        generic.as_str(),
                        "resource_org_id" | "resource_owner_id" | "resource_id"
                    ) {
                        format!("resource_col_{sanitized}")
                    } else {
                        generic
                    };
                    self.declare_extra(&name, is_identifier(column));
                    return name;
                }
                match column.as_str() {
                    "org_id" => "resource_org_id".to_owned(),
                    "owner_id" => "resource_owner_id".to_owned(),
                    "id" => {
                        self.declare_extra("resource_id", true);
                        "resource_id".to_owned()
                    }
                    other => {
                        let name = format!("resource_{}", sanitize(other));
                        self.declare_extra(&name, is_identifier(other));
                        name
                    }
                }
            }
            FieldRef::PathParam(name) => {
                let symbol = format!("path_param_{}", sanitize(name));
                self.declare_extra(&symbol, is_identifier(name));
                symbol
            }
            FieldRef::RequestBodyField(field) => match field.as_str() {
                "org_id" => "request_body_org_id".to_owned(),
                other => {
                    let symbol = format!("request_body_{}", sanitize(other));
                    self.declare_extra(&symbol, is_identifier(other));
                    symbol
                }
            },
            FieldRef::Guc(name) => match self.ctx.session_guc_value(name) {
                Some(SessionGucValue::UserField(field)) => {
                    self.field_expr(&FieldRef::UserField(field.clone()))
                }
                Some(SessionGucValue::RequestBodyField(field)) => {
                    self.field_expr(&FieldRef::RequestBodyField(field.clone()))
                }
                Some(SessionGucValue::PathParam(name)) => {
                    self.field_expr(&FieldRef::PathParam(name.clone()))
                }
                None if self.ctx.trusted_session_guc(name) => {
                    self.field_expr(&FieldRef::UserField("org_id".to_owned()))
                }
                Some(SessionGucValue::Untrusted) | None => self.guc_symbol(name),
            },
            FieldRef::Literal(value) => self.literal_expr(value),
        }
    }

    fn guc_symbol(&mut self, name: &str) -> String {
        let symbol = format!("guc_{}", sanitize(&name.to_ascii_lowercase()));
        self.declare_extra(&symbol, true);
        symbol
    }

    pub(crate) fn finish(self) -> Query {
        let mut declarations: Vec<(String, Sort)> = BASE_DECLARATIONS
            .iter()
            .map(|(name, sort)| ((*name).to_owned(), *sort))
            .collect();
        declarations.extend(self.extra_declarations);

        let mut base_assertions = Vec::new();
        for name in BASE_POSITIVE_IDS {
            base_assertions.push(format!("(>= {name} 1)"));
        }
        for name in &self.extra_positive_ids {
            base_assertions.push(format!("(>= {name} 1)"));
        }
        base_assertions.push(self.ctx.role_domain_expr());
        base_assertions.push("(= user_authenticated (not (= user_role 0)))".to_owned());
        base_assertions.push(format!(
            "(= db_bypasses_rls {})",
            if self.db_bypasses_rls {
                "true"
            } else {
                "false"
            }
        ));

        Query {
            declarations,
            base_assertions,
            check_assertions: self.check_assertions,
        }
    }
}

/// Lower a boolean IR predicate into an SMT-LIB2 expression.
///
/// Opaque predicates return their original text so callers can report a precise
/// unmodeled reason instead of approximating.
pub(crate) fn lower_predicate(
    builder: &mut QueryBuilder<'_>,
    predicate: &Predicate,
) -> Result<String, String> {
    match predicate {
        Predicate::Eq(left, right) => Ok(format!(
            "(= {} {})",
            builder.field_expr(left),
            builder.field_expr(right)
        )),
        Predicate::Neq(left, right) => Ok(format!(
            "(not (= {} {}))",
            builder.field_expr(left),
            builder.field_expr(right)
        )),
        Predicate::In(field, values) => {
            let field = builder.field_expr(field);
            let parts: Vec<String> = values
                .iter()
                .map(|value| format!("(= {field} {})", builder.literal_expr(value)))
                .collect();
            Ok(disjoin(parts))
        }
        Predicate::And(predicates) => {
            let parts: Result<Vec<String>, String> = predicates
                .iter()
                .map(|predicate| lower_predicate(builder, predicate))
                .collect();
            Ok(conjoin(parts?))
        }
        Predicate::Or(predicates) => {
            let parts: Result<Vec<String>, String> = predicates
                .iter()
                .map(|predicate| lower_predicate(builder, predicate))
                .collect();
            Ok(disjoin(parts?))
        }
        Predicate::Not(inner) => {
            let inner = lower_predicate(builder, inner)?;
            Ok(format!("(not {inner})"))
        }
        Predicate::Const(value) => Ok(value.to_string()),
        Predicate::Opaque(expr) => Err(expr.clone()),
    }
}

pub(crate) fn conjoin(parts: impl IntoIterator<Item = String>) -> String {
    let expressions: Vec<String> = parts.into_iter().collect();
    if expressions.iter().any(|part| part == "false") {
        return "false".to_owned();
    }
    let mut expressions: Vec<String> = expressions
        .into_iter()
        .filter(|part| part != "true")
        .collect();
    match expressions.len() {
        0 => "true".to_owned(),
        1 => expressions.remove(0),
        _ => format!("(and {})", expressions.join(" ")),
    }
}

pub(crate) fn disjoin(parts: impl IntoIterator<Item = String>) -> String {
    let expressions: Vec<String> = parts.into_iter().collect();
    if expressions.iter().any(|part| part == "true") {
        return "true".to_owned();
    }
    let mut expressions: Vec<String> = expressions
        .into_iter()
        .filter(|part| part != "false")
        .collect();
    match expressions.len() {
        0 => "false".to_owned(),
        1 => expressions.remove(0),
        _ => format!("(or {})", expressions.join(" ")),
    }
}

fn smt_int(value: i64) -> String {
    if value < 0 {
        format!("(- {})", value.unsigned_abs())
    } else {
        value.to_string()
    }
}

fn is_identifier(field: &str) -> bool {
    field == "id" || field.ends_with("_id")
}

fn sanitize(name: &str) -> String {
    let mut sanitized = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' {
            sanitized.push(char::from(byte));
        } else {
            // Why: `$` is a valid SMT-LIB simple-symbol character but not a
            // Python/SQL identifier character, so escaping every non-identifier
            // byte as `$xx` is injective without changing ordinary names.
            let _ = write!(sanitized, "${byte:02x}");
        }
    }
    if sanitized.is_empty() {
        sanitized.push('_');
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::sanitize;

    #[test]
    fn sanitize_is_injective_for_escaped_names() {
        assert_eq!(sanitize("org_id"), "org_id");
        assert_eq!(sanitize("a-b"), "a$2db");
        assert_eq!(sanitize("a$2db"), "a$242db");
        assert_eq!(sanitize("app.tenant_id"), "app$2etenant_id");
        assert_ne!(sanitize("a-b"), sanitize("a_2db"));
    }
}
