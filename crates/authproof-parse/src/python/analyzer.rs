//! Statement walker, handler parameter binding, and one-hop helper resolution.

use std::collections::{BTreeSet, HashMap, HashSet};

use authproof_ir::{AuthGuard, DataAccess, Predicate, QueryOp, SessionGucBinding, SessionGucValue};
use tree_sitter::Node;

use super::ast;
use super::context::{self, ModuleCtx};
use super::env::{LocalEnv, ModelInsert, QueryResult, QuerySpec, SqlText, VarKind};
use super::guards;
use super::params;
use super::project::{AliasInfo, AliasRole, FunctionExport};
use super::service;

/// Accesses and unmodeled constructs discovered in one Route handler.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct HandlerAnalysis {
    pub accesses: Vec<DataAccess>,
    pub notes: Vec<String>,
    pub session_gucs: Vec<SessionGucBinding>,
    pub referenced_functions: Vec<String>,
}

/// A value produced while evaluating one Python expression.
#[derive(Debug, Clone)]
pub(crate) enum Value {
    Session { uses_service_role: bool },
    Query(QuerySpec),
    Result(QueryResult),
    Instance(ModelInsert),
    Var(VarKind),
    SqlText(SqlText),
    Other,
}

/// Expression and statement analyzer bound to a single module.
pub(crate) struct Analyzer<'ctx, 'tree, 'state> {
    pub(super) ctx: &'ctx ModuleCtx<'tree>,
    pub(super) state: &'state mut HandlerAnalysis,
}

impl<'ctx, 'tree, 'state> Analyzer<'ctx, 'tree, 'state> {
    fn new(ctx: &'ctx ModuleCtx<'tree>, state: &'state mut HandlerAnalysis) -> Self {
        Self { ctx, state }
    }

    /// Analyze a route handler body and return every observed data access.
    pub(crate) fn analyze_handler(
        function: Node<'tree>,
        env: &mut LocalEnv,
        ctx: &'ctx ModuleCtx<'tree>,
    ) -> HandlerAnalysis {
        let mut state = HandlerAnalysis::default();
        {
            let mut analyzer = Analyzer::new(ctx, &mut state);
            if let Some(body) = function.child_by_field_name("body") {
                analyzer.walk_body(body, env, 0);
                collect_function_references(body, ctx.source, &mut analyzer);
            }
        }
        state.referenced_functions.sort();
        state.referenced_functions.dedup();
        state
    }

    pub(super) fn push_note(&mut self, note: String) {
        if !self.state.notes.contains(&note) {
            self.state.notes.push(note);
        }
    }

    pub(super) fn note_at(&self, node: Node<'_>, message: &str) -> String {
        let line = node.start_position().row + 1;
        format!(
            "line {line}: {message}: {}",
            compact_snippet(node, self.ctx.source)
        )
    }

    pub(super) fn dynamic_builder_note(&self, node: Node<'_>) -> String {
        self.note_at(node, "dynamic query builder cannot be modeled statically")
    }

    pub(super) fn push_session_guc(&mut self, binding: SessionGucBinding) {
        if let Some(existing) = self
            .state
            .session_gucs
            .iter_mut()
            .find(|entry| entry.name == binding.name)
        {
            if existing.value != binding.value {
                existing.value = SessionGucValue::Untrusted;
            }
            return;
        }
        self.state.session_gucs.push(binding);
    }

    pub(super) fn push_referenced_function(&mut self, name: &str) {
        let short = name
            .trim()
            .trim_matches('"')
            .rsplit('.')
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .to_ascii_lowercase();
        if !short.is_empty() && !self.state.referenced_functions.contains(&short) {
            self.state.referenced_functions.push(short);
        }
    }

    pub(super) fn emit_access(
        &mut self,
        table: String,
        op: QueryOp,
        filters: Vec<Predicate>,
        uses_service_role: bool,
        is_raw_dynamic_sql: bool,
        node: Node<'_>,
    ) {
        self.state.accesses.push(DataAccess {
            table,
            op,
            filters,
            uses_service_role,
            is_raw_dynamic_sql,
            span: ast::span(node, &self.ctx.file),
        });
    }

    pub(super) fn emit_query(&mut self, query: QuerySpec, session_service: bool, node: Node<'_>) {
        let uses_service_role = query.uses_service_role || session_service;
        if query.dynamic {
            let message = query
                .dynamic_note
                .clone()
                .unwrap_or_else(|| self.dynamic_builder_note(node));
            self.push_note(message);
        }
        let primary_table = query.table.clone();
        let extra_tables = query.extra_tables.clone();
        self.emit_access(
            query.table,
            query.op,
            query.filters,
            uses_service_role,
            query.dynamic,
            node,
        );
        for table in extra_tables {
            if table == primary_table {
                continue;
            }
            self.emit_access(
                table,
                query.op,
                Vec::new(),
                uses_service_role,
                query.dynamic,
                node,
            );
        }
    }

    fn walk_body(
        &mut self,
        container: Node<'tree>,
        env: &mut LocalEnv,
        depth: usize,
    ) -> Option<Value> {
        let mut cursor = container.walk();
        let children: Vec<Node<'tree>> = container.named_children(&mut cursor).collect();
        let mut returned = None;
        for child in children {
            if let Some(value) = self.walk_statement(child, env, depth)
                && returned.is_none()
            {
                returned = Some(value);
            }
        }
        returned
    }

    fn walk_statement(
        &mut self,
        node: Node<'tree>,
        env: &mut LocalEnv,
        depth: usize,
    ) -> Option<Value> {
        match node.kind() {
            "block" => self.walk_body(node, env, depth),
            "expression_statement" => {
                let mut cursor = node.walk();
                let expressions: Vec<Node<'tree>> = node.named_children(&mut cursor).collect();
                for expression in expressions {
                    match expression.kind() {
                        "assignment" => self.walk_assignment(expression, env, depth),
                        "augmented_assignment" => {
                            self.walk_augmented_assignment(expression, env, depth);
                        }
                        _ => {
                            self.eval_expr(expression, env, depth);
                        }
                    }
                }
                None
            }
            "return_statement" => {
                let expression = ast::first_named_child(node)?;
                Some(self.eval_expr(expression, env, depth))
            }
            "assignment" => {
                self.walk_assignment(node, env, depth);
                None
            }
            "augmented_assignment" => {
                self.walk_augmented_assignment(node, env, depth);
                None
            }
            "if_statement" => self.walk_if(node, env, depth),
            "elif_clause" | "else_clause" | "except_clause" | "finally_clause" | "case_clause" => {
                self.walk_clause(node, env, depth)
            }
            "try_statement" => self.walk_try(node, env, depth),
            "with_statement" => self.walk_with(node, env, depth),
            "for_statement" => self.walk_for(node, env, depth),
            "while_statement" | "match_statement" => node
                .child_by_field_name("body")
                .and_then(|body| self.walk_statement(body, env, depth)),
            _ => None,
        }
    }

    fn walk_if(&mut self, node: Node<'tree>, env: &mut LocalEnv, depth: usize) -> Option<Value> {
        if let Some(condition) = node.child_by_field_name("condition") {
            self.eval_expr(condition, env, depth);
        }
        let base = env.clone();
        let mut branches = Vec::new();
        let mut returned = None;
        if let Some(consequence) = node.child_by_field_name("consequence") {
            let mut branch = base.clone();
            let value = self.walk_statement(consequence, &mut branch, depth);
            if returned.is_none() && value.is_some() {
                returned = value;
            }
            branches.push(branch);
        }
        let mut has_else = false;
        for alternative in Self::children_of(node, &["elif_clause", "else_clause"]) {
            if alternative.kind() == "else_clause" {
                has_else = true;
            }
            let mut branch = base.clone();
            if alternative.kind() == "elif_clause"
                && let Some(condition) = alternative.child_by_field_name("condition")
            {
                self.eval_expr(condition, &branch, depth);
            }
            let value = self.walk_statement(alternative, &mut branch, depth);
            if returned.is_none() && value.is_some() {
                returned = value;
            }
            branches.push(branch);
        }
        if !has_else {
            branches.push(base.clone());
        }
        self.merge_branches(node, env, &branches);
        returned
    }

    fn merge_branches(&mut self, node: Node<'tree>, env: &mut LocalEnv, branches: &[LocalEnv]) {
        if branches.is_empty() {
            return;
        }
        merge_map(&mut env.vars, branches, |branch| &branch.vars, |_| {});
        merge_map(
            &mut env.instances,
            branches,
            |branch| &branch.instances,
            |_| {},
        );
        merge_map(&mut env.results, branches, |branch| &branch.results, |_| {});
        merge_map(&mut env.texts, branches, |branch| &branch.texts, |_| {});
        self.merge_queries(node, env, branches);
    }

    fn merge_queries(&mut self, node: Node<'tree>, env: &mut LocalEnv, branches: &[LocalEnv]) {
        let names: BTreeSet<&str> = branches
            .iter()
            .flat_map(|branch| branch.queries.keys().map(String::as_str))
            .collect();
        let mut merged = HashMap::new();
        for name in names {
            let values: Vec<Option<&QuerySpec>> = branches
                .iter()
                .map(|branch| branch.queries.get(name))
                .collect();
            if let Some(first) = values.first().and_then(|value| *value)
                && values.iter().all(|value| *value == Some(first))
            {
                merged.insert(name.to_string(), first.clone());
                continue;
            }
            let diagnostic = self.note_at(
                node,
                &format!(
                    "query variable `{name}` is assigned differently across branches and cannot be modeled soundly"
                ),
            );
            self.push_note(diagnostic);
            let Some(specs) = values.iter().copied().collect::<Option<Vec<&QuerySpec>>>() else {
                continue;
            };
            let Some(first) = specs.first().copied() else {
                continue;
            };
            if specs
                .iter()
                .any(|spec| spec.table != first.table || spec.op != first.op)
            {
                continue;
            }
            let minimum = specs.iter().map(|spec| spec.filters.len()).min();
            let weakest: Vec<&QuerySpec> = specs
                .iter()
                .copied()
                .filter(|spec| Some(spec.filters.len()) == minimum)
                .collect();
            let filters = weakest
                .first()
                .map(|spec| spec.filters.clone())
                .unwrap_or_default();
            if weakest.iter().any(|spec| spec.filters != filters) {
                continue;
            }
            let dynamic = specs.iter().any(|spec| spec.dynamic);
            let dynamic_note = specs.iter().find_map(|spec| spec.dynamic_note.clone());
            let mut extra_tables = Vec::new();
            for spec in &specs {
                for table in &spec.extra_tables {
                    if !extra_tables.contains(table) {
                        extra_tables.push(table.clone());
                    }
                }
            }
            merged.insert(
                name.to_string(),
                QuerySpec {
                    table: first.table.clone(),
                    op: first.op,
                    filters,
                    uses_service_role: specs.iter().any(|spec| spec.uses_service_role),
                    extra_tables,
                    dynamic,
                    dynamic_note,
                },
            );
        }
        env.queries = merged;
    }

    fn walk_clause(
        &mut self,
        node: Node<'tree>,
        env: &mut LocalEnv,
        depth: usize,
    ) -> Option<Value> {
        if let Some(consequence) = node.child_by_field_name("consequence") {
            return self.walk_statement(consequence, env, depth);
        }
        if let Some(body) = node.child_by_field_name("body") {
            return self.walk_statement(body, env, depth);
        }
        let mut returned = None;
        for block in Self::children_of(node, &["block"]) {
            if let Some(value) = self.walk_body(block, env, depth)
                && returned.is_none()
            {
                returned = Some(value);
            }
        }
        returned
    }

    fn walk_try(&mut self, node: Node<'tree>, env: &mut LocalEnv, depth: usize) -> Option<Value> {
        let mut returned = node
            .child_by_field_name("body")
            .and_then(|body| self.walk_statement(body, env, depth));
        for clause in Self::children_of(node, &["except_clause", "else_clause", "finally_clause"]) {
            if let Some(value) = self.walk_statement(clause, env, depth)
                && returned.is_none()
            {
                returned = Some(value);
            }
        }
        returned
    }

    fn walk_with(&mut self, node: Node<'tree>, env: &mut LocalEnv, depth: usize) -> Option<Value> {
        for item in Self::children_of(node, &["with_clause"]) {
            self.eval_with_clause(item, env, depth);
        }
        node.child_by_field_name("body")
            .and_then(|body| self.walk_statement(body, env, depth))
    }

    fn walk_for(&mut self, node: Node<'tree>, env: &mut LocalEnv, depth: usize) -> Option<Value> {
        if let Some(right) = node.child_by_field_name("right") {
            self.eval_expr(right, env, depth);
        }
        if let Some(left) = node.child_by_field_name("left")
            && left.kind() == "identifier"
        {
            env.clear(ast::text(left, self.ctx.source));
        }
        let mut returned = node
            .child_by_field_name("body")
            .and_then(|body| self.walk_statement(body, env, depth));
        if let Some(alternative) = node.child_by_field_name("alternative") {
            let value = self.walk_statement(alternative, env, depth);
            if returned.is_none() {
                returned = value;
            }
        }
        returned
    }

    fn children_of(node: Node<'tree>, kinds: &[&str]) -> Vec<Node<'tree>> {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|child| kinds.contains(&child.kind()))
            .collect()
    }

    fn eval_with_clause(&mut self, clause: Node<'tree>, env: &mut LocalEnv, depth: usize) {
        let mut cursor = clause.walk();
        let items: Vec<Node<'tree>> = clause.named_children(&mut cursor).collect();
        for item in items {
            let value = item.child_by_field_name("value").unwrap_or(item);
            self.eval_expr(value, env, depth);
        }
    }

    fn walk_assignment(&mut self, node: Node<'tree>, env: &mut LocalEnv, depth: usize) {
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        let Some(right) = node.child_by_field_name("right") else {
            return;
        };
        let value = self.eval_expr(right, env, depth);
        match left.kind() {
            "identifier" => {
                let name = ast::text(left, self.ctx.source).to_string();
                bind_value(env, &name, value);
            }
            "attribute" => {
                self.observe_attribute_mutation(left, node, env);
            }
            _ => {}
        }
    }

    fn walk_augmented_assignment(&mut self, node: Node<'tree>, env: &mut LocalEnv, depth: usize) {
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        if let Some(right) = node.child_by_field_name("right") {
            self.eval_expr(right, env, depth);
        }
        if left.kind() == "attribute" {
            self.observe_attribute_mutation(left, node, env);
        }
    }

    fn observe_attribute_mutation(
        &mut self,
        left: Node<'tree>,
        statement: Node<'tree>,
        env: &LocalEnv,
    ) {
        let Some((object, _)) = ast::attribute_parts(left, self.ctx.source) else {
            return;
        };
        let object = ast::unwrap_parentheses(object);
        if object.kind() != "identifier" {
            return;
        }
        let Some(result) = env.results.get(ast::text(object, self.ctx.source)) else {
            return;
        };
        let table = result.table.clone();
        let filters = result.filters.clone();
        let uses_service_role = result.uses_service_role;
        self.emit_access(
            table,
            QueryOp::Update,
            filters,
            uses_service_role,
            false,
            statement,
        );
    }

    pub(super) fn eval_helper_call(
        &mut self,
        call: Node<'tree>,
        helper: Node<'tree>,
        caller_env: &LocalEnv,
        depth: usize,
    ) -> Value {
        if depth >= 1 {
            let name =
                ast::callee_name(call, self.ctx.source).unwrap_or_else(|| "unknown".to_string());
            let note = self.note_at(
                call,
                &format!("helper call `{name}` exceeds one-hop resolution and cannot be modeled"),
            );
            self.push_note(note);
            return Value::Other;
        }
        let mut helper_env = LocalEnv::default();
        let helper_source = self.ctx.source;
        bind_helper_arguments(
            call,
            helper,
            caller_env,
            &mut helper_env,
            helper_source,
            self,
            depth,
        );
        let Some(body) = helper.child_by_field_name("body") else {
            return Value::Other;
        };
        self.walk_body(body, &mut helper_env, depth + 1)
            .unwrap_or(Value::Other)
    }

    /// Evaluate a call to a function imported from another module, sharing the
    /// same handler analysis state so accesses are attributed to the endpoint.
    pub(super) fn eval_external_helper_call(
        &mut self,
        call: Node<'tree>,
        target: &FunctionExport,
        caller_env: &LocalEnv,
        depth: usize,
    ) -> Value {
        let name = ast::callee_name(call, self.ctx.source).unwrap_or_else(|| target.name.clone());
        if depth >= 1 {
            let note = self.note_at(
                call,
                &format!("helper call `{name}` exceeds one-hop resolution and cannot be modeled"),
            );
            self.push_note(note);
            return Value::Other;
        }
        let Some(project) = self.ctx.project else {
            let note = self.note_at(
                call,
                &format!("unresolved call to `{name}` cannot be modeled soundly"),
            );
            self.push_note(note);
            return Value::Other;
        };
        let Some(source) = project.source(&target.file) else {
            let note = self.note_at(
                call,
                &format!("helper `{name}` is defined in an unparsed module and cannot be modeled"),
            );
            self.push_note(note);
            return Value::Other;
        };
        let Some(root) = project.root(&target.file) else {
            return Value::Other;
        };
        let Some(helper) = context::collect_functions(root, source)
            .get(&target.name)
            .copied()
        else {
            let note = self.note_at(
                call,
                &format!("helper `{name}` could not be located in its source module"),
            );
            self.push_note(note);
            return Value::Other;
        };
        let helper_ctx = context::build_with_project(
            root,
            source,
            target.file.clone(),
            self.ctx.policy,
            project,
        );
        let mut helper_env = LocalEnv::default();
        bind_helper_arguments(
            call,
            helper,
            caller_env,
            &mut helper_env,
            source,
            self,
            depth,
        );
        let Some(body) = helper.child_by_field_name("body") else {
            return Value::Other;
        };
        let state = &mut *self.state;
        let mut nested = Analyzer::new(&helper_ctx, state);
        nested
            .walk_body(body, &mut helper_env, depth + 1)
            .unwrap_or(Value::Other)
    }
}

fn merge_map<T: Clone + PartialEq>(
    target: &mut HashMap<String, T>,
    branches: &[LocalEnv],
    select: impl Fn(&LocalEnv) -> &HashMap<String, T>,
    mut on_divergence: impl FnMut(&str),
) {
    let names: BTreeSet<&str> = branches
        .iter()
        .flat_map(|branch| select(branch).keys().map(String::as_str))
        .collect();
    let mut merged = HashMap::new();
    for name in names {
        let values: Vec<Option<&T>> = branches
            .iter()
            .map(|branch| select(branch).get(name))
            .collect();
        let first = values.first().and_then(|value| *value);
        if let Some(first) = first
            && values.iter().all(|value| *value == Some(first))
        {
            merged.insert(name.to_string(), first.clone());
            continue;
        }
        on_divergence(name);
    }
    *target = merged;
}

fn collect_function_references(body: Node<'_>, source: &str, analyzer: &mut Analyzer<'_, '_, '_>) {
    ast::walk_tree(body, &mut |node| {
        if node.kind() != "call" {
            return;
        }
        let Some(function) = ast::call_function(node) else {
            return;
        };
        if function.kind() != "attribute" {
            return;
        }
        let Some((object, attribute)) = ast::attribute_parts(function, source) else {
            return;
        };
        let object = ast::unwrap_parentheses(object);
        if object.kind() == "identifier" && ast::text(object, source) == "func" {
            analyzer.push_referenced_function(attribute);
        }
    });
}

fn bind_value(env: &mut LocalEnv, name: &str, value: Value) {
    env.clear(name);
    match value {
        Value::Session { uses_service_role } => {
            env.vars
                .insert(name.to_string(), VarKind::DbSession { uses_service_role });
        }
        Value::Query(query) => {
            env.queries.insert(name.to_string(), query);
        }
        Value::Result(result) => {
            env.results.insert(name.to_string(), result);
        }
        Value::Instance(instance) => {
            env.instances.insert(name.to_string(), instance);
        }
        Value::Var(kind) => {
            env.vars.insert(name.to_string(), kind);
        }
        Value::SqlText(text) => {
            env.texts.insert(name.to_string(), text);
        }
        Value::Other => {}
    }
}

fn bind_helper_arguments<'ctx, 'tree, 'state>(
    call: Node<'tree>,
    helper: Node<'tree>,
    caller_env: &LocalEnv,
    helper_env: &mut LocalEnv,
    helper_source: &str,
    analyzer: &mut Analyzer<'ctx, 'tree, 'state>,
    depth: usize,
) {
    let parameters = params::function_parameters(helper);
    let mut bindings: Vec<(String, Node<'tree>)> = Vec::new();
    for (index, argument) in ast::positional_args(call).into_iter().enumerate() {
        if let Some(parameter) = parameters.get(index) {
            bindings.push((parameter.name(helper_source).to_string(), argument));
        }
    }
    for (name, value) in ast::keyword_args(call) {
        bindings.push((ast::text(name, analyzer.ctx.source).to_string(), value));
    }
    for (name, argument) in bindings {
        let value = analyzer.eval_expr(argument, caller_env, depth);
        bind_value(helper_env, &name, value);
    }
}

/// Build the local environment and collect guards for a route handler's parameters.
pub(crate) fn build_handler_env(
    function: Node<'_>,
    path_params: &HashSet<String>,
    ctx: &ModuleCtx<'_>,
) -> (LocalEnv, Vec<AuthGuard>) {
    let mut env = LocalEnv::default();
    let mut guards_out = Vec::new();
    for parameter in params::function_parameters(function) {
        let name = parameter.name(ctx.source).to_string();
        let mut parameter_guards =
            guards::guards_from_parameter(parameter.node, ctx.source, ctx.policy);
        let dependency = guards::dependency_calls_in(parameter.node, ctx.source)
            .into_iter()
            .next();
        let mut alias_kind = None;
        if let Some(alias) = parameter_alias(&parameter, ctx) {
            for guard in &alias.guards {
                if !parameter_guards.contains(guard) {
                    parameter_guards.push(guard.clone());
                }
            }
            alias_kind = match &alias.role {
                AliasRole::User => Some(VarKind::User),
                AliasRole::Session { uses_service_role } => Some(VarKind::DbSession {
                    uses_service_role: *uses_service_role,
                }),
                AliasRole::Body => Some(VarKind::Body),
                AliasRole::Unknown => alias
                    .dependency
                    .as_ref()
                    .map(|target| classify_dependency_target(target, &parameter_guards, ctx)),
            };
        }
        let kind = if let Some(kind) = alias_kind {
            kind
        } else if let Some(dependency) = dependency {
            classify_dependency(dependency, &parameter_guards, ctx)
        } else if path_params.contains(&name) || parameter_is_path(parameter.default, ctx.source) {
            VarKind::PathParam(name.clone())
        } else if parameter_is_body(&parameter, ctx) {
            VarKind::Body
        } else if parameter_is_session(parameter.type_node, ctx.source) {
            VarKind::DbSession {
                uses_service_role: false,
            }
        } else {
            VarKind::Scalar(name.clone())
        };
        dedup_guards(&mut guards_out, &mut parameter_guards);
        env.vars.insert(name, kind);
    }
    (env, guards_out)
}

fn parameter_alias<'a>(
    parameter: &params::Parameter<'_>,
    ctx: &'a ModuleCtx<'_>,
) -> Option<&'a AliasInfo> {
    let type_node = parameter.type_node?;
    let text = ast::text(type_node, ctx.source).trim();
    let mut chars = text.chars();
    let first = chars.next()?;
    if !(first == '_' || first.is_alphabetic())
        || !chars.all(|character| character == '_' || character.is_alphanumeric())
    {
        return None;
    }
    ctx.aliases.get(text)
}

fn dedup_guards(target: &mut Vec<AuthGuard>, extra: &mut Vec<AuthGuard>) {
    for guard in extra.drain(..) {
        if !target.contains(&guard) {
            target.push(guard);
        }
    }
}

fn classify_dependency(
    dependency: Node<'_>,
    parameter_guards: &[AuthGuard],
    ctx: &ModuleCtx<'_>,
) -> VarKind {
    let Some(target) = guards::dependency_target(dependency, ctx.source) else {
        return VarKind::Other;
    };
    classify_dependency_target(&target, parameter_guards, ctx)
}

fn classify_dependency_target(
    target: &guards::DependencyTarget,
    parameter_guards: &[AuthGuard],
    ctx: &ModuleCtx<'_>,
) -> VarKind {
    let service = ctx.service_functions.contains(&target.full)
        || ctx.service_functions.contains(&target.short)
        || service::looks_like_service_name(&target.full)
        || service::looks_like_service_name(&target.short);
    let is_session = service
        || ctx.session_functions.contains(&target.full)
        || ctx.session_functions.contains(&target.short)
        || service::looks_like_session_name(&target.full)
        || service::looks_like_session_name(&target.short);
    if is_session {
        return VarKind::DbSession {
            uses_service_role: service,
        };
    }
    let lower_name = target.short.to_ascii_lowercase();
    let looks_user = parameter_guards
        .iter()
        .any(|guard| !matches!(guard, AuthGuard::Public))
        || lower_name.contains("current_user")
        || lower_name.contains("user")
        || lower_name.contains("principal")
        || lower_name.contains("identity")
        || lower_name.contains("account");
    if looks_user {
        VarKind::User
    } else {
        VarKind::Other
    }
}

fn parameter_is_path(default: Option<Node<'_>>, source: &str) -> bool {
    default
        .and_then(|default| default_callee(default, source))
        .is_some_and(|callee| callee == "Path")
}

fn parameter_is_session(type_node: Option<Node<'_>>, source: &str) -> bool {
    type_node.is_some_and(|node| {
        let text = ast::text(node, source);
        text.contains("Session") || text.contains("session")
    })
}

fn parameter_is_body(parameter: &params::Parameter<'_>, ctx: &ModuleCtx<'_>) -> bool {
    if let Some(default) = parameter.default
        && default_callee(default, ctx.source).is_some_and(|callee| callee == "Body")
    {
        return true;
    }
    if let Some(type_node) = parameter.type_node {
        let mut found = false;
        ast::walk_tree(type_node, &mut |node| {
            if node.kind() != "identifier" {
                return;
            }
            if ctx.body_models.contains(ast::text(node, ctx.source)) {
                found = true;
            }
        });
        if found {
            return true;
        }
        let type_text = ast::text(type_node, ctx.source);
        if matches!(type_text.trim(), "dict" | "Dict" | "Mapping")
            && is_body_name(parameter.name(ctx.source))
        {
            return true;
        }
    }
    parameter.type_node.is_none()
        && parameter.default.is_none()
        && is_body_name(parameter.name(ctx.source))
}

fn is_body_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "payload" | "body" | "request_body" | "input"
    )
}

fn default_callee(default: Node<'_>, source: &str) -> Option<String> {
    let default = ast::unwrap_parentheses(default);
    if default.kind() != "call" {
        return None;
    }
    ast::callee_name(default, source)
}

fn compact_snippet(node: Node<'_>, source: &str) -> String {
    let compact = ast::text(node, source)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if compact.chars().count() <= 80 {
        return compact;
    }
    let mut truncated: String = compact.chars().take(80).collect();
    truncated.push_str("...");
    truncated
}
