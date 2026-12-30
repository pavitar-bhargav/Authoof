//! Expression evaluation, `SQLAlchemy` query chains, and raw SQL classification.

use authproof_ir::{FieldRef, Predicate, QueryOp};
use tree_sitter::Node;

use super::analyzer::{Analyzer, Value};
use super::ast;
use super::env::{LocalEnv, ModelInsert, QueryResult, QuerySpec, SqlText, VarKind};
use super::guc::{self, RawSqlClass};
use super::predicate;
use super::service;

impl<'tree> Analyzer<'_, 'tree, '_> {
    pub(super) fn eval_expr(&mut self, node: Node<'tree>, env: &LocalEnv, depth: usize) -> Value {
        let node = ast::unwrap_parentheses(node);
        match node.kind() {
            "identifier" => self.eval_identifier(node, env),
            "call" => self.eval_call(node, env, depth),
            "comparison_operator"
            | "boolean_operator"
            | "not_operator"
            | "binary_operator"
            | "unary_operator"
            | "conditional_expression"
            | "list"
            | "tuple"
            | "set"
            | "dictionary" => {
                self.eval_children(node, env, depth);
                Value::Other
            }
            "await" => ast::first_named_child(node)
                .map_or(Value::Other, |child| self.eval_expr(child, env, depth)),
            "attribute" => predicate::lower_field_ref(node, env, self.ctx)
                .map_or(Value::Other, |field| Value::Var(VarKind::Field(field))),
            _ => Value::Other,
        }
    }

    fn eval_identifier(&self, node: Node<'tree>, env: &LocalEnv) -> Value {
        let name = ast::text(node, self.ctx.source);
        if let Some(query) = env.queries.get(name) {
            return Value::Query(query.clone());
        }
        if let Some(result) = env.results.get(name) {
            return Value::Result(result.clone());
        }
        if let Some(instance) = env.instances.get(name) {
            return Value::Instance(instance.clone());
        }
        if let Some(text) = env.texts.get(name) {
            return Value::SqlText(text.clone());
        }
        if let Some(kind) = env.vars.get(name) {
            return Value::Var(kind.clone());
        }
        Value::Other
    }

    fn eval_children(&mut self, node: Node<'tree>, env: &LocalEnv, depth: usize) {
        let mut cursor = node.walk();
        let children: Vec<Node<'tree>> = node.named_children(&mut cursor).collect();
        for child in children {
            self.eval_expr(child, env, depth);
        }
    }

    fn eval_call(&mut self, node: Node<'tree>, env: &LocalEnv, depth: usize) -> Value {
        let Some(function) = ast::call_function(node) else {
            return Value::Other;
        };
        match function.kind() {
            "identifier" => {
                let name = ast::text(function, self.ctx.source).trim().to_string();
                self.eval_identifier_call(node, &name, env, depth)
            }
            "attribute" => self.eval_method_call(node, function, env, depth),
            _ => {
                self.eval_expr(function, env, depth);
                Value::Other
            }
        }
    }

    fn eval_identifier_call(
        &mut self,
        call: Node<'tree>,
        name: &str,
        env: &LocalEnv,
        depth: usize,
    ) -> Value {
        match name {
            "text" => return Value::SqlText(text_call(call, self.ctx.source)),
            "select" => {
                return self.build_free_query(call, QueryOp::Select, env);
            }
            "update" => return self.build_free_query(call, QueryOp::Update, env),
            "delete" => return self.build_free_query(call, QueryOp::Delete, env),
            "and_" | "or_" | "not_" | "cast" => {
                self.eval_arguments(call, env, depth);
                return Value::Other;
            }
            "true" | "false" | "func" => return Value::Other,
            _ => {}
        }
        if let Some(table) = self.ctx.model_table(name) {
            return Value::Instance(self.build_instance(call, table, env));
        }
        if let Some(service) = self.ctx.session_factories.get(name) {
            return Value::Session {
                uses_service_role: *service,
            };
        }
        if matches!(name, "Session" | "AsyncSession" | "ScopedSession") {
            return Value::Session {
                uses_service_role: service::looks_like_service_name(name),
            };
        }
        if self.ctx.session_functions.contains(name) {
            return Value::Session {
                uses_service_role: self.ctx.service_functions.contains(name)
                    || service::looks_like_service_name(name),
            };
        }
        if let Some(target) = self.ctx.external_functions.get(name).cloned() {
            return self.eval_external_helper_call(call, &target, env, depth);
        }
        if let Some(helper) = self.ctx.functions.get(name).copied() {
            return self.eval_helper_call(call, helper, env, depth);
        }
        self.eval_arguments(call, env, depth);
        if !is_safe_builtin(name) {
            let note = self.note_at(
                call,
                &format!("unresolved call to `{name}` cannot be modeled soundly"),
            );
            self.push_note(note);
        }
        Value::Other
    }

    fn eval_method_call(
        &mut self,
        call: Node<'tree>,
        function: Node<'tree>,
        env: &LocalEnv,
        depth: usize,
    ) -> Value {
        let Some((object_node, attribute)) = ast::attribute_parts(function, self.ctx.source) else {
            return Value::Other;
        };
        if is_namespace_object(object_node, self.ctx.source, &["func"]) {
            self.eval_arguments(call, env, depth);
            self.push_referenced_function(attribute);
            return Value::Other;
        }
        if let Some(value) = self.eval_module_member_call(call, object_node, attribute, env, depth)
        {
            return value;
        }
        let object = self.eval_expr(object_node, env, depth);
        if let Some(session_service) = session_service(&object) {
            return self.eval_session_method(call, attribute, session_service, env, depth);
        }
        match object {
            Value::Query(query) => self.eval_query_method(call, query, attribute, env, depth),
            Value::Result(result) => self.eval_result_method(call, result, attribute, env, depth),
            Value::Instance(_) => {
                self.eval_arguments(call, env, depth);
                if !is_safe_method(attribute) {
                    let note = self.note_at(
                        call,
                        &format!("unresolved method call `{attribute}` cannot be modeled soundly"),
                    );
                    self.push_note(note);
                }
                Value::Other
            }
            Value::Var(_) | Value::SqlText(_) | Value::Other => {
                match attribute {
                    "select" => return self.build_free_query(call, QueryOp::Select, env),
                    "update" => return self.build_free_query(call, QueryOp::Update, env),
                    "delete" => return self.build_free_query(call, QueryOp::Delete, env),
                    "text" => return Value::SqlText(text_call(call, self.ctx.source)),
                    _ => {}
                }
                if is_safe_method(attribute)
                    || is_namespace_object(object_node, self.ctx.source, &["logger", "logging"])
                {
                    self.eval_arguments(call, env, depth);
                    return Value::Other;
                }
                if is_session_method(attribute)
                    && receiver_is_session_like(object_node, self.ctx.source)
                {
                    return self.eval_session_method(call, attribute, false, env, depth);
                }
                if receiver_is_session_like(object_node, self.ctx.source) {
                    return self.eval_session_method(call, attribute, false, env, depth);
                }
                self.eval_arguments(call, env, depth);
                let note = self.note_at(
                    call,
                    &format!("unresolved method call `{attribute}` cannot be modeled soundly"),
                );
                self.push_note(note);
                Value::Other
            }
            Value::Session { uses_service_role } => {
                self.eval_session_method(call, attribute, uses_service_role, env, depth)
            }
        }
    }

    fn eval_module_member_call(
        &mut self,
        call: Node<'tree>,
        object_node: Node<'tree>,
        attribute: &str,
        env: &LocalEnv,
        depth: usize,
    ) -> Option<Value> {
        let object_node = ast::unwrap_parentheses(object_node);
        if object_node.kind() != "identifier" {
            return None;
        }
        let module_alias = ast::text(object_node, self.ctx.source).to_string();
        let file = self.ctx.module_aliases.get(&module_alias)?.clone();
        let label = format!("{module_alias}.{attribute}");
        let Some(project) = self.ctx.project else {
            return Some(self.reject_module_call(call, env, depth, &label));
        };
        let Some(exports) = project.exports(&file) else {
            return Some(self.reject_module_call(call, env, depth, &label));
        };
        if exports.ambiguous.contains(attribute) {
            return Some(self.reject_module_call(call, env, depth, &label));
        }
        let Some(symbol) = exports.symbols.get(attribute) else {
            return Some(self.reject_module_call(call, env, depth, &label));
        };
        if let Some(table) = symbol.model.clone() {
            return Some(Value::Instance(self.build_instance(call, &table, env)));
        }
        if let Some(target) = symbol.function.clone() {
            return Some(self.eval_external_helper_call(call, &target, env, depth));
        }
        if let Some(uses_service_role) = symbol.session_factory {
            return Some(Value::Session { uses_service_role });
        }
        if symbol.session_function || symbol.service_function {
            return Some(Value::Session {
                uses_service_role: symbol.service_function
                    || service::looks_like_service_name(attribute),
            });
        }
        self.eval_arguments(call, env, depth);
        let note = self.note_at(
            call,
            &format!("call to module member `{label}` cannot be modeled soundly"),
        );
        self.push_note(note);
        Some(Value::Other)
    }

    fn reject_module_call(
        &mut self,
        call: Node<'tree>,
        env: &LocalEnv,
        depth: usize,
        label: &str,
    ) -> Value {
        self.eval_arguments(call, env, depth);
        let note = self.note_at(
            call,
            &format!("unresolved call to `{label}` cannot be modeled soundly"),
        );
        self.push_note(note);
        Value::Other
    }

    fn eval_session_method(
        &mut self,
        call: Node<'tree>,
        attribute: &str,
        session_service: bool,
        env: &LocalEnv,
        depth: usize,
    ) -> Value {
        match attribute {
            "execute" | "exec" | "exec_driver_sql" | "scalars" | "scalar" => {
                self.eval_execute(call, session_service, env, depth)
            }
            "query" => self.build_session_query(call, session_service),
            "add" => {
                self.eval_add(call, session_service, env, depth);
                Value::Other
            }
            "delete" => {
                self.eval_session_delete(call, session_service, env, depth);
                Value::Other
            }
            "get" => self.eval_get(call, session_service, env),
            "commit" | "rollback" | "close" | "flush" | "refresh" | "merge" | "begin"
            | "expire" | "expunge" | "expire_all" | "refresh_all" => {
                self.eval_arguments(call, env, depth);
                Value::Other
            }
            _ => {
                self.eval_arguments(call, env, depth);
                let note = self.note_at(
                    call,
                    &format!(
                        "unresolved database session method `{attribute}` cannot be modeled soundly"
                    ),
                );
                self.push_note(note);
                Value::Other
            }
        }
    }

    fn apply_query_filters(
        &mut self,
        call: Node<'tree>,
        query: &mut QuerySpec,
        attribute: &str,
        env: &LocalEnv,
        depth: usize,
    ) {
        self.eval_arguments(call, env, depth);
        if attribute == "filter_by" {
            for (name, value) in ast::keyword_args(call) {
                let key = ast::text(name, self.ctx.source).to_string();
                let column = FieldRef::ResourceField {
                    table: query.table.clone(),
                    column: key.clone(),
                };
                let lowered = match predicate::lower_field_ref(value, env, self.ctx) {
                    Some(field) => Predicate::Eq(column, field),
                    None => Predicate::Opaque(format!(
                        "{}.{} = {}",
                        query.table,
                        key,
                        ast::text(value, self.ctx.source).trim()
                    )),
                };
                query.filters.push(lowered);
            }
            return;
        }
        for argument in ast::positional_args(call) {
            let lowered = predicate::lower_predicate(argument, env, self.ctx);
            query.filters.push(lowered);
        }
    }

    fn eval_query_method(
        &mut self,
        call: Node<'tree>,
        mut query: QuerySpec,
        attribute: &str,
        env: &LocalEnv,
        depth: usize,
    ) -> Value {
        if matches!(attribute, "where" | "filter" | "filter_by") {
            self.apply_query_filters(call, &mut query, attribute, env, depth);
            return Value::Query(query);
        }
        match attribute {
            "update" => {
                self.eval_arguments(call, env, depth);
                let mut terminal = query;
                terminal.op = QueryOp::Update;
                self.emit_terminal_query(terminal, call)
            }
            "delete" => {
                self.eval_arguments(call, env, depth);
                let mut terminal = query;
                terminal.op = QueryOp::Delete;
                self.emit_terminal_query(terminal, call)
            }
            "all" | "first" | "one" | "one_or_none" | "scalar" | "scalar_one"
            | "scalar_one_or_none" | "scalars" | "count" | "exists" => {
                self.eval_arguments(call, env, depth);
                self.emit_terminal_query(query, call)
            }
            "join" | "outerjoin" => {
                self.eval_arguments(call, env, depth);
                let mut tables = Vec::new();
                for argument in call_arguments(call) {
                    collect_model_tables(argument, self.ctx, &mut tables);
                }
                for table in tables {
                    if table != query.table && !query.extra_tables.contains(&table) {
                        query.extra_tables.push(table);
                    }
                }
                let note = self.note_at(
                    call,
                    &format!("query join method `{attribute}` cannot be modeled soundly"),
                );
                self.push_note(note);
                Value::Query(query)
            }
            "with_entities" | "select_from" => {
                self.eval_arguments(call, env, depth);
                let mut tables = Vec::new();
                for argument in call_arguments(call) {
                    collect_model_tables(argument, self.ctx, &mut tables);
                }
                for table in tables {
                    if table != query.table && !query.extra_tables.contains(&table) {
                        query.extra_tables.push(table.clone());
                        let note = self.note_at(
                            call,
                            &format!(
                                "query method `{attribute}` selects table `{table}` and cannot be modeled soundly"
                            ),
                        );
                        self.push_note(note);
                    }
                }
                if attribute == "select_from" && query.extra_tables.is_empty() {
                    let note =
                        self.note_at(call, "query method `select_from` cannot be modeled soundly");
                    self.push_note(note);
                }
                Value::Query(query)
            }
            "subquery" | "alias" | "scalar_subquery" => {
                self.eval_arguments(call, env, depth);
                let note = self.note_at(
                    call,
                    &format!("query shaping method `{attribute}` cannot be modeled soundly"),
                );
                self.push_note(note);
                Value::Query(query)
            }
            "values" | "order_by" | "limit" | "offset" | "options" | "group_by" | "having"
            | "distinct" | "with_for_update" | "returning" | "execution_options" | "correlate"
            | "populate_existing" | "yield_per" | "only" | "with_labels" | "unique" => {
                self.eval_arguments(call, env, depth);
                Value::Query(query)
            }
            _ => {
                self.eval_arguments(call, env, depth);
                let note = self.note_at(
                    call,
                    &format!("unrecognized query method `{attribute}` cannot be modeled soundly"),
                );
                self.push_note(note);
                Value::Query(query)
            }
        }
    }

    fn emit_terminal_query(&mut self, query: QuerySpec, call: Node<'tree>) -> Value {
        let result = QueryResult {
            table: query.table.clone(),
            filters: query.filters.clone(),
            uses_service_role: query.uses_service_role,
        };
        self.emit_query(query, false, call);
        Value::Result(result)
    }

    fn eval_result_method(
        &mut self,
        call: Node<'tree>,
        result: QueryResult,
        attribute: &str,
        env: &LocalEnv,
        depth: usize,
    ) -> Value {
        if matches!(
            attribute,
            "scalars"
                | "scalar"
                | "unique"
                | "first"
                | "one"
                | "one_or_none"
                | "all"
                | "scalar_one"
                | "scalar_one_or_none"
        ) {
            self.eval_arguments(call, env, depth);
            Value::Result(result)
        } else {
            self.eval_arguments(call, env, depth);
            let note = self.note_at(
                call,
                &format!("unresolved result method `{attribute}` cannot be modeled soundly"),
            );
            self.push_note(note);
            Value::Result(result)
        }
    }

    fn eval_arguments(&mut self, call: Node<'tree>, env: &LocalEnv, depth: usize) {
        for argument in ast::positional_args(call) {
            self.eval_expr(argument, env, depth);
        }
        for (_, value) in ast::keyword_args(call) {
            self.eval_expr(value, env, depth);
        }
    }

    fn build_free_query(&mut self, call: Node<'tree>, op: QueryOp, _env: &LocalEnv) -> Value {
        let args = ast::positional_args(call);
        let table = if args.len() == 1 {
            model_table_from_node(args[0], self.ctx)
        } else {
            None
        };
        if let Some(table) = table {
            Value::Query(QuerySpec {
                table: table.to_string(),
                op,
                filters: Vec::new(),
                uses_service_role: false,
                extra_tables: Vec::new(),
                dynamic: false,
                dynamic_note: None,
            })
        } else {
            let note = self.dynamic_builder_note(call);
            Value::Query(QuerySpec {
                table: "unknown".to_string(),
                op,
                filters: Vec::new(),
                uses_service_role: false,
                extra_tables: Vec::new(),
                dynamic: true,
                dynamic_note: Some(note),
            })
        }
    }

    fn build_session_query(&mut self, call: Node<'tree>, session_service: bool) -> Value {
        let args = ast::positional_args(call);
        let table = if args.len() == 1 {
            model_table_from_node(args[0], self.ctx)
        } else {
            None
        };
        if let Some(table) = table {
            Value::Query(QuerySpec {
                table: table.to_string(),
                op: QueryOp::Select,
                filters: Vec::new(),
                uses_service_role: session_service,
                extra_tables: Vec::new(),
                dynamic: false,
                dynamic_note: None,
            })
        } else {
            let note = self.dynamic_builder_note(call);
            Value::Query(QuerySpec {
                table: "unknown".to_string(),
                op: QueryOp::Select,
                filters: Vec::new(),
                uses_service_role: session_service,
                extra_tables: Vec::new(),
                dynamic: true,
                dynamic_note: Some(note),
            })
        }
    }

    fn build_instance(&self, call: Node<'tree>, table: &str, env: &LocalEnv) -> ModelInsert {
        let mut assignments = Vec::new();
        for (name, value) in ast::keyword_args(call) {
            let key = ast::text(name, self.ctx.source).to_string();
            let column = FieldRef::ResourceField {
                table: table.to_string(),
                column: key.clone(),
            };
            let predicate = match predicate::lower_field_ref(value, env, self.ctx) {
                Some(field) => Predicate::Eq(column, field),
                None => Predicate::Opaque(format!(
                    "{table}.{key} = {}",
                    ast::text(value, self.ctx.source).trim()
                )),
            };
            assignments.push(predicate);
        }
        ModelInsert {
            table: table.to_string(),
            assignments,
        }
    }

    fn eval_execute(
        &mut self,
        call: Node<'tree>,
        session_service: bool,
        env: &LocalEnv,
        depth: usize,
    ) -> Value {
        let positional = ast::positional_args(call);
        let argument = positional
            .first()
            .copied()
            .or_else(|| ast::keyword_value(call, "statement", self.ctx.source));
        let parameters = positional.get(1).copied().or_else(|| {
            ast::keyword_value(call, "params", self.ctx.source)
                .or_else(|| ast::keyword_value(call, "parameters", self.ctx.source))
        });
        if let Some(parameters) = parameters {
            self.eval_expr(parameters, env, depth);
        }
        let Some(argument) = argument else {
            let message = "database execute call without a statement cannot be modeled";
            let note = self.note_at(call, message);
            self.push_note(note);
            self.emit_access(
                "unknown".to_string(),
                QueryOp::Select,
                Vec::new(),
                session_service,
                true,
                call,
            );
            return Value::Other;
        };
        let argument = ast::unwrap_parentheses(argument);
        let value = self.eval_expr(argument, env, depth);
        match value {
            Value::Query(query) => {
                let result = QueryResult {
                    table: query.table.clone(),
                    filters: query.filters.clone(),
                    uses_service_role: query.uses_service_role || session_service,
                };
                self.emit_query(query, session_service, call);
                Value::Result(result)
            }
            Value::SqlText(text) => {
                self.handle_raw_sql(&text, call, argument, session_service, parameters, env);
                Value::Other
            }
            _ => {
                if let Some(text) = raw_sql_literal(argument, self.ctx.source) {
                    self.handle_raw_sql(&text, call, argument, session_service, parameters, env);
                } else {
                    let note = self.note_at(
                        argument,
                        "unresolved dynamic query builder or raw SQL cannot be modeled statically",
                    );
                    self.push_note(note);
                    self.emit_access(
                        "unknown".to_string(),
                        QueryOp::Select,
                        Vec::new(),
                        session_service,
                        true,
                        call,
                    );
                }
                Value::Other
            }
        }
    }

    fn handle_raw_sql(
        &mut self,
        text: &SqlText,
        call: Node<'tree>,
        argument: Node<'tree>,
        session_service: bool,
        parameters: Option<Node<'tree>>,
        env: &LocalEnv,
    ) {
        for name in guc::sql_function_references(&text.sql) {
            self.push_referenced_function(&name);
        }
        let (table, op) = infer_sql_access(&text.sql);
        if text.dynamic {
            let note = self.note_at(argument, "dynamic raw SQL cannot be modeled statically");
            self.push_note(note);
            self.emit_access(table, op, Vec::new(), session_service, true, call);
            return;
        }
        match guc::classify_raw_sql(&text.sql, parameters, env, self.ctx) {
            RawSqlClass::Config(binding) => {
                self.push_session_guc(binding);
                return;
            }
            RawSqlClass::Unsafe(reason) => {
                let note = self.note_at(argument, &reason);
                self.push_note(note);
                self.emit_access(table, op, Vec::new(), session_service, true, call);
                return;
            }
            RawSqlClass::Other => {}
        }
        let note = self.note_at(argument, "raw SQL statement cannot be modeled statically");
        self.push_note(note);
        self.emit_access(table, op, Vec::new(), session_service, true, call);
    }

    fn eval_add(&mut self, call: Node<'tree>, session_service: bool, env: &LocalEnv, depth: usize) {
        let Some(argument) = ast::positional_args(call).into_iter().next() else {
            return;
        };
        if let Value::Instance(instance) = self.eval_expr(argument, env, depth) {
            self.emit_access(
                instance.table,
                QueryOp::Insert,
                instance.assignments,
                session_service,
                false,
                call,
            );
        } else {
            let note = self.note_at(
                argument,
                "object passed to session.add cannot be modeled statically",
            );
            self.push_note(note);
            self.emit_access(
                "unknown".to_string(),
                QueryOp::Insert,
                Vec::new(),
                session_service,
                true,
                call,
            );
        }
    }

    fn eval_session_delete(
        &mut self,
        call: Node<'tree>,
        session_service: bool,
        env: &LocalEnv,
        depth: usize,
    ) {
        let Some(argument) = ast::positional_args(call).into_iter().next() else {
            return;
        };
        match self.eval_expr(argument, env, depth) {
            Value::Result(result) => {
                self.emit_access(
                    result.table,
                    QueryOp::Delete,
                    result.filters,
                    result.uses_service_role || session_service,
                    false,
                    call,
                );
            }
            Value::Instance(instance) => {
                self.emit_access(
                    instance.table,
                    QueryOp::Delete,
                    Vec::new(),
                    session_service,
                    false,
                    call,
                );
            }
            _ => {
                let note = self.note_at(
                    argument,
                    "object passed to session.delete cannot be modeled statically",
                );
                self.push_note(note);
                self.emit_access(
                    "unknown".to_string(),
                    QueryOp::Delete,
                    Vec::new(),
                    session_service,
                    true,
                    call,
                );
            }
        }
    }

    fn eval_get(&mut self, call: Node<'tree>, session_service: bool, env: &LocalEnv) -> Value {
        let args = ast::positional_args(call);
        let Some(model_node) = args.first().copied() else {
            return Value::Other;
        };
        let Some(table) = model_table_from_node(model_node, self.ctx) else {
            let note = self.dynamic_builder_note(call);
            self.push_note(note);
            self.emit_access(
                "unknown".to_string(),
                QueryOp::Select,
                Vec::new(),
                session_service,
                true,
                call,
            );
            return Value::Other;
        };
        let mut filters = Vec::new();
        if let Some(identifier) = args.get(1).copied() {
            let column = FieldRef::ResourceField {
                table: table.to_string(),
                column: "id".to_string(),
            };
            let predicate = match predicate::lower_field_ref(identifier, env, self.ctx) {
                Some(field) => Predicate::Eq(column, field),
                None => Predicate::Opaque(format!(
                    "{table}.id = {}",
                    ast::text(identifier, self.ctx.source).trim()
                )),
            };
            filters.push(predicate);
        }
        self.emit_access(
            table.to_string(),
            QueryOp::Select,
            filters.clone(),
            session_service,
            false,
            call,
        );
        Value::Result(QueryResult {
            table: table.to_string(),
            filters,
            uses_service_role: session_service,
        })
    }
}

fn session_service(value: &Value) -> Option<bool> {
    match value {
        Value::Session { uses_service_role }
        | Value::Var(VarKind::DbSession { uses_service_role }) => Some(*uses_service_role),
        _ => None,
    }
}

fn is_session_method(attribute: &str) -> bool {
    matches!(
        attribute,
        "execute"
            | "exec"
            | "exec_driver_sql"
            | "query"
            | "add"
            | "delete"
            | "get"
            | "scalars"
            | "scalar"
    )
}

fn is_namespace_object(node: Node<'_>, source: &str, names: &[&str]) -> bool {
    let node = ast::unwrap_parentheses(node);
    let name = match node.kind() {
        "identifier" => ast::text(node, source),
        "attribute" => node
            .child_by_field_name("attribute")
            .map_or("", |attribute| ast::text(attribute, source)),
        _ => "",
    };
    names.contains(&name)
}

fn is_safe_builtin(name: &str) -> bool {
    matches!(
        name,
        "HTTPException"
            | "ValueError"
            | "TypeError"
            | "KeyError"
            | "RuntimeError"
            | "PermissionError"
            | "LookupError"
            | "IndexError"
            | "AttributeError"
            | "Exception"
            | "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "bytes"
            | "dict"
            | "list"
            | "set"
            | "frozenset"
            | "tuple"
            | "print"
            | "isinstance"
            | "issubclass"
            | "range"
            | "enumerate"
            | "zip"
            | "map"
            | "filter"
            | "min"
            | "max"
            | "sum"
            | "any"
            | "all"
            | "sorted"
            | "reversed"
            | "repr"
            | "format"
            | "abs"
            | "round"
            | "hash"
            | "iter"
            | "next"
    )
}

fn is_safe_method(name: &str) -> bool {
    matches!(
        name,
        "get"
            | "all"
            | "first"
            | "one"
            | "one_or_none"
            | "scalar"
            | "scalar_one"
            | "scalar_one_or_none"
            | "unique"
            | "mappings"
            | "fetchall"
            | "fetchone"
            | "fetchmany"
            | "removeprefix"
            | "removesuffix"
            | "lower"
            | "upper"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "split"
            | "rsplit"
            | "splitlines"
            | "join"
            | "startswith"
            | "endswith"
            | "replace"
            | "format"
            | "encode"
            | "decode"
            | "items"
            | "keys"
            | "values"
            | "append"
            | "extend"
            | "insert"
            | "pop"
            | "remove"
            | "clear"
            | "copy"
            | "update"
            | "setdefault"
            | "add"
            | "discard"
            | "union"
            | "intersection"
            | "difference"
            | "issubset"
            | "issuperset"
            | "index"
            | "count"
            | "find"
            | "rfind"
            | "isdigit"
            | "isalpha"
            | "isalnum"
            | "title"
            | "capitalize"
            | "zfill"
            | "partition"
            | "rpartition"
            | "ljust"
            | "rjust"
            | "center"
            | "sort"
            | "reverse"
            | "debug"
            | "info"
            | "warning"
            | "warn"
            | "error"
            | "exception"
            | "critical"
            | "log"
            | "model_dump"
            | "model_copy"
            | "dict"
            | "json"
    )
}

fn call_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let mut arguments = ast::positional_args(call);
    arguments.extend(ast::keyword_args(call).into_iter().map(|(_, value)| value));
    arguments
}

fn collect_model_tables(
    node: Node<'_>,
    ctx: &super::context::ModuleCtx<'_>,
    tables: &mut Vec<String>,
) {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "identifier" => {
            if let Some(table) = ctx.model_table(ast::text(node, ctx.source)) {
                let table = table.to_string();
                if !tables.contains(&table) {
                    tables.push(table);
                }
            }
        }
        "attribute" => {
            if let Some((object, _)) = ast::attribute_parts(node, ctx.source) {
                collect_model_tables(object, ctx, tables);
            }
        }
        "call" => {
            for argument in call_arguments(node) {
                collect_model_tables(argument, ctx, tables);
            }
        }
        _ => {
            let mut cursor = node.walk();
            let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
            for child in children {
                collect_model_tables(child, ctx, tables);
            }
        }
    }
}

fn receiver_is_session_like(node: Node<'_>, source: &str) -> bool {
    let node = ast::unwrap_parentheses(node);
    let name = match node.kind() {
        "identifier" => ast::text(node, source),
        "attribute" => node
            .child_by_field_name("attribute")
            .map_or("", |attribute| ast::text(attribute, source)),
        _ => "",
    };
    service::looks_like_session_name(name)
}

fn model_table_from_node<'ctx>(
    node: Node<'_>,
    ctx: &'ctx super::context::ModuleCtx<'_>,
) -> Option<&'ctx str> {
    let node = ast::unwrap_parentheses(node);
    let name = match node.kind() {
        "identifier" => ast::text(node, ctx.source),
        "attribute" => node
            .child_by_field_name("attribute")
            .map(|attribute| ast::text(attribute, ctx.source))?,
        _ => return None,
    };
    ctx.model_table(name)
}

fn text_call(call: Node<'_>, source: &str) -> SqlText {
    let Some(argument) = ast::positional_args(call).into_iter().next() else {
        return SqlText {
            sql: String::new(),
            dynamic: true,
        };
    };
    let argument = ast::unwrap_parentheses(argument);
    if let Some(sql) = ast::string_literal(argument, source) {
        return SqlText {
            sql,
            dynamic: false,
        };
    }
    SqlText {
        sql: ast::text(argument, source).trim().to_string(),
        dynamic: true,
    }
}

fn raw_sql_literal(node: Node<'_>, source: &str) -> Option<SqlText> {
    let node = ast::unwrap_parentheses(node);
    if !matches!(node.kind(), "string" | "concatenated_string") {
        return None;
    }
    if let Some(sql) = ast::string_literal(node, source) {
        Some(SqlText {
            sql,
            dynamic: false,
        })
    } else {
        Some(SqlText {
            sql: ast::text(node, source).trim().to_string(),
            dynamic: true,
        })
    }
}

fn infer_sql_access(sql: &str) -> (String, QueryOp) {
    let lower = sql.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|token| !token.is_empty())
        .collect();
    let find_after = |keyword: &str| -> Option<&str> {
        tokens
            .iter()
            .position(|token| *token == keyword)
            .and_then(|index| tokens.get(index + 1).copied())
    };
    if let Some(table) = find_after("insert").and_then(|_| find_after("into")) {
        return (table.to_string(), QueryOp::Insert);
    }
    if let Some(table) = find_after("update") {
        return (table.to_string(), QueryOp::Update);
    }
    if let Some(table) = find_after("delete").and_then(|_| find_after("from")) {
        return (table.to_string(), QueryOp::Delete);
    }
    if let Some(table) = find_after("from") {
        return (table.to_string(), QueryOp::Select);
    }
    ("unknown".to_string(), QueryOp::Select)
}
