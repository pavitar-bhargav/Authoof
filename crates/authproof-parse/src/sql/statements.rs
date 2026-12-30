//! Convert parsed PostgreSQL statements into schema and RLS IR.

use std::collections::BTreeMap;
use std::path::Path;

use authproof_ir::{Predicate, QueryOp, RlsPolicy, SourceSpan};
use sqlparser::ast::{
    AlterFunctionAction, AlterFunctionKind, AlterFunctionOperation, AlterPolicyOperation,
    AlterTableOperation, CreatePolicyCommand, CreatePolicyType, FunctionSecurity, ObjectName,
    Owner, Statement,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use super::predicate::lower_sql_predicate;
use super::split::{SqlChunk, split_statements};
use crate::ParseError;

/// Schema objects extracted from one SQL file.
#[derive(Debug, Default)]
pub(crate) struct SqlExtraction {
    pub tables: Vec<TableDelta>,
    pub function_changes: Vec<FunctionChange>,
}

/// Ordered changes to a function's `SECURITY DEFINER` status.
#[derive(Debug)]
pub(crate) enum FunctionChange {
    SetDefiner { name: String, definer: bool },
    Rename { from: String, to: String },
}

/// Ordered changes to policies on one table.
#[derive(Debug)]
pub(crate) enum PolicyChange {
    Upsert(RlsPolicy),
    Remove {
        name: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Alter {
        name: String,
        using_expr: Option<Predicate>,
        with_check_expr: Option<Predicate>,
        roles: Option<Vec<String>>,
        span: SourceSpan,
    },
}

/// A table's changes from one SQL file; `None` means the file did not touch
/// that RLS flag, so merging older migrations preserves their state.
#[derive(Debug)]
pub(crate) struct TableDelta {
    pub name: String,
    pub columns: Vec<String>,
    pub rls_enabled: Option<bool>,
    pub rls_forced: Option<bool>,
    pub policy_changes: Vec<PolicyChange>,
    pub span: SourceSpan,
}

/// Parse one SQL file, aggregating tables and detecting `SECURITY DEFINER` functions.
pub(crate) fn extract_file(path: &Path, source: &str) -> Result<SqlExtraction, ParseError> {
    let dialect = PostgreSqlDialect {};
    let mut tables: BTreeMap<String, TableDelta> = BTreeMap::new();
    let mut function_changes = Vec::new();
    for chunk in split_statements(source) {
        let statements =
            Parser::parse_sql(&dialect, chunk.text).map_err(|error| ParseError::Sql {
                path: path.to_path_buf(),
                line: chunk.line,
                message: error.to_string(),
            })?;
        for statement in statements {
            apply_statement(&statement, &chunk, path, &mut tables, &mut function_changes);
        }
    }
    Ok(SqlExtraction {
        tables: tables.into_values().collect(),
        function_changes,
    })
}

fn apply_statement(
    statement: &Statement,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
    function_changes: &mut Vec<FunctionChange>,
) {
    match statement {
        Statement::CreateTable(create) => apply_create_table(create, chunk, path, tables),
        Statement::AlterTable(alter) => apply_alter_table(alter, chunk, path, tables),
        Statement::CreatePolicy(policy) => apply_create_policy(policy, chunk, path, tables),
        Statement::AlterPolicy(alter) => apply_alter_policy(alter, chunk, path, tables),
        Statement::DropPolicy(policy) => apply_drop_policy(policy, chunk, path, tables),
        Statement::CreateFunction(function) => {
            apply_create_function(function, function_changes);
        }
        Statement::AlterFunction(alter) => apply_alter_function(alter, function_changes),
        Statement::DropFunction(drop_function) => {
            for desc in &drop_function.func_desc {
                if let Some(name) = object_name_last(&desc.name) {
                    function_changes.push(FunctionChange::SetDefiner {
                        name,
                        definer: false,
                    });
                }
            }
        }
        _ => {}
    }
}

fn apply_create_table(
    create: &sqlparser::ast::CreateTable,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
) {
    let Some(name) = object_name_last(&create.name) else {
        return;
    };
    let table = ensure_table(tables, &name, chunk_span(chunk, path));
    for column in &create.columns {
        if !table.columns.contains(&column.name.value) {
            table.columns.push(column.name.value.clone());
        }
    }
}

fn apply_alter_table(
    alter: &sqlparser::ast::AlterTable,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
) {
    let Some(name) = object_name_last(&alter.name) else {
        return;
    };
    let table = ensure_table(tables, &name, chunk_span(chunk, path));
    for operation in &alter.operations {
        match operation {
            AlterTableOperation::EnableRowLevelSecurity => table.rls_enabled = Some(true),
            AlterTableOperation::ForceRowLevelSecurity => table.rls_forced = Some(true),
            AlterTableOperation::DisableRowLevelSecurity => table.rls_enabled = Some(false),
            AlterTableOperation::NoForceRowLevelSecurity => table.rls_forced = Some(false),
            _ => {}
        }
    }
}

fn apply_create_policy(
    policy: &sqlparser::ast::CreatePolicy,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
) {
    let Some(table_name) = object_name_last(&policy.table_name) else {
        return;
    };
    let command = match policy.command {
        None | Some(CreatePolicyCommand::All) => QueryOp::All,
        Some(CreatePolicyCommand::Select) => QueryOp::Select,
        Some(CreatePolicyCommand::Insert) => QueryOp::Insert,
        Some(CreatePolicyCommand::Update) => QueryOp::Update,
        Some(CreatePolicyCommand::Delete) => QueryOp::Delete,
    };
    let using_expr = policy
        .using
        .as_ref()
        .map(|expr| lower_sql_predicate(expr, &table_name));
    let with_check_expr = policy
        .with_check
        .as_ref()
        .map(|expr| lower_sql_predicate(expr, &table_name));
    let is_permissive = !matches!(policy.policy_type, Some(CreatePolicyType::Restrictive));
    let span = chunk_span(chunk, path);
    let table = ensure_table(tables, &table_name, span.clone());
    table.policy_changes.push(PolicyChange::Upsert(RlsPolicy {
        name: policy.name.value.clone(),
        table: table_name,
        command,
        using_expr,
        with_check_expr,
        is_permissive,
        roles: policy_roles(policy.to.as_deref()),
        span,
    }));
}

fn apply_alter_policy(
    alter: &sqlparser::ast::AlterPolicy,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
) {
    let Some(table_name) = object_name_last(&alter.table_name) else {
        return;
    };
    let span = chunk_span(chunk, path);
    let table = ensure_table(tables, &table_name, span.clone());
    match &alter.operation {
        AlterPolicyOperation::Rename { new_name } => {
            table.policy_changes.push(PolicyChange::Rename {
                from: alter.name.value.clone(),
                to: new_name.value.clone(),
            });
        }
        AlterPolicyOperation::Apply {
            to,
            using,
            with_check,
        } => {
            let using_expr = using
                .as_ref()
                .map(|expr| lower_sql_predicate(expr, &table_name));
            let with_check_expr = with_check
                .as_ref()
                .map(|expr| lower_sql_predicate(expr, &table_name));
            table.policy_changes.push(PolicyChange::Alter {
                name: alter.name.value.clone(),
                using_expr,
                with_check_expr,
                roles: to.as_deref().map(|owners| policy_roles(Some(owners))),
                span,
            });
        }
    }
}

fn apply_drop_policy(
    policy: &sqlparser::ast::DropPolicy,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
) {
    let Some(table_name) = object_name_last(&policy.table_name) else {
        return;
    };
    let table = ensure_table(tables, &table_name, chunk_span(chunk, path));
    table.policy_changes.push(PolicyChange::Remove {
        name: policy.name.value.clone(),
    });
}

fn apply_create_function(
    function: &sqlparser::ast::CreateFunction,
    function_changes: &mut Vec<FunctionChange>,
) {
    let Some(name) = object_name_last(&function.name) else {
        return;
    };
    if matches!(function.security, Some(FunctionSecurity::Definer)) {
        function_changes.push(FunctionChange::SetDefiner {
            name,
            definer: true,
        });
    } else if function.or_replace
        || function.or_alter
        || matches!(function.security, Some(FunctionSecurity::Invoker))
    {
        function_changes.push(FunctionChange::SetDefiner {
            name,
            definer: false,
        });
    }
}

fn apply_alter_function(
    alter: &sqlparser::ast::AlterFunction,
    function_changes: &mut Vec<FunctionChange>,
) {
    if !matches!(alter.kind, AlterFunctionKind::Function) {
        return;
    }
    let Some(name) = object_name_last(&alter.function.name) else {
        return;
    };
    match &alter.operation {
        AlterFunctionOperation::RenameTo { new_name } => {
            function_changes.push(FunctionChange::Rename {
                from: name,
                to: new_name.value.clone(),
            });
        }
        AlterFunctionOperation::Actions { actions, .. } => {
            for action in actions {
                if let AlterFunctionAction::Security { security, .. } = action {
                    function_changes.push(FunctionChange::SetDefiner {
                        name: name.clone(),
                        definer: matches!(security, FunctionSecurity::Definer),
                    });
                }
            }
        }
        _ => {}
    }
}

fn ensure_table<'a>(
    tables: &'a mut BTreeMap<String, TableDelta>,
    name: &str,
    span: SourceSpan,
) -> &'a mut TableDelta {
    tables
        .entry(name.to_string())
        .or_insert_with(|| TableDelta {
            name: name.to_string(),
            columns: Vec::new(),
            rls_enabled: None,
            rls_forced: None,
            policy_changes: Vec::new(),
            span,
        })
}

fn object_name_last(name: &ObjectName) -> Option<String> {
    name.0
        .iter()
        .rev()
        .find_map(|part| part.as_ident().map(|ident| ident.value.clone()))
}

fn policy_roles(to: Option<&[Owner]>) -> Vec<String> {
    let Some(owners) = to else {
        return Vec::new();
    };
    let mut roles: Vec<String> = owners
        .iter()
        .map(|owner| match owner {
            Owner::Ident(ident) => ident.value.clone(),
            Owner::CurrentRole => "CURRENT_ROLE".to_owned(),
            Owner::CurrentUser => "CURRENT_USER".to_owned(),
            Owner::SessionUser => "SESSION_USER".to_owned(),
        })
        .collect();
    if roles.iter().any(|role| role.eq_ignore_ascii_case("public")) {
        roles.clear();
    }
    roles
}

fn chunk_span(chunk: &SqlChunk<'_>, path: &Path) -> SourceSpan {
    SourceSpan {
        file: path.to_path_buf(),
        line: chunk.line,
        column: chunk.column,
        byte_start: chunk.byte_start,
        byte_end: chunk.byte_start + chunk.text.len(),
    }
}
