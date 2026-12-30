//! Convert parsed PostgreSQL statements into schema and RLS IR.

use std::collections::BTreeMap;
use std::path::Path;

use authproof_ir::{Predicate, QueryOp, RlsPolicy, SourceSpan};
use sqlparser::ast::{
    AlterPolicyOperation, AlterTableOperation, CreatePolicyCommand, CreatePolicyType, ObjectName,
    ObjectType, Owner, Statement,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use super::functions::{self, FunctionChange};
use super::predicate::lower_sql_predicate;
use super::split::{SqlChunk, split_statements};
use crate::ParseError;

/// Schema objects extracted from one SQL file.
#[derive(Debug, Default)]
pub(crate) struct SqlExtraction {
    pub tables: Vec<TableDelta>,
    pub function_changes: Vec<FunctionChange>,
}

/// Ordered changes to policies on one table.
#[derive(Debug)]
pub(crate) enum PolicyChange {
    Upsert(RlsPolicy),
    Remove {
        name: String,
        if_exists: bool,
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

/// Ordered schema event for one table within a SQL file.
#[derive(Debug)]
pub(crate) enum TableEvent {
    Create { columns: Vec<String> },
    Drop,
    SetRlsEnabled(bool),
    SetRlsForced(bool),
    Policy(Box<PolicyChange>),
}

/// One table's schema events from a SQL file, in statement order.
#[derive(Debug)]
pub(crate) struct TableDelta {
    pub name: String,
    pub events: Vec<TableEvent>,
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
        Statement::Drop {
            object_type: ObjectType::Table,
            names,
            ..
        } => apply_drop_table(names, chunk, path, tables),
        Statement::CreatePolicy(policy) => apply_create_policy(policy, chunk, path, tables),
        Statement::AlterPolicy(alter) => apply_alter_policy(alter, chunk, path, tables),
        Statement::DropPolicy(policy) => apply_drop_policy(policy, chunk, path, tables),
        Statement::CreateFunction(function) => functions::create(function, function_changes),
        Statement::AlterFunction(alter) => functions::alter(alter, function_changes),
        Statement::DropFunction(drop_function) => functions::drop(drop_function, function_changes),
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
    let columns = create
        .columns
        .iter()
        .map(|column| column.name.value.clone())
        .collect();
    let table = ensure_table(tables, &name, chunk_span(chunk, path));
    table.events.push(TableEvent::Create { columns });
}

fn apply_drop_table(
    names: &[ObjectName],
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
) {
    for name in names {
        let Some(name) = object_name_last(name) else {
            continue;
        };
        let table = ensure_table(tables, &name, chunk_span(chunk, path));
        table.events.push(TableEvent::Drop);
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
        let event = match operation {
            AlterTableOperation::EnableRowLevelSecurity => TableEvent::SetRlsEnabled(true),
            AlterTableOperation::ForceRowLevelSecurity => TableEvent::SetRlsForced(true),
            AlterTableOperation::DisableRowLevelSecurity => TableEvent::SetRlsEnabled(false),
            AlterTableOperation::NoForceRowLevelSecurity => TableEvent::SetRlsForced(false),
            _ => continue,
        };
        table.events.push(event);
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
    table
        .events
        .push(TableEvent::Policy(Box::new(PolicyChange::Upsert(
            RlsPolicy {
                name: policy.name.value.clone(),
                table: table_name,
                command,
                using_expr,
                with_check_expr,
                is_permissive,
                roles: policy_roles(policy.to.as_deref()),
                span,
            },
        ))));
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
            table
                .events
                .push(TableEvent::Policy(Box::new(PolicyChange::Rename {
                    from: alter.name.value.clone(),
                    to: new_name.value.clone(),
                })));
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
            table
                .events
                .push(TableEvent::Policy(Box::new(PolicyChange::Alter {
                    name: alter.name.value.clone(),
                    using_expr,
                    with_check_expr,
                    roles: to.as_deref().map(|owners| policy_roles(Some(owners))),
                    span,
                })));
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
    table
        .events
        .push(TableEvent::Policy(Box::new(PolicyChange::Remove {
            name: policy.name.value.clone(),
            if_exists: policy.if_exists,
        })));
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
            events: Vec::new(),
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
