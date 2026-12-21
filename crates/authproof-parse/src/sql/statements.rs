//! Convert parsed PostgreSQL statements into schema and RLS IR.

use std::collections::BTreeMap;
use std::path::Path;

use authproof_ir::{QueryOp, RlsPolicy, SourceSpan};
use sqlparser::ast::{
    AlterTableOperation, CreatePolicyCommand, CreatePolicyType, FunctionSecurity, ObjectName,
    Statement,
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
    pub security_definer_functions: Vec<String>,
}

/// A table's changes from one SQL file; `None` means the file did not touch
/// that RLS flag, so merging older migrations preserves their state.
#[derive(Debug)]
pub(crate) struct TableDelta {
    pub name: String,
    pub columns: Vec<String>,
    pub rls_enabled: Option<bool>,
    pub rls_forced: Option<bool>,
    pub policies: Vec<RlsPolicy>,
    pub span: SourceSpan,
}

/// Parse one SQL file, aggregating tables and detecting `SECURITY DEFINER` functions.
pub(crate) fn extract_file(path: &Path, source: &str) -> Result<SqlExtraction, ParseError> {
    let dialect = PostgreSqlDialect {};
    let mut tables: BTreeMap<String, TableDelta> = BTreeMap::new();
    let mut security_definer_functions = Vec::new();
    for chunk in split_statements(source) {
        let statements =
            Parser::parse_sql(&dialect, chunk.text).map_err(|error| ParseError::Sql {
                path: path.to_path_buf(),
                line: chunk.line,
                message: error.to_string(),
            })?;
        for statement in statements {
            apply_statement(
                &statement,
                &chunk,
                path,
                &mut tables,
                &mut security_definer_functions,
            );
        }
    }
    Ok(SqlExtraction {
        tables: tables.into_values().collect(),
        security_definer_functions,
    })
}

fn apply_statement(
    statement: &Statement,
    chunk: &SqlChunk<'_>,
    path: &Path,
    tables: &mut BTreeMap<String, TableDelta>,
    security_definer_functions: &mut Vec<String>,
) {
    match statement {
        Statement::CreateTable(create) => {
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
        Statement::AlterTable(alter) => {
            let Some(name) = object_name_last(&alter.name) else {
                return;
            };
            let table = ensure_table(tables, &name, chunk_span(chunk, path));
            for operation in &alter.operations {
                match operation {
                    AlterTableOperation::EnableRowLevelSecurity => {
                        table.rls_enabled = Some(true);
                    }
                    AlterTableOperation::ForceRowLevelSecurity => {
                        table.rls_forced = Some(true);
                    }
                    AlterTableOperation::DisableRowLevelSecurity => {
                        table.rls_enabled = Some(false);
                    }
                    AlterTableOperation::NoForceRowLevelSecurity => {
                        table.rls_forced = Some(false);
                    }
                    _ => {}
                }
            }
        }
        Statement::CreatePolicy(policy) => {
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
            let table = ensure_table(tables, &table_name, chunk_span(chunk, path));
            table.policies.push(RlsPolicy {
                name: policy.name.value.clone(),
                table: table_name,
                command,
                using_expr,
                with_check_expr,
                is_permissive,
                span: chunk_span(chunk, path),
            });
        }
        Statement::CreateFunction(function) => {
            if matches!(function.security, Some(FunctionSecurity::Definer)) {
                if let Some(name) = object_name_last(&function.name) {
                    security_definer_functions.push(name);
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
            policies: Vec::new(),
            span,
        })
}

fn object_name_last(name: &ObjectName) -> Option<String> {
    name.0
        .iter()
        .rev()
        .find_map(|part| part.as_ident().map(|ident| ident.value.clone()))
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
