//! Classification of session-configuration SQL and provenance of its values.

use authproof_ir::{FieldRef, SessionGucBinding, SessionGucValue};
use tree_sitter::Node;

use super::ast;
use super::context::ModuleCtx;
use super::env::LocalEnv;
use super::predicate;

/// How a static raw SQL statement affects session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RawSqlClass {
    /// A modeled session GUC assignment.
    Config(SessionGucBinding),
    /// A session setting mutation that cannot be modeled soundly.
    Unsafe(String),
    /// Ordinary SQL that is handled as a data access.
    Other,
}

/// Classify a static SQL statement, resolving any bound Python parameter value.
pub(crate) fn classify_raw_sql(
    sql: &str,
    parameters: Option<Node<'_>>,
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
) -> RawSqlClass {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return RawSqlClass::Other;
    }
    if has_statement_separator(trimmed) {
        return RawSqlClass::Unsafe("multiple SQL statements cannot be modeled soundly".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();

    if starts_with_word(trimmed, "set").is_some() && is_dangerous_set(&lower) {
        return RawSqlClass::Unsafe(
            "session role or row_security change cannot be modeled soundly".to_owned(),
        );
    }
    if let Some((guc, value_sql)) = parse_set_config(trimmed) {
        if is_dangerous_setting(&guc) {
            return RawSqlClass::Unsafe(
                "session role or row_security change cannot be modeled soundly".to_owned(),
            );
        }
        let value = resolve_value(value_sql, parameters, env, ctx, ctx.source);
        return RawSqlClass::Config(SessionGucBinding { name: guc, value });
    }
    if let Some((guc, value_sql)) = parse_set_app(trimmed) {
        if is_dangerous_setting(&guc) {
            return RawSqlClass::Unsafe(
                "session role or row_security change cannot be modeled soundly".to_owned(),
            );
        }
        let value = resolve_value(value_sql, parameters, env, ctx, ctx.source);
        return RawSqlClass::Config(SessionGucBinding { name: guc, value });
    }
    if starts_with_word(trimmed, "set").is_some() || lower.contains("set_config") {
        return RawSqlClass::Unsafe(
            "unrecognized session configuration SQL cannot be modeled soundly".to_owned(),
        );
    }
    RawSqlClass::Other
}

/// Names that look like SQL function calls in a raw SQL string.
pub(crate) fn sql_function_references(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\'' {
            index = skip_sql_string(bytes, index);
            continue;
        }
        if is_identifier_start(bytes[index]) {
            let start = index;
            index += 1;
            while index < bytes.len() && is_identifier_continue(bytes[index]) {
                index += 1;
            }
            let name = &sql[start..index];
            let mut lookahead = index;
            while lookahead < bytes.len() && bytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < bytes.len() && bytes[lookahead] == b'(' && !is_sql_keyword(name) {
                result.push(name.to_ascii_lowercase());
            }
            continue;
        }
        if bytes[index] == b'"' {
            let (name, next) = quoted_identifier(sql, index);
            index = next;
            let mut lookahead = index;
            while lookahead < bytes.len() && bytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if let Some(name) = name {
                if lookahead < bytes.len() && bytes[lookahead] == b'(' {
                    result.push(name.to_ascii_lowercase());
                }
            }
            continue;
        }
        index += 1;
    }
    result.sort();
    result.dedup();
    result
}

fn quoted_identifier(sql: &str, start: usize) -> (Option<String>, usize) {
    let bytes = sql.as_bytes();
    let mut index = start + 1;
    let mut value = String::new();
    while index < bytes.len() {
        if bytes[index] == b'"' {
            if bytes.get(index + 1) == Some(&b'"') {
                value.push('"');
                index += 2;
                continue;
            }
            return (Some(value), index + 1);
        }
        let Some(character) = sql[index..].chars().next() else {
            break;
        };
        value.push(character);
        index += character.len_utf8();
    }
    (None, index)
}

fn is_dangerous_set(lower: &str) -> bool {
    let words: Vec<&str> = lower.split_whitespace().collect();
    if words.first() != Some(&"set") {
        return false;
    }
    words.iter().skip(1).take(3).any(|word| {
        matches!(
            word.trim_end_matches(';'),
            "role" | "authorization" | "row_security"
        )
    })
}

fn is_dangerous_setting(setting: &str) -> bool {
    matches!(
        setting
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase()
            .as_str(),
        "role" | "session_authorization" | "row_security"
    )
}

fn has_statement_separator(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\'' {
            index = skip_sql_string(bytes, index);
            continue;
        }
        if bytes[index] == b';' {
            return true;
        }
        index += 1;
    }
    false
}

fn parse_set_app(sql: &str) -> Option<(String, &str)> {
    let rest = starts_with_word(sql, "set")?;
    let rest = starts_with_word(rest, "local").unwrap_or(rest);
    let (left, right) = split_assignment(rest)?;
    let guc = left.trim();
    let lower = guc.to_ascii_lowercase();
    if !lower.starts_with("app.")
        || lower.len() <= 4
        || !lower
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
    {
        return None;
    }
    let value = right.trim().trim_end_matches(';').trim();
    if value.is_empty() {
        return None;
    }
    Some((lower, value))
}

fn split_assignment(input: &str) -> Option<(&str, &str)> {
    if let Some(index) = input.find('=') {
        let (left, right) = input.split_at(index);
        return Some((left, right.get(1..)?));
    }
    let lower = input.to_ascii_lowercase();
    let index = lower.find(" to ")?;
    let left = input.get(..index)?;
    let right = input.get(index + 4..)?;
    Some((left, right))
}

fn parse_set_config(sql: &str) -> Option<(String, &str)> {
    let rest = match starts_with_word(sql, "select") {
        Some(rest) => rest,
        None => sql,
    };
    let rest = rest.trim_start();
    let rest = if rest
        .get(.."pg_catalog".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("pg_catalog"))
        && rest.as_bytes().get("pg_catalog".len()) == Some(&b'.')
    {
        rest.get("pg_catalog.".len()..)?.trim_start()
    } else {
        rest
    };
    if !rest
        .get(.."set_config".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("set_config"))
    {
        return None;
    }
    let after = rest.get("set_config".len()..)?.trim_start();
    if !after.starts_with('(') {
        return None;
    }
    let whitespace = rest
        .get("set_config".len()..)?
        .len()
        .saturating_sub(after.len());
    let open = "set_config".len() + whitespace;
    let mut depth = 0_i32;
    let mut close = None;
    let bytes = rest.as_bytes();
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'\'' => {
                index = skip_sql_string(bytes, index);
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(index);
                    break;
                }
            }
            _ => {}
        }
        index += 1;
    }
    let close = close?;
    let trailing = rest.get(close + 1..)?.trim().trim_end_matches(';').trim();
    if !trailing.is_empty() {
        return None;
    }
    let args_text = rest.get(open + 1..close)?.trim();
    let args = split_sql_arguments(args_text)?;
    let setting = parse_sql_string(args.first()?.trim())?;
    let setting = setting.trim().to_ascii_lowercase();
    if setting.is_empty() || args.len() < 2 {
        return None;
    }
    let value_sql = args.get(1)?.trim();
    if value_sql.is_empty() {
        return None;
    }
    Some((setting, value_sql))
}

fn split_sql_arguments(input: &str) -> Option<Vec<&str>> {
    let mut args = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut depth = 0_i32;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\'' => {
                index = skip_sql_string(bytes, index);
                continue;
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                args.push(input.get(start..index)?);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    args.push(input.get(start..)?);
    Some(args)
}

fn parse_sql_string(input: &str) -> Option<String> {
    let input = input.trim();
    if input.len() < 2 || !input.starts_with('\'') || !input.ends_with('\'') {
        return None;
    }
    let inner = input.get(1..input.len() - 1)?;
    Some(inner.replace("''", "'"))
}

fn skip_sql_string(bytes: &[u8], mut index: usize) -> usize {
    index += 1;
    while index < bytes.len() {
        if bytes[index] == b'\'' {
            if index + 1 < bytes.len() && bytes[index + 1] == b'\'' {
                index += 2;
                continue;
            }
            return index + 1;
        }
        index += 1;
    }
    bytes.len()
}

fn resolve_value(
    value_sql: &str,
    parameters: Option<Node<'_>>,
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
    source: &str,
) -> SessionGucValue {
    let Some(node) = resolve_parameter_node(value_sql.trim(), parameters, source) else {
        return SessionGucValue::Untrusted;
    };
    provenance(node, env, ctx)
}

fn resolve_parameter_node<'a>(
    value_sql: &str,
    parameters: Option<Node<'a>>,
    source: &str,
) -> Option<Node<'a>> {
    let parameters = parameters.map(ast::unwrap_parentheses)?;
    if let Some(name) = value_sql.strip_prefix(':') {
        if name.is_empty() || !name.bytes().all(is_identifier_continue) {
            return None;
        }
        return dictionary_value(parameters, name, source);
    }
    if let Some(index) = value_sql.strip_prefix('$') {
        let index: usize = index.parse().ok()?;
        return sequence_value(parameters, index.checked_sub(1)?);
    }
    None
}

fn dictionary_value<'a>(node: Node<'a>, name: &str, source: &str) -> Option<Node<'a>> {
    if node.kind() != "dictionary" {
        return None;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let key = child.child_by_field_name("key")?;
        if ast::string_literal(key, source).as_deref() == Some(name) {
            return child.child_by_field_name("value");
        }
    }
    None
}

fn sequence_value(node: Node<'_>, index: usize) -> Option<Node<'_>> {
    if !matches!(node.kind(), "list" | "tuple") {
        return None;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor).nth(index)
}

fn provenance(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> SessionGucValue {
    let node = ast::unwrap_parentheses(node);
    if node.kind() == "call" {
        if let Some(name) = ast::callee_name(node, ctx.source) {
            if matches!(name.as_str(), "str" | "int" | "float" | "bool") {
                if let Some(argument) = ast::positional_args(node).into_iter().next() {
                    return provenance(argument, env, ctx);
                }
            }
        }
        return SessionGucValue::Untrusted;
    }
    match predicate::lower_field_ref(node, env, ctx) {
        Some(FieldRef::UserField(field)) => SessionGucValue::UserField(field),
        Some(FieldRef::RequestBodyField(field)) => SessionGucValue::RequestBodyField(field),
        Some(FieldRef::PathParam(name)) => SessionGucValue::PathParam(name),
        Some(FieldRef::ResourceField { .. } | FieldRef::Guc(_) | FieldRef::Literal(_)) | None => {
            SessionGucValue::Untrusted
        }
    }
}

fn starts_with_word<'a>(input: &'a str, word: &str) -> Option<&'a str> {
    let rest = input.trim_start();
    let prefix = rest.get(..word.len())?;
    if !prefix.eq_ignore_ascii_case(word) {
        return None;
    }
    let after = rest.get(word.len()..)?;
    if !after.is_empty() && !after.starts_with(char::is_whitespace) && !after.starts_with('(') {
        return None;
    }
    Some(after.trim_start())
}

fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_identifier_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_sql_keyword(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "select"
            | "from"
            | "where"
            | "and"
            | "or"
            | "not"
            | "in"
            | "values"
            | "as"
            | "on"
            | "using"
            | "with"
            | "exists"
            | "case"
            | "when"
            | "then"
            | "else"
            | "returning"
            | "set"
            | "update"
            | "insert"
            | "into"
            | "delete"
            | "join"
            | "limit"
            | "offset"
            | "order"
            | "group"
            | "having"
    )
}
