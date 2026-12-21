//! Lower PostgreSQL boolean expressions into the shared IR predicate language.

use authproof_ir::{FieldRef, LiteralValue, Predicate};
use sqlparser::ast::{
    BinaryOperator, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, InTarget,
    ObjectName, UnaryOperator, Value,
};

/// Lower a SQL boolean policy expression against `table`.
pub(crate) fn lower_sql_predicate(expr: &Expr, table: &str) -> Predicate {
    let expr = unwrap_nested(expr);
    match expr {
        Expr::Value(value) => match &value.value {
            Value::Boolean(flag) => Predicate::Const(*flag),
            _ => opaque(expr),
        },
        Expr::BinaryOp { left, op, right } => match op {
            BinaryOperator::And => flatten_and(
                lower_sql_predicate(left, table),
                lower_sql_predicate(right, table),
            ),
            BinaryOperator::Or => flatten_or(
                lower_sql_predicate(left, table),
                lower_sql_predicate(right, table),
            ),
            BinaryOperator::Eq => lower_equality(left, right, table, false, expr),
            BinaryOperator::NotEq => lower_equality(left, right, table, true, expr),
            _ => opaque(expr),
        },
        Expr::UnaryOp {
            op: UnaryOperator::Not,
            expr: inner,
        } => Predicate::Not(Box::new(lower_sql_predicate(inner, table))),
        Expr::In {
            expr: left,
            target: InTarget::List(items),
            negated,
            ..
        } => {
            let Some(field) = lower_sql_field_ref(left, table) else {
                return opaque(expr);
            };
            let values: Option<Vec<LiteralValue>> = items.iter().map(lower_literal).collect();
            let Some(values) = values else {
                return opaque(expr);
            };
            let predicate = Predicate::In(field, values);
            if *negated {
                Predicate::Not(Box::new(predicate))
            } else {
                predicate
            }
        }
        _ => opaque(expr),
    }
}

fn lower_equality(
    left: &Expr,
    right: &Expr,
    table: &str,
    negated: bool,
    original: &Expr,
) -> Predicate {
    let (Some(left), Some(right)) = (
        lower_sql_field_ref(left, table),
        lower_sql_field_ref(right, table),
    ) else {
        return opaque(original);
    };
    if negated {
        Predicate::Neq(left, right)
    } else {
        Predicate::Eq(left, right)
    }
}

fn lower_sql_field_ref(expr: &Expr, table: &str) -> Option<FieldRef> {
    let expr = unwrap_nested(expr);
    match expr {
        Expr::Identifier(ident) => Some(FieldRef::ResourceField {
            table: table.to_string(),
            column: ident.value.clone(),
        }),
        Expr::CompoundIdentifier(parts) => parts.last().map(|ident| FieldRef::ResourceField {
            table: table.to_string(),
            column: ident.value.clone(),
        }),
        Expr::Cast { expr: inner, .. } => lower_sql_field_ref(inner, table),
        Expr::Function(function) => function_field_ref(function),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Arrow | BinaryOperator::LongArrow,
            right,
        } => {
            if !is_auth_jwt(left) {
                return None;
            }
            literal_string(right).map(FieldRef::UserField)
        }
        Expr::Value(value) => literal_from_value(&value.value).map(FieldRef::Literal),
        _ => None,
    }
}

fn function_field_ref(function: &Function) -> Option<FieldRef> {
    let name = function_name(&function.name);
    if name.eq_ignore_ascii_case("auth.uid") {
        return Some(FieldRef::UserField("id".to_string()));
    }
    if name.eq_ignore_ascii_case("current_setting") {
        let setting = function_args(function).into_iter().next()?;
        let setting = literal_string(setting)?;
        let field = setting.rsplit('.').next().unwrap_or(&setting);
        if field.is_empty() {
            return None;
        }
        return Some(FieldRef::UserField(field.to_string()));
    }
    None
}

fn is_auth_jwt(expr: &Expr) -> bool {
    match unwrap_nested(expr) {
        Expr::Function(function) => function_name(&function.name).eq_ignore_ascii_case("auth.jwt"),
        Expr::Cast { expr: inner, .. } => is_auth_jwt(inner),
        _ => false,
    }
}

fn function_name(name: &ObjectName) -> String {
    name.0
        .iter()
        .filter_map(|part| {
            part.as_ident()
                .map(|ident| ident.value.to_ascii_lowercase())
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn function_args(function: &Function) -> Vec<&Expr> {
    let FunctionArguments::List(list) = &function.args else {
        return Vec::new();
    };
    list.args
        .iter()
        .filter_map(|argument| match argument {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(expr))
            | FunctionArg::Named {
                arg: FunctionArgExpr::Expr(expr),
                ..
            }
            | FunctionArg::ExprNamed {
                arg: FunctionArgExpr::Expr(expr),
                ..
            } => Some(expr),
            _ => None,
        })
        .collect()
}

fn lower_literal(expr: &Expr) -> Option<LiteralValue> {
    let expr = unwrap_nested(expr);
    match expr {
        Expr::Value(value) => literal_from_value(&value.value),
        Expr::UnaryOp { op, expr: inner } => {
            let number = match unwrap_nested(inner) {
                Expr::Value(value) => match &value.value {
                    Value::Number(raw, _) => raw.replace('_', "").parse::<i64>().ok()?,
                    _ => return None,
                },
                _ => return None,
            };
            match op {
                UnaryOperator::Minus => number.checked_neg().map(LiteralValue::Integer),
                UnaryOperator::Plus => Some(LiteralValue::Integer(number)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn literal_from_value(value: &Value) -> Option<LiteralValue> {
    match value {
        Value::Number(raw, _) => raw
            .replace('_', "")
            .parse::<i64>()
            .ok()
            .map(LiteralValue::Integer),
        Value::SingleQuotedString(text)
        | Value::EscapedStringLiteral(text)
        | Value::UnicodeStringLiteral(text) => Some(LiteralValue::String(text.clone())),
        Value::DollarQuotedString(text) => Some(LiteralValue::String(text.value.clone())),
        Value::Boolean(flag) => Some(LiteralValue::Bool(*flag)),
        Value::Null => Some(LiteralValue::Null),
        _ => None,
    }
}

fn literal_string(expr: &Expr) -> Option<String> {
    match lower_literal(expr)? {
        LiteralValue::String(value) => Some(value),
        _ => None,
    }
}

fn unwrap_nested(mut expr: &Expr) -> &Expr {
    while let Expr::Nested(inner) = expr {
        expr = inner;
    }
    expr
}

fn flatten_and(left: Predicate, right: Predicate) -> Predicate {
    let mut parts = Vec::new();
    push_flattened(left, true, &mut parts);
    push_flattened(right, true, &mut parts);
    Predicate::And(parts)
}

fn flatten_or(left: Predicate, right: Predicate) -> Predicate {
    let mut parts = Vec::new();
    push_flattened(left, false, &mut parts);
    push_flattened(right, false, &mut parts);
    Predicate::Or(parts)
}

fn push_flattened(predicate: Predicate, is_and: bool, parts: &mut Vec<Predicate>) {
    match (is_and, predicate) {
        (true, Predicate::And(items)) | (false, Predicate::Or(items)) => {
            parts.extend(items);
        }
        (_, other) => parts.push(other),
    }
}

fn opaque(expr: &Expr) -> Predicate {
    Predicate::Opaque(expr.to_string())
}
