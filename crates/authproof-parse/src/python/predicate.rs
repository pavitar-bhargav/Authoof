//! Lower Python/SQLAlchemy predicate expressions into IR predicates and field references.

use authproof_ir::{FieldRef, LiteralValue, Predicate};
use tree_sitter::Node;

use super::ast;
use super::context::ModuleCtx;
use super::env::{LocalEnv, VarKind};

/// Lower an expression used as a `SQLAlchemy` filter into an IR predicate.
pub(crate) fn lower_predicate(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> Predicate {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "comparison_operator" => lower_comparison(node, env, ctx),
        "boolean_operator" => lower_boolean_operator(node, env, ctx),
        "not_operator" => {
            let argument = node
                .child_by_field_name("argument")
                .or_else(|| ast::first_named_child(node));
            match argument {
                Some(argument) => Predicate::Not(Box::new(lower_predicate(argument, env, ctx))),
                None => Predicate::Opaque(ast::text(node, ctx.source).trim().to_string()),
            }
        }
        "binary_operator" => lower_binary_operator(node, env, ctx),
        "unary_operator" => lower_unary_operator(node, env, ctx),
        "call" => lower_call_predicate(node, env, ctx),
        "identifier" => match ast::text(node, ctx.source).trim() {
            "True" | "true" => Predicate::Const(true),
            "False" | "false" => Predicate::Const(false),
            _ => Predicate::Opaque(ast::text(node, ctx.source).trim().to_string()),
        },
        "true" => Predicate::Const(true),
        "false" => Predicate::Const(false),
        _ => Predicate::Opaque(ast::text(node, ctx.source).trim().to_string()),
    }
}

/// Lower an expression to a runtime scalar reference when its provenance is known.
pub(crate) fn lower_field_ref(
    node: Node<'_>,
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
) -> Option<FieldRef> {
    let node = ast::unwrap_parentheses(node);
    if let Some(literal) = lower_literal_value(node, ctx.source) {
        return Some(FieldRef::Literal(literal));
    }
    match node.kind() {
        "identifier" => match env.vars.get(ast::text(node, ctx.source)) {
            Some(VarKind::PathParam(name)) => Some(FieldRef::PathParam(name.clone())),
            Some(VarKind::Field(field)) => Some(field.clone()),
            _ => None,
        },
        "attribute" => {
            let (object, attribute) = ast::attribute_parts(node, ctx.source)?;
            lower_attribute_field_ref(object, attribute, env, ctx)
        }
        "subscript" => lower_subscript_field_ref(node, env, ctx),
        _ => None,
    }
}

fn lower_attribute_field_ref(
    object: Node<'_>,
    attribute: &str,
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
) -> Option<FieldRef> {
    let object = ast::unwrap_parentheses(object);
    if object.kind() != "identifier" {
        return None;
    }
    let name = ast::text(object, ctx.source);
    match env.vars.get(name) {
        Some(VarKind::User) => return Some(FieldRef::UserField(attribute.to_string())),
        Some(VarKind::Body) => return Some(FieldRef::RequestBodyField(attribute.to_string())),
        Some(
            VarKind::DbSession { .. }
            | VarKind::PathParam(_)
            | VarKind::Scalar(_)
            | VarKind::Field(_)
            | VarKind::Other,
        )
        | None => {}
    }
    ctx.model_table(name).map(|table| FieldRef::ResourceField {
        table: table.to_string(),
        column: attribute.to_string(),
    })
}

fn lower_subscript_field_ref(
    node: Node<'_>,
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
) -> Option<FieldRef> {
    let value = node.child_by_field_name("value")?;
    let subscript = node.child_by_field_name("subscript")?;
    let value = ast::unwrap_parentheses(value);
    if value.kind() != "identifier" {
        return None;
    }
    if !matches!(
        env.vars.get(ast::text(value, ctx.source)),
        Some(VarKind::Body)
    ) {
        return None;
    }
    ast::string_literal(subscript, ctx.source).map(FieldRef::RequestBodyField)
}

fn lower_literal_value(node: Node<'_>, source: &str) -> Option<LiteralValue> {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "string" | "concatenated_string" => {
            ast::string_literal(node, source).map(LiteralValue::String)
        }
        "integer" => parse_integer(ast::text(node, source)).map(LiteralValue::Integer),
        "true" => Some(LiteralValue::Bool(true)),
        "false" => Some(LiteralValue::Bool(false)),
        "none" => Some(LiteralValue::Null),
        "identifier" => match ast::text(node, source).trim() {
            "True" | "true" => Some(LiteralValue::Bool(true)),
            "False" | "false" => Some(LiteralValue::Bool(false)),
            "None" | "null" => Some(LiteralValue::Null),
            _ => None,
        },
        "unary_operator" => {
            let operator = ast::text(node.child_by_field_name("operator")?, source);
            if operator.trim() != "-" {
                return None;
            }
            let argument = ast::unwrap_parentheses(node.child_by_field_name("argument")?);
            if argument.kind() != "integer" {
                return None;
            }
            parse_integer(ast::text(argument, source))
                .and_then(i64::checked_neg)
                .map(LiteralValue::Integer)
        }
        _ => None,
    }
}

fn parse_integer(raw: &str) -> Option<i64> {
    raw.trim().replace('_', "").parse::<i64>().ok()
}

fn lower_comparison(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> Predicate {
    let operator = node.child_by_field_name("operators");
    if operator.is_none() {
        return Predicate::Opaque(ast::text(node, ctx.source).trim().to_string());
    }
    let mut operands = Vec::new();
    let mut operator_text = None;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let kind = child.kind();
        if is_comparison_operator(kind) {
            if operator_text.is_some() {
                return Predicate::Opaque(ast::text(node, ctx.source).trim().to_string());
            }
            operator_text = Some(kind);
        } else if child.is_named() && kind != "comment" {
            operands.push(child);
        }
    }
    let (Some(operator), [left, right]) = (operator_text, operands.as_slice()) else {
        return Predicate::Opaque(ast::text(node, ctx.source).trim().to_string());
    };
    let left_ref = lower_field_ref(*left, env, ctx);
    let right_ref = lower_field_ref(*right, env, ctx);
    match operator {
        "==" => match (left_ref, right_ref) {
            (Some(left), Some(right)) => Predicate::Eq(left, right),
            _ => opaque(node, ctx),
        },
        "!=" => match (left_ref, right_ref) {
            (Some(left), Some(right)) => Predicate::Neq(left, right),
            _ => opaque(node, ctx),
        },
        "in" | "not in" => match left_ref {
            Some(left) => match literal_sequence(*right, ctx.source) {
                Some(values) => {
                    let predicate = Predicate::In(left, values);
                    if operator == "not in" {
                        Predicate::Not(Box::new(predicate))
                    } else {
                        predicate
                    }
                }
                None => opaque(node, ctx),
            },
            None => opaque(node, ctx),
        },
        _ => opaque(node, ctx),
    }
}

fn is_comparison_operator(kind: &str) -> bool {
    matches!(
        kind,
        "==" | "!=" | "<" | "<=" | ">" | ">=" | "<>" | "in" | "not in" | "is" | "is not"
    )
}

fn lower_boolean_operator(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> Predicate {
    let Some(left) = node.child_by_field_name("left") else {
        return opaque(node, ctx);
    };
    let Some(right) = node.child_by_field_name("right") else {
        return opaque(node, ctx);
    };
    let operator = node
        .child_by_field_name("operator")
        .map_or("", |operator| ast::text(operator, ctx.source).trim());
    let left = lower_predicate(left, env, ctx);
    let right = lower_predicate(right, env, ctx);
    match operator {
        "and" => Predicate::And(flatten_and(left, right)),
        "or" => Predicate::Or(flatten_or(left, right)),
        _ => opaque(node, ctx),
    }
}

fn lower_binary_operator(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> Predicate {
    let Some(left) = node.child_by_field_name("left") else {
        return opaque(node, ctx);
    };
    let Some(right) = node.child_by_field_name("right") else {
        return opaque(node, ctx);
    };
    let operator = node
        .child_by_field_name("operator")
        .map_or("", |operator| ast::text(operator, ctx.source).trim());
    let left = lower_predicate(left, env, ctx);
    let right = lower_predicate(right, env, ctx);
    match operator {
        "&" => Predicate::And(flatten_and(left, right)),
        "|" => Predicate::Or(flatten_or(left, right)),
        _ => opaque(node, ctx),
    }
}

fn lower_unary_operator(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> Predicate {
    let operator = node
        .child_by_field_name("operator")
        .map_or("", |operator| ast::text(operator, ctx.source).trim());
    let Some(argument) = node.child_by_field_name("argument") else {
        return opaque(node, ctx);
    };
    if operator == "~" {
        Predicate::Not(Box::new(lower_predicate(argument, env, ctx)))
    } else {
        opaque(node, ctx)
    }
}

fn lower_call_predicate(node: Node<'_>, env: &LocalEnv, ctx: &ModuleCtx<'_>) -> Predicate {
    let Some(function) = ast::call_function(node) else {
        return opaque(node, ctx);
    };
    let Some(callee) = ast::callee_name(node, ctx.source) else {
        return opaque(node, ctx);
    };
    let args = ast::positional_args(node);
    match callee.as_str() {
        "and_" | "and" => Predicate::And(
            args.into_iter()
                .map(|arg| lower_predicate(arg, env, ctx))
                .collect(),
        ),
        "or_" | "or" => Predicate::Or(
            args.into_iter()
                .map(|arg| lower_predicate(arg, env, ctx))
                .collect(),
        ),
        "not_" => match args.first() {
            Some(first) => Predicate::Not(Box::new(lower_predicate(*first, env, ctx))),
            None => opaque(node, ctx),
        },
        "true" | "false" => Predicate::Const(callee == "true"),
        "in_" | "not_in" | "notin_" => lower_in_method(node, function, &callee, env, ctx),
        "is_" | "is_not" => lower_is_method(function, &callee, &args, env, ctx),
        _ => opaque(node, ctx),
    }
}

fn lower_in_method(
    call: Node<'_>,
    function: Node<'_>,
    callee: &str,
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
) -> Predicate {
    let Some((object, _)) = ast::attribute_parts(function, ctx.source) else {
        return opaque(call, ctx);
    };
    let Some(receiver) = lower_field_ref(object, env, ctx) else {
        return opaque(call, ctx);
    };
    let Some(first) = ast::positional_args(call).into_iter().next() else {
        return opaque(call, ctx);
    };
    let Some(values) = literal_sequence(first, ctx.source) else {
        return opaque(call, ctx);
    };
    let predicate = Predicate::In(receiver, values);
    if callee == "in_" {
        predicate
    } else {
        Predicate::Not(Box::new(predicate))
    }
}

fn lower_is_method(
    function: Node<'_>,
    callee: &str,
    args: &[Node<'_>],
    env: &LocalEnv,
    ctx: &ModuleCtx<'_>,
) -> Predicate {
    let Some((object, _)) = ast::attribute_parts(function, ctx.source) else {
        return Predicate::Opaque(ast::text(function, ctx.source).trim().to_string());
    };
    let Some(receiver) = lower_field_ref(object, env, ctx) else {
        return Predicate::Opaque(ast::text(function, ctx.source).trim().to_string());
    };
    let Some(first) = args.first() else {
        return Predicate::Opaque(ast::text(function, ctx.source).trim().to_string());
    };
    if let Some(LiteralValue::Null) = lower_literal_value(*first, ctx.source) {
        let rhs = FieldRef::Literal(LiteralValue::Null);
        if callee == "is_" {
            Predicate::Eq(receiver, rhs)
        } else {
            Predicate::Neq(receiver, rhs)
        }
    } else {
        Predicate::Opaque(ast::text(function, ctx.source).trim().to_string())
    }
}

fn literal_sequence(node: Node<'_>, source: &str) -> Option<Vec<LiteralValue>> {
    let node = ast::unwrap_parentheses(node);
    match node.kind() {
        "list" | "tuple" | "set" => {
            let mut values = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                values.push(lower_literal_value(child, source)?);
            }
            Some(values)
        }
        _ => lower_literal_value(node, source).map(|value| vec![value]),
    }
}

fn flatten_and(left: Predicate, right: Predicate) -> Vec<Predicate> {
    let mut parts = Vec::new();
    push_flattened(left, true, &mut parts);
    push_flattened(right, true, &mut parts);
    parts
}

fn flatten_or(left: Predicate, right: Predicate) -> Vec<Predicate> {
    let mut parts = Vec::new();
    push_flattened(left, false, &mut parts);
    push_flattened(right, false, &mut parts);
    parts
}

fn push_flattened(predicate: Predicate, is_and: bool, parts: &mut Vec<Predicate>) {
    match (is_and, predicate) {
        (true, Predicate::And(items)) | (false, Predicate::Or(items)) => {
            parts.extend(items);
        }
        (_, other) => parts.push(other),
    }
}

fn opaque(node: Node<'_>, ctx: &ModuleCtx<'_>) -> Predicate {
    Predicate::Opaque(ast::text(node, ctx.source).trim().to_string())
}
