//! PostgreSQL function `SECURITY DEFINER` tracking.
//!
//! Functions are identified the way PostgreSQL identifies them: by schema,
//! name, and argument type signature. Bare names are not enough because
//! overloads and schema-qualified functions can exist side by side.

use sqlparser::ast::{
    AlterFunction, AlterFunctionAction, AlterFunctionKind, AlterFunctionOperation, ArgMode,
    CreateFunction, DropFunction, FunctionSecurity, Ident, ObjectName, OperateFunctionArg,
};

/// The identity PostgreSQL uses to resolve a function.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FunctionIdentity {
    pub schema: Option<String>,
    pub name: String,
    pub args: Vec<String>,
}

/// Ordered changes to a function's `SECURITY DEFINER` status.
#[derive(Debug)]
pub(crate) enum FunctionChange {
    SetDefiner {
        function: FunctionIdentity,
        definer: bool,
    },
    Rename {
        from: FunctionIdentity,
        to: String,
    },
}

pub(crate) fn create(function: &CreateFunction, changes: &mut Vec<FunctionChange>) {
    let Some(function_id) = identity(&function.name, function.args.as_deref()) else {
        return;
    };
    if matches!(function.security, Some(FunctionSecurity::Definer)) {
        changes.push(FunctionChange::SetDefiner {
            function: function_id,
            definer: true,
        });
    } else if function.or_replace
        || function.or_alter
        || matches!(function.security, Some(FunctionSecurity::Invoker))
    {
        changes.push(FunctionChange::SetDefiner {
            function: function_id,
            definer: false,
        });
    }
}

pub(crate) fn alter(alter: &AlterFunction, changes: &mut Vec<FunctionChange>) {
    if !matches!(alter.kind, AlterFunctionKind::Function) {
        return;
    }
    let Some(function_id) = identity(&alter.function.name, alter.function.args.as_deref()) else {
        return;
    };
    match &alter.operation {
        AlterFunctionOperation::RenameTo { new_name } => {
            changes.push(FunctionChange::Rename {
                from: function_id,
                to: normalize_ident(new_name),
            });
        }
        AlterFunctionOperation::Actions { actions, .. } => {
            for action in actions {
                if let AlterFunctionAction::Security { security, .. } = action {
                    changes.push(FunctionChange::SetDefiner {
                        function: function_id.clone(),
                        definer: matches!(security, FunctionSecurity::Definer),
                    });
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn drop(function: &DropFunction, changes: &mut Vec<FunctionChange>) {
    for desc in &function.func_desc {
        if let Some(function_id) = identity(&desc.name, desc.args.as_deref()) {
            changes.push(FunctionChange::SetDefiner {
                function: function_id,
                definer: false,
            });
        }
    }
}

fn identity(name: &ObjectName, args: Option<&[OperateFunctionArg]>) -> Option<FunctionIdentity> {
    let parts: Vec<&Ident> = name.0.iter().filter_map(|part| part.as_ident()).collect();
    let last = *parts.last()?;
    let schema = parts
        .len()
        .checked_sub(2)
        .and_then(|index| parts.get(index))
        .map(|ident| normalize_ident(ident));
    let args = args
        .unwrap_or(&[])
        .iter()
        .filter(|arg| !matches!(arg.mode, Some(ArgMode::Out)))
        .map(|arg| canonical_type(&arg.data_type.to_string()))
        .collect();
    Some(FunctionIdentity {
        schema,
        name: normalize_ident(last),
        args,
    })
}

fn normalize_ident(ident: &Ident) -> String {
    if ident.quote_style.is_some() {
        ident.value.clone()
    } else {
        ident.value.to_ascii_lowercase()
    }
}

/// Canonicalize a type name for function identity comparison.
///
/// PostgreSQL resolves function overloads by type OID, so syntax aliases
/// (`int` vs `integer`), typmods (`varchar(10)` vs `varchar(20)`), and
/// unquoted case differences must compare equal. Quoted or schema-qualified
/// names keep their exact spelling because they may refer to user-defined
/// types.
fn canonical_type(raw: &str) -> String {
    let folded = fold_unquoted_type(raw);
    if folded.contains('"') || folded.contains('.') {
        return folded;
    }
    let stripped = strip_typmods(&folded);
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    let (base, arrays) = split_array_suffix(&collapsed);
    let canonical = match builtin_canonical(&base) {
        Some(canonical) => canonical,
        None => base.as_str(),
    };
    format!("{canonical}{arrays}")
}

/// Whether two argument signatures may resolve to the same function.
///
/// Overloads with a different argument count or two different built-in types
/// are distinct; anything involving user-defined types is treated as possibly
/// equal so callers remain conservative.
pub(crate) fn args_may_overlap(left: &[String], right: &[String]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left == right || !definitely_distinct_types(left, right))
}

fn definitely_distinct_types(left: &str, right: &str) -> bool {
    left != right && builtin_type(left).is_some() && builtin_type(right).is_some()
}

fn builtin_type(signature: &str) -> Option<&str> {
    let (base, arrays) = split_array_suffix(signature);
    if !matches!(arrays.as_str(), "" | "[]") {
        return None;
    }
    builtin_canonical(&base)
}

fn fold_unquoted_type(raw: &str) -> String {
    let mut output = String::new();
    let mut in_quotes = false;
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            pending_space = false;
            output.push(ch);
        } else if in_quotes {
            output.push(ch);
        } else if ch.is_whitespace() {
            pending_space = !output.is_empty();
        } else {
            if pending_space {
                output.push(' ');
                pending_space = false;
            }
            output.push(ch.to_ascii_lowercase());
        }
    }
    output
}

fn strip_typmods(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut output = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '(' {
            let close = chars[index + 1..].iter().position(|ch| *ch == ')');
            if let Some(offset) = close {
                let end = index + 1 + offset;
                let modifier: String = chars[index + 1..end].iter().collect();
                if modifier
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || matches!(ch, ',' | ' '))
                {
                    index = end + 1;
                    continue;
                }
            }
        }
        output.push(chars[index]);
        index += 1;
    }
    output
}

fn split_array_suffix(signature: &str) -> (String, String) {
    if let Some(index) = signature.find('[') {
        (
            signature[..index].trim().to_owned(),
            signature[index..].replace(' ', ""),
        )
    } else {
        (signature.trim().to_owned(), String::new())
    }
}

fn builtin_canonical(base: &str) -> Option<&'static str> {
    Some(match base {
        "int" | "int4" | "integer" => "integer",
        "int2" | "smallint" => "smallint",
        "int8" | "bigint" => "bigint",
        "bool" | "boolean" => "boolean",
        "varchar" | "character varying" => "character varying",
        "char" | "character" => "character",
        "decimal" | "numeric" => "numeric",
        "float4" | "real" => "real",
        // Why: `float(p)` maps to `real` or `double precision` depending on the
        // precision, which is stripped before comparison. Treat bare `float`
        // as unknown so rename matching stays conservative.
        "float8" | "double precision" => "double precision",
        "varbit" | "bit varying" => "bit varying",
        "timestamp" | "timestamp without time zone" => "timestamp without time zone",
        "timestamptz" | "timestamp with time zone" => "timestamp with time zone",
        "time" | "time without time zone" => "time without time zone",
        "timetz" | "time with time zone" => "time with time zone",
        "text" => "text",
        "bytea" => "bytea",
        "uuid" => "uuid",
        "date" => "date",
        "json" => "json",
        "jsonb" => "jsonb",
        "inet" => "inet",
        "cidr" => "cidr",
        "macaddr" => "macaddr",
        "void" => "void",
        "record" => "record",
        "trigger" => "trigger",
        _ => return None,
    })
}
