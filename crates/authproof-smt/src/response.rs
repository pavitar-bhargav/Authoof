//! SMT-LIB2 S-expression response parsing for the persistent Z3 worker.

use std::collections::BTreeMap;
use std::fmt;

/// A parsed SMT-LIB2 S-expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SExpr {
    Atom(String),
    StringLit(String),
    List(Vec<SExpr>),
}

impl fmt::Display for SExpr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Atom(atom) => formatter.write_str(atom),
            Self::StringLit(text) => write!(formatter, "\"{}\"", text.replace('"', "\"\"")),
            Self::List(items) => {
                formatter.write_str("(")?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(" ")?;
                    }
                    write!(formatter, "{item}")?;
                }
                formatter.write_str(")")
            }
        }
    }
}

/// Result of parsing one complete top-level expression from a stream prefix.
///
/// `Ok(None)` means the buffer ends in the middle of an expression and the
/// caller should read more solver output.
pub(crate) fn parse_prefix(input: &str) -> Result<Option<(SExpr, usize)>, String> {
    let mut parser = Parser { input, pos: 0 };
    parser.skip_trivia();
    if parser.pos >= input.len() {
        return Ok(None);
    }
    match parser.parse_expr()? {
        Some(expr) => Ok(Some((expr, parser.pos))),
        None => Ok(None),
    }
}

#[cfg(test)]
pub(crate) fn parse_single(input: &str) -> Result<SExpr, String> {
    let Some((expr, end)) = parse_prefix(input)? else {
        return Err(format!("incomplete solver response: {input:?}"));
    };
    let mut parser = Parser { input, pos: end };
    parser.skip_trivia();
    if parser.pos < input.len() {
        return Err(format!("unexpected trailing solver output: {input:?}"));
    }
    Ok(expr)
}

/// The answer to a single `(check-sat)` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckStatus {
    Sat,
    Unsat,
    Unknown,
}

pub(crate) fn parse_check_status(expr: &SExpr) -> Result<CheckStatus, String> {
    match expr {
        SExpr::Atom(atom) => match atom.as_str() {
            "sat" => Ok(CheckStatus::Sat),
            "unsat" => Ok(CheckStatus::Unsat),
            "unknown" => Ok(CheckStatus::Unknown),
            other => Err(format!("unexpected check-sat response: {other}")),
        },
        SExpr::List(items) if is_error_list(items) => Err(error_message(items)),
        other => Err(format!("unexpected check-sat response: {other}")),
    }
}

/// A concrete value from a `(get-value ...)` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModelValue {
    Int(i64),
    Bool(bool),
    String(String),
    Other(String),
}

impl ModelValue {
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
}

/// Parse a `(get-value ...)` response into symbol-to-value bindings.
pub(crate) fn parse_model(expr: &SExpr) -> Result<BTreeMap<String, ModelValue>, String> {
    let SExpr::List(bindings) = expr else {
        return Err(format!("expected get-value list, got: {expr}"));
    };
    if is_error_list(bindings) {
        return Err(error_message(bindings));
    }
    let mut model = BTreeMap::new();
    for binding in bindings {
        let SExpr::List(pair) = binding else {
            return Err(format!("expected binding pair, got: {binding}"));
        };
        let [SExpr::Atom(name), value] = pair.as_slice() else {
            return Err(format!("expected (symbol value) binding, got: {binding}"));
        };
        let value = parse_model_value(value)?;
        if model.insert(name.clone(), value).is_some() {
            return Err(format!("duplicate model binding for {name}"));
        }
    }
    Ok(model)
}

pub(crate) fn error_message(items: &[SExpr]) -> String {
    items
        .get(1)
        .map_or_else(|| "unknown z3 error".to_owned(), ToString::to_string)
}

pub(crate) fn is_error_list(items: &[SExpr]) -> bool {
    matches!(items.first(), Some(SExpr::Atom(atom)) if atom == "error")
}

fn parse_model_value(expr: &SExpr) -> Result<ModelValue, String> {
    match expr {
        SExpr::Atom(atom) => match atom.as_str() {
            "true" => Ok(ModelValue::Bool(true)),
            "false" => Ok(ModelValue::Bool(false)),
            other => other.parse::<i64>().map_or_else(
                |_| Ok(ModelValue::Other((*expr).to_string())),
                |number| Ok(ModelValue::Int(number)),
            ),
        },
        SExpr::StringLit(text) => Ok(ModelValue::String(text.clone())),
        SExpr::List(items) => {
            if items.len() == 2 {
                if let (SExpr::Atom(operator), SExpr::Atom(number)) = (&items[0], &items[1]) {
                    if operator == "-" {
                        let magnitude: i128 = number
                            .parse()
                            .map_err(|_| format!("invalid negative integer: {expr}"))?;
                        let signed = -magnitude;
                        let value = i64::try_from(signed)
                            .map_err(|_| format!("integer out of range: {expr}"))?;
                        return Ok(ModelValue::Int(value));
                    }
                }
            }
            Ok(ModelValue::Other(expr.to_string()))
        }
    }
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.pos += character.len_utf8();
        Some(character)
    }

    fn skip_trivia(&mut self) {
        loop {
            while matches!(self.peek(), Some(character) if character.is_whitespace()) {
                self.bump();
            }
            if self.peek() == Some(';') {
                while let Some(character) = self.bump() {
                    if character == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_expr(&mut self) -> Result<Option<SExpr>, String> {
        self.skip_trivia();
        match self.peek() {
            None => Ok(None),
            Some('(') => self.parse_list(),
            Some(')') => Err(format!("unexpected ')' at byte {}", self.pos)),
            Some('"') => self.parse_string().map(|value| value.map(SExpr::StringLit)),
            Some('|') => self
                .parse_quoted_symbol()
                .map(|value| value.map(SExpr::Atom)),
            Some(_) => Ok(self.parse_atom().map(SExpr::Atom)),
        }
    }

    fn parse_list(&mut self) -> Result<Option<SExpr>, String> {
        self.bump();
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            match self.peek() {
                None => return Ok(None),
                Some(')') => {
                    self.bump();
                    return Ok(Some(SExpr::List(items)));
                }
                Some(_) => {
                    let Some(item) = self.parse_expr()? else {
                        return Ok(None);
                    };
                    items.push(item);
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<Option<String>, String> {
        self.bump();
        let mut value = String::new();
        loop {
            let Some(character) = self.bump() else {
                return Ok(None);
            };
            if character == '"' {
                if self.peek() == Some('"') {
                    self.bump();
                    value.push('"');
                } else {
                    return Ok(Some(value));
                }
            } else {
                value.push(character);
            }
        }
    }

    fn parse_quoted_symbol(&mut self) -> Result<Option<String>, String> {
        self.bump();
        let mut value = String::new();
        loop {
            let Some(character) = self.bump() else {
                return Ok(None);
            };
            if character == '|' {
                return Ok(Some(value));
            }
            if character == '\\' {
                let Some(escaped) = self.bump() else {
                    return Ok(None);
                };
                value.push(escaped);
            } else {
                value.push(character);
            }
        }
    }

    fn parse_atom(&mut self) -> Option<String> {
        let start = self.pos;
        while let Some(character) = self.peek() {
            if character.is_whitespace() || matches!(character, '(' | ')' | ';' | '"' | '|') {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            None
        } else {
            Some(self.input[start..self.pos].to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CheckStatus, ModelValue, SExpr, parse_check_status, parse_model, parse_prefix, parse_single,
    };

    #[test]
    fn parses_status_atoms() {
        let sat = parse_single("sat\n").unwrap();
        assert_eq!(parse_check_status(&sat).unwrap(), CheckStatus::Sat);
        let unsat = parse_single("unsat\n").unwrap();
        assert_eq!(parse_check_status(&unsat).unwrap(), CheckStatus::Unsat);
        let unknown = parse_single("unknown\n").unwrap();
        assert_eq!(parse_check_status(&unknown).unwrap(), CheckStatus::Unknown);
    }

    #[test]
    fn parses_negative_integers_and_quoted_strings() {
        let response = parse_single(
            "((user_role 2) (delta (- 1)) (name \"a\"\"b\") (flag true) (weird (- 42)))\n",
        )
        .unwrap();
        let model = parse_model(&response).unwrap();
        assert_eq!(model.get("user_role"), Some(&ModelValue::Int(2)));
        assert_eq!(model.get("delta"), Some(&ModelValue::Int(-1)));
        assert_eq!(model.get("weird"), Some(&ModelValue::Int(-42)));
        assert_eq!(
            model.get("name"),
            Some(&ModelValue::String("a\"b".to_owned()))
        );
        assert_eq!(model.get("flag"), Some(&ModelValue::Bool(true)));
    }

    #[test]
    fn reports_incomplete_prefix_until_closed() {
        assert!(parse_prefix("(get-value (").unwrap().is_none());
        let (expr, consumed) = parse_prefix("(get-value ((x 1)))\nnext").unwrap().unwrap();
        assert_eq!(expr.to_string(), "(get-value ((x 1)))");
        assert_eq!(consumed, 19);
        assert!(parse_single("(get-value (").is_err());
    }

    #[test]
    fn parses_error_responses() {
        let expr: SExpr = parse_single("(error \"line 3 column 4: bad\")").unwrap();
        let error = parse_check_status(&expr).unwrap_err();
        assert!(error.contains("line 3 column 4: bad"));
    }

    #[test]
    fn comments_and_whitespace_are_ignored() {
        let expr = parse_single("; comment\n  sat ; trailing\n").unwrap();
        assert_eq!(expr, SExpr::Atom("sat".to_owned()));
    }
}
