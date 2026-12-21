//! Counter-example translation from Z3 models into IR bindings.

use std::collections::BTreeMap;

use authproof_ir::{CounterExample, PolicySpec};

use crate::response::ModelValue;
use crate::solver::SolverError;

/// Base symbolic constants requested from Z3 for every counter-example.
pub(crate) const MODEL_SYMBOLS: &[&str] = &[
    "user_authenticated",
    "user_role",
    "user_org_id",
    "resource_org_id",
    "request_body_org_id",
    "db_bypasses_rls",
];

/// Translate a solver model into a human-readable [`CounterExample`].
pub(crate) fn translate_model(
    model: &BTreeMap<String, ModelValue>,
    policy: &PolicySpec,
) -> Result<CounterExample, SolverError> {
    let user_authenticated = required_bool(model, "user_authenticated")?;
    let user_role_id = required_int(model, "user_role")?;
    let user_role = role_name(policy, user_role_id)?;
    if user_authenticated != (user_role_id != 0) {
        return Err(SolverError::Protocol(format!(
            "model violates authentication invariant: user_authenticated={user_authenticated}, user_role={user_role_id}"
        )));
    }
    let user_org_id = required_positive_int(model, "user_org_id")?;
    let resource_org_id = required_positive_int(model, "resource_org_id")?;
    let request_body_org_id = required_int(model, "request_body_org_id")?;
    let db_bypasses_rls = required_bool(model, "db_bypasses_rls")?;

    let mut extra_bindings = BTreeMap::new();
    extra_bindings.insert(
        "request_body_org_id".to_owned(),
        request_body_org_id.to_string(),
    );
    extra_bindings.insert("db_bypasses_rls".to_owned(), db_bypasses_rls.to_string());

    Ok(CounterExample {
        user_authenticated,
        user_role,
        user_org_id,
        resource_org_id,
        extra_bindings,
    })
}

fn role_name(policy: &PolicySpec, role_id: i64) -> Result<String, SolverError> {
    if role_id == 0 {
        return Ok("anonymous".to_owned());
    }
    let Ok(index) = usize::try_from(role_id) else {
        return Err(SolverError::Protocol(format!(
            "model returned invalid role id {role_id}"
        )));
    };
    if let Some(role) = policy.roles.get(index - 1) {
        return Ok(role.clone());
    }
    if index == policy.roles.len() + 1 {
        return Ok("other_role".to_owned());
    }
    Err(SolverError::Protocol(format!(
        "model returned role id {role_id} outside the policy role domain"
    )))
}

fn required_int(model: &BTreeMap<String, ModelValue>, symbol: &str) -> Result<i64, SolverError> {
    let value = model.get(symbol).ok_or_else(|| {
        SolverError::Protocol(format!("model is missing requested symbol `{symbol}`"))
    })?;
    value.as_i64().ok_or_else(|| {
        SolverError::Protocol(format!(
            "model symbol `{symbol}` is not an integer: {value:?}"
        ))
    })
}

fn required_positive_int(
    model: &BTreeMap<String, ModelValue>,
    symbol: &str,
) -> Result<i64, SolverError> {
    let value = required_int(model, symbol)?;
    if value < 1 {
        return Err(SolverError::Protocol(format!(
            "model symbol `{symbol}` must be positive, got {value}"
        )));
    }
    Ok(value)
}

fn required_bool(model: &BTreeMap<String, ModelValue>, symbol: &str) -> Result<bool, SolverError> {
    let value = model.get(symbol).ok_or_else(|| {
        SolverError::Protocol(format!("model is missing requested symbol `{symbol}`"))
    })?;
    value.as_bool().ok_or_else(|| {
        SolverError::Protocol(format!(
            "model symbol `{symbol}` is not a boolean: {value:?}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use authproof_ir::PolicySpec;

    use super::{MODEL_SYMBOLS, translate_model};
    use crate::response::ModelValue;

    fn policy() -> PolicySpec {
        PolicySpec {
            version: 1,
            roles: vec!["member".to_owned(), "admin".to_owned()],
            admin_role: None,
            role_hierarchy: Vec::new(),
            tenant_tables: Vec::new(),
            route_rules: Vec::new(),
            custom_invariants: Vec::new(),
            custom_guards: Vec::new(),
            trusted_session_gucs: Vec::new(),
        }
    }

    fn model(role: i64) -> BTreeMap<String, ModelValue> {
        let mut model = BTreeMap::new();
        model.insert("user_authenticated".to_owned(), ModelValue::Bool(role != 0));
        model.insert("user_role".to_owned(), ModelValue::Int(role));
        model.insert("user_org_id".to_owned(), ModelValue::Int(1));
        model.insert("resource_org_id".to_owned(), ModelValue::Int(2));
        model.insert("request_body_org_id".to_owned(), ModelValue::Int(2));
        model.insert("db_bypasses_rls".to_owned(), ModelValue::Bool(false));
        model
    }

    #[test]
    fn renders_named_roles_and_extra_bindings() {
        let counter_example = translate_model(&model(1), &policy()).unwrap();
        assert!(counter_example.user_authenticated);
        assert_eq!(counter_example.user_role, "member");
        assert_eq!(counter_example.user_org_id, 1);
        assert_eq!(counter_example.resource_org_id, 2);
        assert_eq!(counter_example.extra_bindings["request_body_org_id"], "2");
        assert_eq!(counter_example.extra_bindings["db_bypasses_rls"], "false");
    }

    #[test]
    fn renders_anonymous_and_other_role() {
        assert_eq!(
            translate_model(&model(0), &policy()).unwrap().user_role,
            "anonymous"
        );
        assert_eq!(
            translate_model(&model(3), &policy()).unwrap().user_role,
            "other_role"
        );
    }

    #[test]
    fn rejects_out_of_domain_roles_and_missing_symbols() {
        assert!(translate_model(&model(9), &policy()).is_err());
        let mut incomplete = model(1);
        for symbol in MODEL_SYMBOLS {
            incomplete.remove(*symbol);
        }
        assert!(translate_model(&incomplete, &policy()).is_err());
    }
}
