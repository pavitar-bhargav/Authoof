//! Policy parsing, strictness, and semantic validation tests.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::str::FromStr;

use authproof_ir::{
    HttpMethod, PolicyError, PolicySpec, PolicyValidationError, SUPPORTED_POLICY_VERSION,
};

const VALID_POLICY: &str = r#"
version: 1
roles:
  - member
  - admin
admin_role: admin
role_hierarchy:
  - role: admin
    inherits: [member]
tenant_tables:
  - table: invoices
    tenant_column: org_id
    owner_column: owner_id
    require_rls: true
  - table: notes
    tenant_column: org_id
    require_rls: false
route_rules:
  - path: /api/invoices/*
    methods: [GET, POST]
    required_roles: [member, admin]
  - path: /api/catalog
    methods: [GET]
    allow_public: true
custom_invariants:
  - id: billing-admin-only
    description: Only admins may cancel subscriptions.
    expression: "DELETE /api/billing/subscription requires role admin"
"#;

fn validation_error(yaml: &str) -> PolicyValidationError {
    match PolicySpec::from_str(yaml).unwrap_err() {
        PolicyError::Validation(error) => error,
        PolicyError::Parse(error) => {
            panic!("expected validation error, got parse error: {error}")
        }
    }
}

fn assert_unknown_field_rejected(yaml: &str, field: &str) {
    match PolicySpec::from_str(yaml).unwrap_err() {
        PolicyError::Parse(error) => {
            let message = error.to_string();
            assert!(
                message.contains("unknown field") && message.contains(field),
                "unexpected parse error: {message}"
            );
        }
        PolicyError::Validation(error) => {
            panic!("expected unknown-field parse error, got validation error: {error}")
        }
    }
}

#[test]
fn parses_and_validates_full_policy() {
    let spec = PolicySpec::from_str(VALID_POLICY).unwrap();

    assert_eq!(spec.version, SUPPORTED_POLICY_VERSION);
    assert_eq!(spec.roles, ["member", "admin"]);
    assert_eq!(spec.admin_role.as_deref(), Some("admin"));
    assert_eq!(spec.role_hierarchy.len(), 1);
    assert_eq!(spec.role_hierarchy[0].role, "admin");
    assert_eq!(spec.role_hierarchy[0].inherits, ["member"]);
    assert_eq!(spec.tenant_tables.len(), 2);
    assert_eq!(spec.tenant_tables[0].table, "invoices");
    assert_eq!(spec.tenant_tables[0].tenant_column, "org_id");
    assert_eq!(
        spec.tenant_tables[0].owner_column.as_deref(),
        Some("owner_id")
    );
    assert!(spec.tenant_tables[0].require_rls);
    assert_eq!(spec.tenant_tables[1].table, "notes");
    assert_eq!(spec.tenant_tables[1].owner_column, None);
    assert!(!spec.tenant_tables[1].require_rls);
    assert_eq!(spec.route_rules.len(), 2);
    assert_eq!(spec.route_rules[0].path, "/api/invoices/*");
    assert_eq!(
        spec.route_rules[0].methods,
        [HttpMethod::Get, HttpMethod::Post]
    );
    assert_eq!(spec.route_rules[0].required_roles, ["member", "admin"]);
    assert!(!spec.route_rules[0].allow_public);
    assert!(spec.route_rules[1].allow_public);
    assert_eq!(spec.custom_invariants.len(), 1);
    assert_eq!(spec.custom_invariants[0].id, "billing-admin-only");
}

#[test]
fn parses_minimal_policy_with_defaults() {
    let spec = PolicySpec::from_str("version: 1\nroles: [member]\n").unwrap();

    assert_eq!(spec.roles, ["member"]);
    assert_eq!(spec.admin_role, None);
    assert_eq!(spec.role_hierarchy, []);
    assert_eq!(spec.tenant_tables, []);
    assert_eq!(spec.route_rules, []);
    assert_eq!(spec.custom_invariants, []);
}

#[test]
fn policy_roundtrips_through_json_and_yaml() {
    let spec = PolicySpec::from_str(VALID_POLICY).unwrap();

    let json = serde_json::to_string(&spec).unwrap();
    let from_json: PolicySpec = serde_json::from_str(&json).unwrap();
    assert_eq!(from_json, spec);

    let yaml = serde_yaml::to_string(&spec).unwrap();
    let from_yaml: PolicySpec = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(from_yaml, spec);
    from_yaml.validate().unwrap();
}

#[test]
fn from_str_trait_matches_inherent_parser() {
    let source = "version: 1\nroles: [member]\n";

    let inherent = PolicySpec::from_str(source).unwrap();
    let via_trait = <PolicySpec as FromStr>::from_str(source).unwrap();

    assert_eq!(inherent, via_trait);
}

#[test]
fn rejects_unknown_top_level_field() {
    assert_unknown_field_rejected(
        "version: 1\nroles: [member]\ntenant_tables_typo: []\n",
        "tenant_tables_typo",
    );
}

#[test]
fn rejects_unknown_nested_fields() {
    let cases = [
        (
            "version: 1\nroles: [member]\ntenant_tables:\n  - table: invoices\n    tenant_column: org_id\n    owner_colum: owner_id\n",
            "owner_colum",
        ),
        (
            "version: 1\nroles: [member]\nroute_rules:\n  - path: /api/x\n    methods: [GET]\n    required_role: [member]\n",
            "required_role",
        ),
        (
            "version: 1\nroles: [member, admin]\nrole_hierarchy:\n  - role: admin\n    inherit: [member]\n",
            "inherit",
        ),
        (
            "version: 1\nroles: [member]\ncustom_invariants:\n  - id: x\n    description: d\n    expr: e\n",
            "expr",
        ),
    ];

    for (yaml, field) in cases {
        assert_unknown_field_rejected(yaml, field);
    }
}

#[test]
fn rejects_missing_required_fields() {
    match PolicySpec::from_str("version: 1\n").unwrap_err() {
        PolicyError::Parse(error) => {
            assert!(error.to_string().contains("missing field `roles`"));
        }
        PolicyError::Validation(error) => panic!("expected parse error, got {error}"),
    }

    let missing_methods = "version: 1\nroles: [member]\nroute_rules:\n  - path: /api/x\n    required_roles: [member]\n";
    match PolicySpec::from_str(missing_methods).unwrap_err() {
        PolicyError::Parse(error) => {
            assert!(error.to_string().contains("missing field `methods`"));
        }
        PolicyError::Validation(error) => panic!("expected parse error, got {error}"),
    }
}

#[test]
fn rejects_invalid_role_declarations() {
    assert_eq!(
        validation_error("version: 1\nroles: []\n"),
        PolicyValidationError::EmptyRoles
    );
    assert_eq!(
        validation_error("version: 1\nroles: [member, member]\n"),
        PolicyValidationError::DuplicateRole {
            role: "member".to_owned()
        }
    );
    assert_eq!(
        validation_error("version: 1\nroles: [member]\nadmin_role: owner\n"),
        PolicyValidationError::UnknownAdminRole {
            role: "owner".to_owned()
        }
    );
    assert_eq!(
        validation_error("version: 2\nroles: [member]\n"),
        PolicyValidationError::UnsupportedVersion {
            found: 2,
            supported: SUPPORTED_POLICY_VERSION
        }
    );
}

#[test]
fn rejects_invalid_role_hierarchy() {
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nrole_hierarchy:\n  - role: admin\n    inherits: [member]\n"
        ),
        PolicyValidationError::UnknownHierarchyRole {
            role: "admin".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nrole_hierarchy:\n  - role: member\n    inherits: [admin]\n"
        ),
        PolicyValidationError::UnknownInheritedRole {
            role: "member".to_owned(),
            inherited: "admin".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nrole_hierarchy:\n  - role: member\n    inherits: [member]\n"
        ),
        PolicyValidationError::SelfInheritance {
            role: "member".to_owned()
        }
    );
}

#[test]
fn rejects_invalid_tenant_table_rules() {
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\ntenant_tables:\n  - table: invoices\n    tenant_column: org_id\n  - table: invoices\n    tenant_column: org_id\n"
        ),
        PolicyValidationError::DuplicateTableRule {
            table: "invoices".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\ntenant_tables:\n  - table: invoices\n    tenant_column: \" \"\n"
        ),
        PolicyValidationError::EmptyTenantColumn {
            table: "invoices".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\ntenant_tables:\n  - table: invoices\n    tenant_column: org_id\n    owner_column: \"\"\n"
        ),
        PolicyValidationError::EmptyOwnerColumn {
            table: "invoices".to_owned()
        }
    );
}

#[test]
fn rejects_unknown_role_in_route_rule() {
    let yaml = "version: 1\nroles: [member]\nroute_rules:\n  - path: /api/admin/*\n    methods: [GET]\n    required_roles: [admin]\n";

    assert_eq!(
        validation_error(yaml),
        PolicyValidationError::UnknownRouteRole {
            path: "/api/admin/*".to_owned(),
            role: "admin".to_owned()
        }
    );
}

#[test]
fn rejects_invalid_route_rule_shapes() {
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nroute_rules:\n  - path: /api/x\n    methods: [GET]\n    allow_public: true\n    required_roles: [member]\n"
        ),
        PolicyValidationError::RouteRuleConflictingPublic {
            path: "/api/x".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nroute_rules:\n  - path: /api/x\n    methods: [GET]\n"
        ),
        PolicyValidationError::RouteRuleMissingAuthorization {
            path: "/api/x".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nroute_rules:\n  - path: /api/x\n    methods: []\n    required_roles: [member]\n"
        ),
        PolicyValidationError::EmptyRouteMethods {
            path: "/api/x".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nroute_rules:\n  - path: api/x\n    methods: [GET]\n    required_roles: [member]\n"
        ),
        PolicyValidationError::RoutePathNotAbsolute {
            path: "api/x".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\nroute_rules:\n  - path: \"\"\n    methods: [GET]\n    required_roles: [member]\n"
        ),
        PolicyValidationError::EmptyRoutePath { index: 0 }
    );
}

#[test]
fn rejects_invalid_custom_invariants() {
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\ncustom_invariants:\n  - id: dup\n    description: first\n    expression: a\n  - id: dup\n    description: second\n    expression: b\n"
        ),
        PolicyValidationError::DuplicateInvariant {
            id: "dup".to_owned()
        }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\ncustom_invariants:\n  - id: x\n    description: \"\"\n    expression: a\n"
        ),
        PolicyValidationError::IncompleteInvariant { id: "x".to_owned() }
    );
    assert_eq!(
        validation_error(
            "version: 1\nroles: [member]\ncustom_invariants:\n  - id: \"\"\n    description: d\n    expression: a\n"
        ),
        PolicyValidationError::EmptyInvariantId
    );
}
