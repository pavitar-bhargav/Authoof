//! Validates the ground-truth corpus layout, policies, and expected outcomes.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use authproof_ir::PolicySpec;
use serde_json::Value;

const EXPECTED_FIXTURES: [&str; 20] = [
    "vuln_01_missing_org_filter_invoice_get",
    "vuln_02_missing_admin_role_delete_subscription",
    "vuln_03_unauthenticated_tenant_data",
    "vuln_04_tenant_id_from_request_body",
    "vuln_05_missing_tenant_predicate_status_filter",
    "vuln_06_missing_rls_enable",
    "vuln_07_service_role_bypasses_rls",
    "vuln_08_permissive_rls_policy",
    "vuln_09_update_missing_owner_and_org_filter",
    "vuln_10_router_missing_auth_nested_admin",
    "safe_01_sqlalchemy2_select_scoped",
    "safe_02_sqlalchemy1_query_filter_scoped",
    "safe_03_role_gated_admin_route",
    "safe_04_router_level_admin_dependency",
    "safe_05_tenant_filter_helper_function",
    "safe_06_public_catalog_endpoint",
    "safe_07_postgres_rls_enforced",
    "safe_08_compound_and_predicate",
    "safe_09_filter_by_scoped_lookup",
    "safe_10_multi_role_allowed_endpoint",
];

const REQUIRED_FILES: [&str; 4] = ["app.py", "schema.sql", "authproof.yaml", "expected.json"];
const VALID_METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "ANY"];
const VALID_OUTCOMES: [&str; 3] = ["proven_safe", "proven_violation", "unmodeled"];
const VALID_RULES: [&str; 6] = [
    "authentication",
    "role-enforcement",
    "tenant-isolation",
    "rls-required",
    "rls-bypass",
    "rls-permissive",
];

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus")
}

#[test]
fn corpus_contains_exactly_the_expected_fixtures() {
    let mut actual: Vec<String> = fs::read_dir(corpus_root())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    actual.sort();

    let mut expected: Vec<String> = EXPECTED_FIXTURES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    expected.sort();

    assert_eq!(actual, expected);
}

#[test]
fn every_fixture_has_required_files_and_valid_policy() {
    for fixture in EXPECTED_FIXTURES {
        let dir = corpus_root().join(fixture);
        for file in REQUIRED_FILES {
            let path = dir.join(file);
            let metadata = fs::metadata(&path)
                .unwrap_or_else(|error| panic!("{}: missing {file}: {error}", dir.display()));
            assert!(metadata.is_file(), "{} is not a file", path.display());
            assert!(metadata.len() > 0, "{} is empty", path.display());
        }

        let policy_text = fs::read_to_string(dir.join("authproof.yaml")).unwrap();
        PolicySpec::from_str(&policy_text)
            .unwrap_or_else(|error| panic!("{fixture}: invalid authproof.yaml: {error}"));
    }
}

#[test]
fn every_expected_json_matches_corpus_conventions() {
    for fixture in EXPECTED_FIXTURES {
        let dir = corpus_root().join(fixture);
        let text = fs::read_to_string(dir.join("expected.json")).unwrap();
        let document: Value = serde_json::from_str(&text)
            .unwrap_or_else(|error| panic!("{fixture}: invalid expected.json: {error}"));

        assert_eq!(document["fixture"].as_str(), Some(fixture));
        assert!(
            document["description"]
                .as_str()
                .is_some_and(|d| !d.trim().is_empty())
        );

        let entries = document["expected"]
            .as_array()
            .unwrap_or_else(|| panic!("{fixture}: expected must be an array"));
        assert!(!entries.is_empty(), "{fixture}: expected list is empty");

        let mut seen_endpoints = BTreeSet::new();
        for entry in entries {
            let method = entry["method"]
                .as_str()
                .unwrap_or_else(|| panic!("{fixture}: entry missing method"));
            let path = entry["path"]
                .as_str()
                .unwrap_or_else(|| panic!("{fixture}: entry missing path"));
            let endpoint_id = entry["endpoint_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{fixture}: entry missing endpoint_id"));

            assert!(VALID_METHODS.contains(&method));
            assert!(
                path.starts_with('/'),
                "{fixture}: path {path} is not absolute"
            );
            assert_eq!(endpoint_id, format!("{method} {path}"));
            assert!(
                seen_endpoints.insert(endpoint_id.to_owned()),
                "{fixture}: duplicate endpoint {endpoint_id}"
            );

            let outcome = entry["outcome"]
                .as_str()
                .unwrap_or_else(|| panic!("{fixture}: entry missing outcome"));
            assert!(VALID_OUTCOMES.contains(&outcome));

            if fixture.starts_with("vuln_") {
                assert_eq!(outcome, "proven_violation", "{fixture}: {endpoint_id}");
                let rule_id = entry["rule_id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{fixture}: violation missing rule_id"));
                assert!(VALID_RULES.contains(&rule_id));
                assert!(
                    entry["summary"]
                        .as_str()
                        .is_some_and(|summary| !summary.trim().is_empty())
                );
            } else {
                assert!(fixture.starts_with("safe_"));
                assert_eq!(outcome, "proven_safe", "{fixture}: {endpoint_id}");
            }
        }
    }
}
