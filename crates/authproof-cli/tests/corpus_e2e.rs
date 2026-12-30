//! End-to-end verification of every fixture in `tests/corpus`.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use authproof_ir::{CounterExample, PolicySpec, VerificationOutcome};
use authproof_parse::parse_workspace;
use authproof_smt::verify_workspace;

const EXPECTED_VIOLATIONS: &[(&str, &str)] = &[
    ("vuln_01_missing_org_filter_invoice_get", "tenant-isolation"),
    (
        "vuln_02_missing_admin_role_delete_subscription",
        "role-enforcement",
    ),
    ("vuln_03_unauthenticated_tenant_data", "authentication"),
    ("vuln_04_tenant_id_from_request_body", "tenant-isolation"),
    (
        "vuln_05_missing_tenant_predicate_status_filter",
        "tenant-isolation",
    ),
    ("vuln_06_missing_rls_enable", "rls-required"),
    ("vuln_07_service_role_bypasses_rls", "rls-bypass"),
    ("vuln_08_permissive_rls_policy", "rls-permissive"),
    (
        "vuln_09_update_missing_owner_and_org_filter",
        "tenant-isolation",
    ),
    ("vuln_10_router_missing_auth_nested_admin", "authentication"),
];

#[test]
fn corpus_matches_ground_truth() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/corpus");
    let mut fixtures: Vec<PathBuf> = fs::read_dir(&corpus)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    fixtures.sort();
    assert_eq!(fixtures.len(), 20, "expected 20 corpus fixtures");

    let started = Instant::now();
    let mut rows = Vec::new();
    let mut safe_count = 0_usize;
    let mut violation_count = 0_usize;

    for fixture in &fixtures {
        let name = fixture.file_name().unwrap().to_string_lossy().into_owned();
        let policy_source = fs::read_to_string(fixture.join("authproof.yaml")).unwrap();
        let policy = PolicySpec::from_str(&policy_source).unwrap();
        let workspace = parse_workspace(fixture, &policy).unwrap();
        let report = verify_workspace(&workspace, &policy).unwrap();
        assert_eq!(report.verdicts.len(), 1, "{name}: expected 1 endpoint");
        let verdict = &report.verdicts[0];
        let expected_rule = expected_rule_for(&name);

        match (&verdict.outcome, expected_rule) {
            (
                VerificationOutcome::ProvenViolation {
                    rule_id,
                    summary,
                    counter_example,
                    smt_trace,
                    ..
                },
                Some(expected),
            ) => {
                assert_eq!(rule_id, expected, "{name}: wrong violated rule");
                assert!(!summary.is_empty(), "{name}: empty summary");
                assert!(
                    smt_trace.contains("(check-sat)"),
                    "{name}: SMT trace must include check-sat"
                );
                assert_counter_example(&name, expected, counter_example);
                violation_count += 1;
                rows.push((
                    name,
                    verdict.endpoint_id.clone(),
                    "PROVEN_VIOLATION",
                    rule_id.clone(),
                ));
            }
            (VerificationOutcome::ProvenSafe, None) => {
                safe_count += 1;
                rows.push((
                    name,
                    verdict.endpoint_id.clone(),
                    "PROVEN_SAFE",
                    "-".to_owned(),
                ));
            }
            (outcome, expected) => {
                panic!("{name}: unexpected outcome {outcome:?}; expected {expected:?}");
            }
        }
    }

    assert_eq!(safe_count, 10, "all 10 safe fixtures must be proven safe");
    assert_eq!(
        violation_count, 10,
        "all 10 vulnerable fixtures must be proven vulnerable"
    );
    let elapsed_ms = started.elapsed().as_millis();

    println!();
    println!(
        "{:<52} {:<36} {:<18} RULE",
        "FIXTURE", "ENDPOINT", "OUTCOME"
    );
    println!("{}", "-".repeat(124));
    for (fixture, endpoint, outcome, rule) in &rows {
        println!("{fixture:<52} {endpoint:<36} {outcome:<18} {rule}");
    }
    println!("{}", "-".repeat(124));
    println!(
        "20/20 corpus fixtures passed: {violation_count} violations, {safe_count} safe, 0 false positives in {elapsed_ms} ms"
    );
}

fn expected_rule_for(fixture: &str) -> Option<&'static str> {
    EXPECTED_VIOLATIONS
        .iter()
        .find(|(name, _)| *name == fixture)
        .map(|(_, rule)| *rule)
}

fn assert_counter_example(fixture: &str, rule: &str, counter_example: &CounterExample) {
    assert!(
        counter_example.user_org_id >= 1,
        "{fixture}: org ids must be positive"
    );
    assert!(
        counter_example.resource_org_id >= 1,
        "{fixture}: resource org ids must be positive"
    );
    match rule {
        "authentication" => {
            assert!(
                !counter_example.user_authenticated,
                "{fixture}: unauthenticated counter-example expected"
            );
            assert_eq!(counter_example.user_role, "anonymous", "{fixture}");
        }
        "role-enforcement" => {
            assert!(counter_example.user_authenticated, "{fixture}");
            assert_ne!(counter_example.user_role, "admin", "{fixture}");
            assert_eq!(counter_example.user_role, "member", "{fixture}");
        }
        "tenant-isolation" => {
            assert!(counter_example.user_authenticated, "{fixture}");
            assert_ne!(
                counter_example.user_org_id, counter_example.resource_org_id,
                "{fixture}: tenant isolation counter-example must cross organizations"
            );
            if fixture == "vuln_04_tenant_id_from_request_body" {
                let body_org = counter_example
                    .extra_bindings
                    .get("request_body_org_id")
                    .expect("request_body_org_id binding");
                let body_org: i64 = body_org.parse().expect("integer body org id");
                assert_ne!(
                    body_org, counter_example.user_org_id,
                    "{fixture}: spoofed body org id must differ from user org id"
                );
            }
        }
        "rls-bypass" => assert_eq!(
            counter_example
                .extra_bindings
                .get("db_bypasses_rls")
                .map(String::as_str),
            Some("true"),
            "{fixture}: rls-bypass counter-example must bypass RLS"
        ),
        "rls-required" | "rls-permissive" => {
            assert_eq!(
                counter_example
                    .extra_bindings
                    .get("db_bypasses_rls")
                    .map(String::as_str),
                Some("false"),
                "{fixture}: RLS check runs with RLS not bypassed"
            );
        }
        other => panic!("{fixture}: unexpected rule {other}"),
    }
}
