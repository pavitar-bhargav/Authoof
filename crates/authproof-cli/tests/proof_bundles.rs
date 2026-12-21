//! Integration tests for Ed25519 proof bundles and offline verification.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::tempdir;

use common::{
    SAFE_FIXTURE, VULN_FIXTURE, authoof, code, copy_corpus_files, git, init_git_repo, run, stderr,
    stdout,
};

fn clean_repo(dir: &Path, fixture: &str) {
    fs::create_dir_all(dir).unwrap();
    copy_corpus_files(dir, fixture);
    init_git_repo(dir);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "initial"]);
}

fn keygen(dir: &Path) -> (PathBuf, PathBuf) {
    let private = dir.join("keys/private.key");
    let public = dir.join("keys/public.key");
    let output = run(authoof()
        .arg("keygen")
        .arg("--out-private")
        .arg(&private)
        .arg("--out-public")
        .arg(&public));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("Wrote private key"));
    assert!(stdout(&output).contains("Wrote public key"));
    (private, public)
}

fn prove(repo: &Path, private_key: &Path, bundle: &Path) -> Value {
    let output = run(authoof()
        .arg("prove")
        .arg(repo)
        .arg("--key")
        .arg(private_key)
        .arg("--out")
        .arg(bundle));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("Wrote signed proof bundle"));
    serde_json::from_str(&fs::read_to_string(bundle).unwrap()).unwrap()
}

fn verify(bundle: &Path, public_key: &Path) -> std::process::Output {
    run(authoof()
        .arg("verify-bundle")
        .arg(bundle)
        .arg("--public-key")
        .arg(public_key))
}

#[test]
fn keygen_prove_and_offline_verify_succeed() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    clean_repo(&repo, SAFE_FIXTURE);
    let (private_key, public_key) = keygen(temp.path());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private_mode = fs::metadata(&private_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(private_mode, 0o600, "private key must be mode 0600");
        let public_mode = fs::metadata(&public_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(public_mode, 0o644, "public key should be world-readable");
    }
    let private_bytes = base64::engine::general_purpose::STANDARD
        .decode(fs::read_to_string(&private_key).unwrap().trim())
        .unwrap();
    assert_eq!(private_bytes.len(), 32);
    let public_bytes = base64::engine::general_purpose::STANDARD
        .decode(fs::read_to_string(&public_key).unwrap().trim())
        .unwrap();
    assert_eq!(public_bytes.len(), 32);

    let bundle_path = temp.path().join("out/proof-bundle.json");
    let bundle = prove(&repo, &private_key, &bundle_path);
    let payload = &bundle["payload"];
    assert_eq!(payload["schema_version"], json!(1));
    assert_eq!(payload["tool_version"], json!(env!("CARGO_PKG_VERSION")));
    let generated_at = payload["generated_at"].as_str().unwrap();
    assert!(generated_at.ends_with('Z'));
    assert_eq!(generated_at.len(), 20);
    assert_eq!(
        payload["git"]["commit_sha"],
        json!(git(&repo, &["rev-parse", "HEAD"]).trim())
    );
    assert_eq!(payload["git"]["dirty"], json!(false));
    let policy_bytes = fs::read(repo.join("authproof.yaml")).unwrap();
    assert_eq!(
        payload["policy_sha256"],
        json!(hex::encode(Sha256::digest(&policy_bytes)))
    );

    let endpoints = payload["endpoints"].as_array().unwrap();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(
        endpoints[0]["endpoint_id"],
        json!("GET /api/invoices/{invoice_id}")
    );
    assert_eq!(endpoints[0]["file"], json!("app.py"));
    assert_eq!(endpoints[0]["line"], json!(52));
    assert_eq!(endpoints[0]["verdict"], json!("proven_safe"));
    assert!(endpoints[0]["rule_id"].is_null());
    let smt2_sha256 = endpoints[0]["smt2_sha256"].as_str().unwrap();
    assert_eq!(smt2_sha256.len(), 64);
    assert!(
        smt2_sha256
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    );
    assert_eq!(
        payload["summary"],
        json!({"proven_safe": 1, "violations": 0, "unmodeled": 0, "total": 1})
    );

    let signature = bundle["signature"].as_str().unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(signature)
            .unwrap()
            .len(),
        64
    );
    let expected_fingerprint = format!("sha256:{}", hex::encode(Sha256::digest(&public_bytes)));
    assert_eq!(
        bundle["public_key_fingerprint"],
        json!(expected_fingerprint)
    );

    let offline = temp.path().join("offline");
    fs::create_dir_all(&offline).unwrap();
    fs::copy(&bundle_path, offline.join("proof-bundle.json")).unwrap();
    fs::copy(&public_key, offline.join("public.key")).unwrap();
    let mut command = authoof();
    command
        .current_dir(&offline)
        .arg("verify-bundle")
        .arg("proof-bundle.json")
        .arg("--public-key")
        .arg("public.key");
    let output = run(&mut command);
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("Proof bundle verified"));
    assert_eq!(stderr(&output), "");
}

#[test]
fn verify_bundle_rejects_present_violations_and_tampered_counts() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    clean_repo(&repo, VULN_FIXTURE);
    let (private_key, public_key) = keygen(temp.path());
    let bundle_path = temp.path().join("proof-bundle.json");
    let bundle = prove(&repo, &private_key, &bundle_path);
    assert_eq!(bundle["payload"]["summary"]["violations"], json!(1));
    assert_eq!(
        bundle["payload"]["endpoints"][0]["verdict"],
        json!("proven_violation")
    );
    assert_eq!(
        bundle["payload"]["endpoints"][0]["rule_id"],
        json!("tenant-isolation")
    );

    let violated = verify(&bundle_path, &public_key);
    assert_eq!(code(&violated), 1);
    assert!(stderr(&violated).contains("proof bundle verification failed"));
    assert!(stderr(&violated).contains("proven violation"));
    assert_eq!(stdout(&violated), "");

    let original = fs::read_to_string(&bundle_path).unwrap();
    assert_eq!(original.matches("\"violations\": 1").count(), 1);
    let tampered = original.replacen("\"violations\": 1", "\"violations\": 0", 1);
    assert_ne!(tampered, original);
    let tampered_path = temp.path().join("tampered-bundle.json");
    fs::write(&tampered_path, tampered).unwrap();
    let rejected = verify(&tampered_path, &public_key);
    assert_eq!(code(&rejected), 1);
    let error = stderr(&rejected);
    assert!(error.contains("proof bundle verification failed"));
    assert!(error.contains("Ed25519 signature verification failed"));
    assert!(error.contains("tampered"));
    assert_eq!(stdout(&rejected), "");
}

#[test]
fn verify_bundle_rejects_single_byte_signature_tamper_and_wrong_key() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    clean_repo(&repo, SAFE_FIXTURE);
    let (private_key, public_key) = keygen(temp.path());
    let bundle_path = temp.path().join("proof-bundle.json");
    prove(&repo, &private_key, &bundle_path);

    let original = fs::read_to_string(&bundle_path).unwrap();
    let marker = "\"signature\": \"";
    let signature_start = original.find(marker).unwrap() + marker.len();
    let mut corrupted = original.into_bytes();
    corrupted[signature_start] = if corrupted[signature_start] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let corrupted_path = temp.path().join("corrupted-bundle.json");
    fs::write(&corrupted_path, corrupted).unwrap();
    let rejected = verify(&corrupted_path, &public_key);
    assert_eq!(code(&rejected), 1);
    assert!(stderr(&rejected).contains("Ed25519 signature verification failed"));
    assert!(stderr(&rejected).contains("tampered"));

    let (_, other_public) = keygen(&temp.path().join("other"));
    let wrong_key = verify(&bundle_path, &other_public);
    assert_eq!(code(&wrong_key), 1);
    assert!(stderr(&wrong_key).contains("does not match supplied public key"));
}

#[test]
fn verify_bundle_rejects_dirty_repository_proof() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    clean_repo(&repo, SAFE_FIXTURE);
    let app_path = repo.join("app.py");
    let source = fs::read_to_string(&app_path).unwrap();
    fs::write(&app_path, format!("{source}\n# uncommitted change\n")).unwrap();

    let (private_key, public_key) = keygen(temp.path());
    let bundle_path = temp.path().join("proof-bundle.json");
    let bundle = prove(&repo, &private_key, &bundle_path);
    assert_eq!(bundle["payload"]["git"]["dirty"], json!(true));

    let rejected = verify(&bundle_path, &public_key);
    assert_eq!(code(&rejected), 1);
    let error = stderr(&rejected);
    assert!(error.contains("proof bundle verification failed"));
    assert!(error.contains("dirty"));
    assert!(error.contains("authoof prove"));
}

#[test]
fn verify_bundle_rejects_malformed_json_without_panicking() {
    let temp = tempdir().unwrap();
    let (_, public_key) = keygen(temp.path());
    let bundle_path = temp.path().join("broken.json");
    fs::write(&bundle_path, b"not json").unwrap();
    let rejected = verify(&bundle_path, &public_key);
    assert_eq!(code(&rejected), 1);
    assert!(stderr(&rejected).contains("proof bundle verification failed"));
    assert!(stderr(&rejected).contains("not valid JSON"));
}
