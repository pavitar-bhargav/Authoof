//! Integration tests for Ed25519 proof bundles and offline verification.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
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

#[cfg(unix)]
#[test]
fn keygen_rejects_symlink_targets() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let keys = temp.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let target = temp.path().join("sentinel.txt");
    fs::write(&target, "do not overwrite").unwrap();
    let private = keys.join("private.key");
    let public = keys.join("public.key");
    symlink(&target, &private).unwrap();

    let output = run(authoof()
        .arg("keygen")
        .arg("--out-private")
        .arg(&private)
        .arg("--out-public")
        .arg(&public));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("symlink"),
        "stderr: {}",
        stderr(&output)
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "do not overwrite");
    assert!(
        fs::symlink_metadata(&private)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!public.exists());
}

#[cfg(unix)]
#[test]
fn keygen_replaces_existing_key_with_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let keys = temp.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let private = keys.join("private.key");
    let public = keys.join("public.key");
    fs::write(&private, "stale key material").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();

    let output = run(authoof()
        .arg("keygen")
        .arg("--out-private")
        .arg(&private)
        .arg("--out-public")
        .arg(&public));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    let mode = fs::metadata(&private).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "replaced private key must be mode 0600");
    assert_ne!(fs::read_to_string(&private).unwrap(), "stale key material");
    let mut entries: Vec<_> = fs::read_dir(&keys)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    entries.sort();
    assert_eq!(entries, vec!["private.key", "public.key"]);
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

#[test]
fn keygen_rejects_same_private_and_public_path_without_clobbering() {
    let temp = tempdir().unwrap();
    let key_path = temp.path().join("keys/key");
    fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    fs::write(&key_path, "sentinel key material").unwrap();

    let output = run(authoof()
        .arg("keygen")
        .arg("--out-private")
        .arg(&key_path)
        .arg("--out-public")
        .arg(temp.path().join("keys/sub/../key")));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("same file"),
        "stderr: {}",
        stderr(&output)
    );
    assert_eq!(
        fs::read_to_string(&key_path).unwrap(),
        "sentinel key material"
    );
}

#[test]
fn prove_rejects_workspace_with_zero_endpoints() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::copy(
        common::corpus_dir(SAFE_FIXTURE).join("authproof.yaml"),
        repo.join("authproof.yaml"),
    )
    .unwrap();
    fs::write(repo.join("README.md"), "schema-only workspace\n").unwrap();
    init_git_repo(&repo);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "initial"]);

    let (private_key, _) = keygen(temp.path());
    let bundle_path = temp.path().join("out/proof-bundle.json");
    let output = run(authoof()
        .arg("prove")
        .arg(&repo)
        .arg("--key")
        .arg(&private_key)
        .arg("--out")
        .arg(&bundle_path));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("no API endpoints were discovered"),
        "stderr: {}",
        stderr(&output)
    );
    assert!(!bundle_path.exists());
    assert_eq!(stdout(&output), "");
}

#[test]
fn verify_bundle_rejects_validly_signed_bundle_with_zero_endpoints() {
    let temp = tempdir().unwrap();
    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let public = signing_key.verifying_key();
    let public_b64 = base64::engine::general_purpose::STANDARD.encode(public.to_bytes());
    let public_path = temp.path().join("public.key");
    fs::write(&public_path, format!("{public_b64}\n")).unwrap();

    let payload = json!({
        "schema_version": 1,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "generated_at": "2026-01-01T00:00:00Z",
        "git": {"commit_sha": "deadbeef", "dirty": false},
        "policy_sha256": "00",
        "endpoints": [],
        "summary": {"proven_safe": 0, "violations": 0, "unmodeled": 0, "total": 0},
    });
    let canonical = serde_json::to_string(&payload).unwrap();
    let signature = base64::engine::general_purpose::STANDARD
        .encode(signing_key.sign(canonical.as_bytes()).to_bytes());
    let fingerprint = format!("sha256:{}", hex::encode(Sha256::digest(public.to_bytes())));
    let bundle = json!({
        "payload": payload,
        "signature": signature,
        "public_key_fingerprint": fingerprint,
    });
    let bundle_path = temp.path().join("empty-bundle.json");
    fs::write(&bundle_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();

    let rejected = verify(&bundle_path, &public_path);
    assert_eq!(code(&rejected), 1, "stderr: {}", stderr(&rejected));
    assert!(
        stderr(&rejected).contains("no endpoint verdicts"),
        "stderr: {}",
        stderr(&rejected)
    );
    assert_eq!(stdout(&rejected), "");
}

#[test]
fn proof_bundle_endpoint_hashes_are_deterministic_across_runs() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    clean_repo(&repo, SAFE_FIXTURE);
    let (private_key, _) = keygen(temp.path());
    let first_path = temp.path().join("first.json");
    let second_path = temp.path().join("second.json");
    let first = prove(&repo, &private_key, &first_path);
    let second = prove(&repo, &private_key, &second_path);

    let first_payload = &first["payload"];
    let second_payload = &second["payload"];
    assert_eq!(
        first_payload["policy_sha256"],
        second_payload["policy_sha256"]
    );
    assert_eq!(first_payload["git"], second_payload["git"]);
    assert_eq!(first_payload["summary"], second_payload["summary"]);
    assert_eq!(first_payload["endpoints"], second_payload["endpoints"]);
    let first_hash = first_payload["endpoints"][0]["smt2_sha256"]
        .as_str()
        .unwrap();
    assert_eq!(first_hash.len(), 64);
    assert_eq!(
        first_hash,
        second_payload["endpoints"][0]["smt2_sha256"]
            .as_str()
            .unwrap()
    );
    assert_eq!(first_payload["generated_at"].as_str().unwrap().len(), 20);
    assert_eq!(
        code(&verify(&first_path, &temp.path().join("keys/public.key"))),
        0
    );
    assert_eq!(
        code(&verify(&second_path, &temp.path().join("keys/public.key"))),
        0
    );
}
