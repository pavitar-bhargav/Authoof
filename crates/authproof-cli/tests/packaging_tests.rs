//! Guards release metadata consistency without publishing anything.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::path::PathBuf;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(relative: &str) -> String {
    fs::read_to_string(workspace_root().join(relative)).unwrap()
}

#[test]
fn workspace_crate_versions_match_binary_version() {
    let expected = env!("CARGO_PKG_VERSION");
    for relative in [
        "Cargo.toml",
        "crates/authproof-cli/Cargo.toml",
        "crates/authproof-ir/Cargo.toml",
        "crates/authproof-parse/Cargo.toml",
        "crates/authproof-smt/Cargo.toml",
    ] {
        let manifest = read(relative);
        assert!(
            manifest.contains(&format!("version = \"{expected}\""))
                || manifest.contains("version.workspace = true"),
            "{relative} must declare version {expected} or inherit version.workspace"
        );
    }
}

#[test]
fn release_workflow_action_and_pyproject_targets_agree() {
    let workflow = read(".github/workflows/release.yml");
    let action = read("action.yml");
    let pyproject = read("pyproject.toml");

    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    ] {
        assert!(
            workflow.contains(target),
            "release workflow must build {target}"
        );
    }
    assert!(workflow.contains("sha256sum authoof-*.tar.gz > checksums.txt"));
    assert!(workflow.contains("--release --locked"));
    assert!(workflow.contains("pypa/gh-action-pypi-publish"));

    assert!(action.contains("x86_64-unknown-linux-gnu"));
    assert!(action.contains("aarch64-unknown-linux-gnu"));
    assert!(action.contains("asset=\"authoof-${target}.tar.gz\""));
    assert!(action.contains("checksums.txt"));
    assert!(action.contains("sha256sum"));
    assert!(action.contains("shasum -a 256"));

    assert!(pyproject.contains("name = \"authoof\""));
    assert!(pyproject.contains("dynamic = [\"version\"]"));
    assert!(pyproject.contains("bindings = \"bin\""));
    assert!(pyproject.contains("manifest-path = \"crates/authproof-cli/Cargo.toml\""));
}

#[test]
fn workspace_declares_verified_msrv() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("rust-version = \"1.88\""),
        "workspace MSRV must stay at the toolchain verified by CI (1.88)"
    );
}

#[test]
fn readme_baseline_command_shows_suppression_flag() {
    let readme = read("README.md");
    assert!(readme.contains("authoof baseline ."));
    assert!(
        readme.contains("authoof check . --baseline .authoof-baseline.json"),
        "README must show that `check --baseline` is what suppresses recorded violations"
    );
}
