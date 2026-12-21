//! Shared helpers for CLI integration tests.

// Why: this module is compiled into every integration-test binary, and each test uses a different subset of helpers.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub const SAFE_FIXTURE: &str = "safe_01_sqlalchemy2_select_scoped";
pub const VULN_FIXTURE: &str = "vuln_01_missing_org_filter_invoice_get";
pub const BASELINE_FILE: &str = ".authoof-baseline.json";

pub fn corpus_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/corpus")
        .join(name)
}

pub fn copy_corpus_files(dest: &Path, name: &str) {
    // Why: corpus fixtures keep the legacy `authproof.yaml` name so the fallback path stays covered.
    for file in ["app.py", "schema.sql", "authproof.yaml"] {
        fs::copy(corpus_dir(name).join(file), dest.join(file)).unwrap();
    }
}

pub fn copy_corpus_source(dest: &Path, name: &str) {
    for file in ["app.py", "schema.sql"] {
        fs::copy(corpus_dir(name).join(file), dest.join(file)).unwrap();
    }
}

pub fn authoof() -> Command {
    Command::new(env!("CARGO_BIN_EXE_authoof"))
}

pub fn run(command: &mut Command) -> Output {
    command.output().expect("execute authoof")
}

pub fn code(output: &Output) -> i32 {
    output.status.code().expect("process exit code")
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .expect("execute git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn init_git_repo(dir: &Path) {
    git(dir, &["init", "-q"]);
    git(dir, &["config", "user.email", "authoof@example.test"]);
    git(dir, &["config", "user.name", "Authoof Test"]);
}
