//! Hostile-input tests for filesystem safety and MCP protocol robustness.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::Stdio;

use serde_json::{Value, json};
use tempfile::tempdir;

use common::{
    SAFE_FIXTURE, VULN_FIXTURE, authoof, code, copy_corpus_files, copy_corpus_source, corpus_dir,
    run, stderr,
};

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(unix)]
fn project(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempdir().unwrap();
    let root = dir.path().join(name);
    fs::create_dir_all(&root).unwrap();
    (dir, root)
}

#[cfg(unix)]
fn assert_symlink_refused(output: &std::process::Output, marker: &Path, label: &str) {
    assert_eq!(
        code(output),
        2,
        "{label}: expected exit 2, stderr: {}",
        stderr(output)
    );
    assert!(
        stderr(output).to_lowercase().contains("symlink"),
        "{label}: stderr must explain the symlink refusal: {}",
        stderr(output)
    );
    assert_eq!(
        fs::read_to_string(marker).unwrap(),
        "untouched\n",
        "{label}: write escaped through the symlink"
    );
}

#[cfg(unix)]
#[test]
fn init_refuses_symlinked_and_dangling_policy_targets() {
    let (dir, root) = project("init");
    copy_corpus_source(&root, VULN_FIXTURE);
    let marker = dir.path().join("outside.txt");
    fs::write(&marker, "untouched\n").unwrap();
    let policy = root.join("authoof.yaml");
    symlink(&marker, &policy);

    let output = run(authoof().arg("init").arg(&root));
    assert!(
        stderr(&output).contains("already exists"),
        "existing symlink must be treated as an existing policy: {}",
        stderr(&output)
    );

    let output = run(authoof().arg("init").arg(&root).arg("--force"));
    assert_symlink_refused(&output, &marker, "init --force on symlink");
    assert!(
        fs::symlink_metadata(&policy)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    fs::remove_file(&policy).unwrap();
    let dangling = dir.path().join("dangling-target.txt");
    symlink(&dangling, &policy);
    let output = run(authoof().arg("init").arg(&root));
    assert!(
        stderr(&output).contains("already exists"),
        "dangling symlink must not look absent: {}",
        stderr(&output)
    );
    let output = run(authoof().arg("init").arg(&root).arg("--force"));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(stderr(&output).to_lowercase().contains("symlink"));
    assert!(!dangling.exists(), "dangling symlink target was created");
}

#[cfg(unix)]
#[test]
fn baseline_refuses_symlinked_output() {
    let (dir, root) = project("baseline");
    copy_corpus_files(&root, VULN_FIXTURE);
    let marker = dir.path().join("outside.txt");
    fs::write(&marker, "untouched\n").unwrap();
    symlink(&marker, &root.join(".authoof-baseline.json"));
    let output = run(authoof().arg("baseline").arg(&root));
    assert_symlink_refused(&output, &marker, "baseline");
}

#[cfg(unix)]
#[test]
fn cache_refuses_symlinked_output() {
    let (dir, root) = project("cache");
    copy_corpus_files(&root, VULN_FIXTURE);
    let marker = dir.path().join("outside.json");
    let valid_cache = "{\"version\":1,\"entries\":{}}\n";
    fs::write(&marker, valid_cache).unwrap();
    symlink(&marker, &root.join(".authoof-cache.json"));
    let output = run(authoof().arg("check").arg(&root).arg("--cache"));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).to_lowercase().contains("symlink"),
        "stderr must explain the symlink refusal: {}",
        stderr(&output)
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), valid_cache);
}

#[cfg(unix)]
#[test]
fn report_refuses_symlinked_output() {
    let (dir, root) = project("report");
    copy_corpus_files(&root, VULN_FIXTURE);
    let marker = dir.path().join("outside.html");
    fs::write(&marker, "untouched\n").unwrap();
    let out = dir.path().join("report.html");
    symlink(&marker, &out);
    let output = run(authoof().arg("report").arg(&root).arg("--out").arg(&out));
    assert_symlink_refused(&output, &marker, "report --out");
}

#[cfg(unix)]
#[test]
fn dump_smt_and_emit_tests_refuse_symlinked_directories() {
    let (dir, root) = project("artifacts");
    copy_corpus_files(&root, VULN_FIXTURE);
    let outside = dir.path().join("outside-dir");
    fs::create_dir_all(&outside).unwrap();
    let marker = outside.join("marker.txt");
    fs::write(&marker, "untouched\n").unwrap();

    for flag in ["--dump-smt", "--emit-tests"] {
        let link = dir
            .path()
            .join(format!("link-{}", flag.trim_start_matches('-')));
        symlink(&outside, &link);
        let output = run(authoof().arg("check").arg(&root).arg(flag).arg(&link));
        assert_eq!(code(&output), 2, "{flag}: stderr: {}", stderr(&output));
        assert!(
            stderr(&output).to_lowercase().contains("symlink"),
            "{flag}: stderr must explain the symlink refusal: {}",
            stderr(&output)
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "untouched\n");
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            1,
            "{flag}: files were written outside the project"
        );
        fs::remove_file(&link).unwrap();
    }
}

fn mcp_session(
    root: &Path,
) -> (
    std::process::Child,
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
) {
    let mut child = authoof()
        .arg("mcp")
        .arg("--root")
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    (child, stdin, stdout)
}

fn send_raw(stdin: &mut std::process::ChildStdin, line: &str) {
    writeln!(stdin, "{line}").unwrap();
    stdin.flush().unwrap();
}

fn read_frame(stdout: &mut BufReader<std::process::ChildStdout>) -> Value {
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert!(!line.is_empty(), "unexpected EOF from MCP server");
    serde_json::from_str(&line)
        .unwrap_or_else(|error| panic!("invalid JSON frame `{line}`: {error}"))
}

fn finish_mcp(mut child: std::process::Child) {
    let status = child.wait().unwrap();
    assert!(status.success(), "MCP server failed: {status}");
}

#[test]
fn mcp_rejects_malformed_protocol_frames_without_panicking() {
    let dir = tempdir().unwrap();
    copy_corpus_files(dir.path(), SAFE_FIXTURE);
    let (child, mut stdin, mut stdout) = mcp_session(dir.path());

    send_raw(&mut stdin, "{not json");
    let response = read_frame(&mut stdout);
    assert_eq!(response["error"]["code"], json!(-32700));
    assert_eq!(response["jsonrpc"], json!("2.0"));

    for (line, label) in [
        ("[]", "JSON array"),
        ("\"text\"", "JSON string"),
        ("42", "JSON number"),
    ] {
        send_raw(&mut stdin, line);
        let response = read_frame(&mut stdout);
        assert_eq!(response["error"]["code"], json!(-32600), "{label}");
        assert_eq!(response["id"], Value::Null, "{label}");
    }

    send_raw(&mut stdin, r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#);
    let response = read_frame(&mut stdout);
    assert_eq!(response["error"]["code"], json!(-32600));
    assert_eq!(response["id"], json!(1));

    send_raw(&mut stdin, r#"{"jsonrpc":"2.0","id":"req-2","method":7}"#);
    let response = read_frame(&mut stdout);
    assert_eq!(response["error"]["code"], json!(-32600));
    assert_eq!(response["id"], json!("req-2"));

    send_raw(&mut stdin, r#"{"jsonrpc":"2.0","id":3}"#);
    let response = read_frame(&mut stdout);
    assert_eq!(response["error"]["code"], json!(-32600));

    // Unknown notifications produce no response; the next request must still line up.
    send_raw(
        &mut stdin,
        r#"{"jsonrpc":"2.0","method":"notifications/unknown","params":{}}"#,
    );
    send_raw(
        &mut stdin,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":"nope"}"#,
    );
    let response = read_frame(&mut stdout);
    assert_eq!(response["error"]["code"], json!(-32602));
    assert_eq!(response["id"], json!(4));

    // Non-object arguments are invalid params, not a tool failure.
    send_raw(
        &mut stdin,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"verify_workspace","arguments":[]}}"#,
    );
    let response = read_frame(&mut stdout);
    assert_eq!(response["error"]["code"], json!(-32602));

    send_raw(
        &mut stdin,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"verify_workspace"}}"#,
    );
    let response = read_frame(&mut stdout);
    assert_eq!(response["id"], json!(6));
    assert_eq!(response["result"]["isError"], json!(false));

    drop(stdin);
    finish_mcp(child);
}

#[cfg(unix)]
#[test]
fn mcp_tool_rejects_paths_outside_project_root() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("project");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("app.py");
    fs::write(&secret, "from fastapi import FastAPI\napp = FastAPI()\n").unwrap();
    // A Python file inside the root is required for schema extraction helpers.
    fs::write(
        root.join("app.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n",
    )
    .unwrap();
    symlink(&secret, &root.join("escape.py"));
    fs::copy(
        corpus_dir(SAFE_FIXTURE).join("authproof.yaml"),
        root.join("authproof.yaml"),
    )
    .unwrap();

    let (child, mut stdin, mut stdout) = mcp_session(&root);
    let attempts = [
        ("../outside/app.py", "parent traversal"),
        (secret.to_str().unwrap(), "absolute outside path"),
        ("escape.py", "symlink escape"),
    ];
    for (index, (path, label)) in attempts.iter().enumerate() {
        let id = index + 1;
        send_raw(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "verify_file", "arguments": { "path": path } }
            })
            .to_string(),
        );
        let response = read_frame(&mut stdout);
        assert_eq!(response["id"], json!(id));
        let result = &response["result"];
        assert_eq!(result["isError"], json!(true), "{label}: {response}");
        let message = result["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_lowercase();
        assert!(
            message.contains("outside project root"),
            "{label}: unexpected message: {message}"
        );
    }
    drop(stdin);
    finish_mcp(child);
}

#[cfg(unix)]
#[test]
fn prove_refuses_symlinked_bundle_output() {
    let (dir, root) = project("prove");
    copy_corpus_files(&root, SAFE_FIXTURE);
    common::init_git_repo(&root);
    common::git(&root, &["add", "-A"]);
    common::git(&root, &["commit", "-q", "-m", "initial"]);
    let private_key = dir.path().join("private.pem");
    let public_key = dir.path().join("public.pem");
    let keygen = run(authoof()
        .arg("keygen")
        .arg("--out-private")
        .arg(&private_key)
        .arg("--out-public")
        .arg(&public_key));
    assert_eq!(keygen.status.code(), Some(0), "stderr: {}", stderr(&keygen));

    let marker = dir.path().join("outside.json");
    fs::write(&marker, "untouched\n").unwrap();
    let bundle = dir.path().join("bundle.json");
    symlink(&marker, &bundle);
    let output = run(authoof()
        .arg("prove")
        .arg(&root)
        .arg("--key")
        .arg(&private_key)
        .arg("--out")
        .arg(&bundle));
    assert_symlink_refused(&output, &marker, "prove --out");
}

#[cfg(unix)]
fn init_signed_safe_project(
    name: &str,
) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let (dir, root) = project(name);
    copy_corpus_files(&root, SAFE_FIXTURE);
    common::init_git_repo(&root);
    common::git(&root, &["add", "-A"]);
    common::git(&root, &["commit", "-q", "-m", "initial"]);
    let private_key = dir.path().join("private.pem");
    let public_key = dir.path().join("public.pem");
    let keygen = run(authoof()
        .arg("keygen")
        .arg("--out-private")
        .arg(&private_key)
        .arg("--out-public")
        .arg(&public_key));
    assert_eq!(keygen.status.code(), Some(0), "stderr: {}", stderr(&keygen));
    (dir, root, private_key)
}

#[cfg(unix)]
#[test]
fn report_and_prove_allow_symlinked_parent_outside_project() {
    let (dir, root, private_key) = init_signed_safe_project("outside-parent");
    let real_parent = dir.path().join("real-output");
    fs::create_dir_all(&real_parent).unwrap();
    let linked_parent = dir.path().join("linked-output");
    symlink(&real_parent, &linked_parent);

    let report_path = linked_parent.join("report.html");
    let output = run(authoof()
        .arg("report")
        .arg(&root)
        .arg("--out")
        .arg(&report_path));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        fs::read_to_string(real_parent.join("report.html"))
            .unwrap()
            .contains("<html")
    );

    let bundle_path = linked_parent.join("bundle.json");
    let output = run(authoof()
        .arg("prove")
        .arg(&root)
        .arg("--key")
        .arg(&private_key)
        .arg("--out")
        .arg(&bundle_path));
    assert_eq!(code(&output), 0, "stderr: {}", stderr(&output));
    assert!(
        fs::read_to_string(real_parent.join("bundle.json"))
            .unwrap()
            .contains("signature")
    );
}

#[cfg(unix)]
#[test]
fn report_and_prove_refuse_symlinked_parent_inside_project() {
    let (dir, root, private_key) = init_signed_safe_project("inside-parent");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let linked = root.join("linked-out");
    symlink(&outside, &linked);

    let output = run(authoof()
        .arg("report")
        .arg(&root)
        .arg("--out")
        .arg(linked.join("report.html")));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(stderr(&output).to_lowercase().contains("symlink"));
    assert!(!outside.join("report.html").exists());

    let output = run(authoof()
        .arg("prove")
        .arg(&root)
        .arg("--key")
        .arg(&private_key)
        .arg("--out")
        .arg(linked.join("bundle.json")));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(stderr(&output).to_lowercase().contains("symlink"));
    assert!(!outside.join("bundle.json").exists());
}

#[cfg(unix)]
#[test]
fn report_refuses_dangling_and_file_output_parents() {
    let (dir, root) = project("bad-parent");
    copy_corpus_files(&root, VULN_FIXTURE);

    let dangling = dir.path().join("dangling");
    symlink(&dir.path().join("missing-dir"), &dangling);
    let output = run(authoof()
        .arg("report")
        .arg(&root)
        .arg("--out")
        .arg(dangling.join("report.html")));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert!(stderr(&output).to_lowercase().contains("symlink"));
    assert!(!dir.path().join("missing-dir").exists());

    let file_parent = dir.path().join("plain-file");
    fs::write(&file_parent, "not a directory\n").unwrap();
    let output = run(authoof()
        .arg("report")
        .arg(&root)
        .arg("--out")
        .arg(file_parent.join("report.html")));
    assert_eq!(code(&output), 2, "stderr: {}", stderr(&output));
    assert_eq!(
        fs::read_to_string(&file_parent).unwrap(),
        "not a directory\n"
    );
}
