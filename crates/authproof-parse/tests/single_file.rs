//! Tests for single-file parsing that retains SQL schema context.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use authproof_ir::PolicySpec;
use authproof_parse::{ParseError, parse_file_with_schemas, parse_workspace};

const POLICY_YAML: &str = "\
version: 1
roles:
  - member
  - admin
";

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct Workspace {
    root: PathBuf,
}

impl Workspace {
    fn new(name: &str) -> Self {
        let unique = format!(
            "authproof-parse-file-{name}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        );
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn write(&self, relative: &str, contents: &str) {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn policy() -> PolicySpec {
    PolicySpec::from_str(POLICY_YAML).unwrap()
}

fn write_two_endpoints(workspace: &Workspace) {
    workspace.write(
        "app.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/target\")
def target():
    return {\"ok\": True}
",
    );
    workspace.write(
        "other.py",
        "\
from fastapi import FastAPI

app = FastAPI()

@app.get(\"/other\")
def other():
    return {\"ok\": True}
",
    );
    workspace.write(
        "schema.sql",
        "\
CREATE TABLE invoices (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL
);
",
    );
}

#[test]
fn parse_file_keeps_only_target_python_and_all_sql_schemas() {
    let workspace = Workspace::new("filters-python");
    write_two_endpoints(&workspace);

    let full = parse_workspace(&workspace.root, &policy()).unwrap();
    assert_eq!(full.endpoints.len(), 2);
    assert!(full.tables.iter().any(|table| table.name == "invoices"));

    let single = parse_file_with_schemas(&workspace.root, Path::new("app.py"), &policy()).unwrap();
    assert_eq!(single.endpoints.len(), 1);
    assert_eq!(single.endpoints[0].id, "GET /target");
    assert_eq!(single.endpoints[0].span.file, PathBuf::from("app.py"));
    assert!(single.tables.iter().any(|table| table.name == "invoices"));

    let absolute = workspace.root.join("other.py");
    let single = parse_file_with_schemas(&workspace.root, &absolute, &policy()).unwrap();
    assert_eq!(single.endpoints.len(), 1);
    assert_eq!(single.endpoints[0].id, "GET /other");
}

#[test]
fn parse_file_rejects_unsupported_and_outside_paths() {
    let workspace = Workspace::new("rejects");
    write_two_endpoints(&workspace);

    let unsupported =
        parse_file_with_schemas(&workspace.root, Path::new("app.txt"), &policy()).unwrap_err();
    assert!(matches!(unsupported, ParseError::UnsupportedFile { .. }));

    let outside_path = workspace.root.parent().unwrap().join("outside.py");
    fs::write(&outside_path, "app = None\n").unwrap();
    let outside = parse_file_with_schemas(&workspace.root, &outside_path, &policy()).unwrap_err();
    let _ = fs::remove_file(&outside_path);
    assert!(matches!(outside, ParseError::OutsideRoot { .. }));
}
