//! `authoof init`: scan a project and draft a commented `authoof.yaml`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use authproof_ir::{AuthGuard, PolicySpec};
use authproof_parse::{ProjectDiscovery, discover_project};

use crate::config::validate_root;
use crate::error::CliError;
use crate::output::stdout_line;
use crate::rules::{format_guards, method_str};

/// Scan `root`, write a starter policy, and print a concise discovery summary.
pub fn run(root: &Path, force: bool) -> Result<u8, CliError> {
    validate_root(root)?;
    let config_path = root.join("authoof.yaml");
    if !force {
        for name in ["authoof.yaml", "authproof.yaml"] {
            let existing = root.join(name);
            if existing.exists() {
                return Err(CliError::ConfigExists { path: existing });
            }
        }
    }

    let discovery = discover_project(root)?;
    let mut roles: BTreeSet<String> = discovery.roles.iter().cloned().collect();
    for route in &discovery.routes {
        for guard in &route.guards {
            if let AuthGuard::RequiresRole(guards) | AuthGuard::RequiresAnyRole(guards) = guard {
                roles.extend(guards.iter().cloned());
            }
        }
    }
    if roles.is_empty() {
        roles.insert("member".to_owned());
    }

    let draft = render_draft(&discovery, &roles);
    PolicySpec::from_str(&draft).map_err(|error| CliError::DraftInvalid {
        message: error.to_string(),
    })?;
    fs::write(&config_path, draft).map_err(|source| CliError::ConfigWrite {
        path: config_path.clone(),
        source,
    })?;

    print_summary(&discovery, &roles, &config_path, root)?;
    Ok(0)
}

fn render_draft(discovery: &ProjectDiscovery, roles: &BTreeSet<String>) -> String {
    let mut draft = String::new();
    draft.push_str("# authoof.yaml — drafted by `authoof init`.\n");
    draft.push_str("# Review every rule before relying on this policy in CI.\n");
    draft.push_str("version: 1\n\n");
    draft.push_str("# Role names discovered in guards and role checks.\n");
    draft.push_str("roles:\n");
    for role in roles {
        let _ = writeln!(draft, "  - {}", yaml_quote(role));
    }
    if roles.contains("admin") {
        let _ = writeln!(draft, "admin_role: {}", yaml_quote("admin"));
    }

    draft.push_str("\n# Tables with a recognized tenant column.\n");
    let tenant_tables: Vec<_> = discovery
        .tables
        .iter()
        .filter(|table| table.tenant_column.is_some())
        .collect();
    if tenant_tables.is_empty() {
        draft.push_str("tenant_tables: []\n");
    } else {
        draft.push_str("tenant_tables:\n");
        for table in &tenant_tables {
            let Some(tenant_column) = &table.tenant_column else {
                continue;
            };
            let _ = writeln!(draft, "  - table: {}", yaml_quote(&table.name));
            let _ = writeln!(draft, "    tenant_column: {}", yaml_quote(tenant_column));
            if let Some(owner_column) = &table.owner_column {
                let _ = writeln!(draft, "    owner_column: {}", yaml_quote(owner_column));
            }
            let _ = writeln!(draft, "    require_rls: {}", table.rls_enabled);
        }
    }
    let skipped: Vec<&str> = discovery
        .tables
        .iter()
        .filter(|table| table.tenant_column.is_none())
        .map(|table| table.name.as_str())
        .collect();
    if !skipped.is_empty() {
        let _ = writeln!(
            draft,
            "# Tables without a recognized tenant column: {}",
            skipped.join(", ")
        );
    }

    draft.push_str("\n# Route authorization inferred from decorators, router dependencies,\n");
    draft.push_str("# and guards. Unguarded routes conservatively require every known role;\n");
    draft.push_str("# set `allow_public: true` only after confirming a route is public.\n");
    if discovery.routes.is_empty() {
        draft.push_str("route_rules: []\n");
    } else {
        draft.push_str("route_rules:\n");
        for route in &discovery.routes {
            let pattern = route_pattern(&route.path);
            let (allow_public, required_roles) = route_auth(&route.guards, roles);
            let _ = writeln!(draft, "  # {} {}", method_str(route.method), route.path);
            let _ = writeln!(draft, "  - path: {}", yaml_quote(&pattern));
            let _ = writeln!(draft, "    methods: [{}]", method_str(route.method));
            if allow_public {
                draft.push_str("    allow_public: true\n");
            } else {
                let roles_list = required_roles
                    .iter()
                    .map(|role| yaml_quote(role))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(draft, "    required_roles: [{roles_list}]");
            }
        }
    }
    draft
}

fn route_pattern(path: &str) -> String {
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut pattern = String::with_capacity(path.len());
    let mut in_parameter = false;
    for character in path.chars() {
        match character {
            '{' => {
                in_parameter = true;
                pattern.push('*');
            }
            '}' => in_parameter = false,
            _ if !in_parameter => pattern.push(character),
            _ => {}
        }
    }
    pattern
}

fn route_auth(guards: &[AuthGuard], all_roles: &BTreeSet<String>) -> (bool, Vec<String>) {
    let mut public = false;
    let mut roles = BTreeSet::new();
    for guard in guards {
        match guard {
            AuthGuard::Public => public = true,
            AuthGuard::RequiresRole(guarded) | AuthGuard::RequiresAnyRole(guarded) => {
                roles.extend(guarded.iter().cloned());
            }
            AuthGuard::RequiresAuth | AuthGuard::CustomGuard(_) => {}
        }
    }
    if public {
        return (true, Vec::new());
    }
    if roles.is_empty() {
        roles.extend(all_roles.iter().cloned());
    }
    (false, roles.into_iter().collect())
}

fn yaml_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn print_summary(
    discovery: &ProjectDiscovery,
    roles: &BTreeSet<String>,
    config_path: &Path,
    root: &Path,
) -> Result<(), CliError> {
    let tables = discovery
        .tables
        .iter()
        .map(|table| table.name.as_str())
        .collect::<Vec<_>>();
    stdout_line(&format!(
        "Detected {} table(s): {}",
        tables.len(),
        if tables.is_empty() {
            "none".to_owned()
        } else {
            tables.join(", ")
        }
    ))?;
    stdout_line(&format!("Detected {} route(s):", discovery.routes.len()))?;
    for route in &discovery.routes {
        stdout_line(&format!(
            "  {} {} [guards: {}]",
            method_str(route.method),
            route.path,
            format_guards(&route.guards)
        ))?;
    }
    stdout_line(&format!(
        "Detected {} role(s): {}",
        roles.len(),
        roles.iter().cloned().collect::<Vec<_>>().join(", ")
    ))?;
    stdout_line(&format!("Wrote {}", config_path.display()))?;
    stdout_line("")?;
    stdout_line(&format!("Next: authoof check {}", root.display()))?;
    Ok(())
}
