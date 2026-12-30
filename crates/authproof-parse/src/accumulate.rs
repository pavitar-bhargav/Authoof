//! Sequential accumulation of per-file SQL and Python extractions into
//! deterministic workspace IR.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use authproof_ir::{EndpointIr, PolicySpec, SourceSpan, TableSchema, WorkspaceIr};

use crate::python;
use crate::sql::{
    self, FunctionChange, FunctionIdentity, PolicyChange, SqlExtraction, TableDelta, TableEvent,
    args_may_overlap,
};
use crate::{ParseError, SourceFile, SourceKind};

#[derive(Default)]
pub(crate) struct FileExtraction {
    endpoints: Vec<python::ExtractedEndpoint>,
    router_notes: Vec<String>,
    tables: Vec<TableDelta>,
    function_changes: Vec<FunctionChange>,
}

pub(crate) fn extract_file(
    file: &SourceFile,
    policy: &PolicySpec,
) -> Result<FileExtraction, ParseError> {
    let source = fs::read_to_string(&file.full).map_err(|source| ParseError::Io {
        path: file.full.clone(),
        source,
    })?;
    match file.kind {
        SourceKind::Python => {
            let extraction = python::extract_file_detailed(&file.relative, &source, policy)?;
            Ok(FileExtraction {
                endpoints: extraction.endpoints,
                router_notes: extraction.unresolved_includes,
                ..FileExtraction::default()
            })
        }
        SourceKind::Sql => {
            let SqlExtraction {
                tables,
                function_changes,
            } = sql::extract_file(&file.relative, &source)?;
            Ok(FileExtraction {
                tables,
                function_changes,
                ..FileExtraction::default()
            })
        }
    }
}

#[derive(Default)]
pub(crate) struct Accumulator {
    endpoints: Vec<python::ExtractedEndpoint>,
    router_notes: Vec<String>,
    schema_notes: Vec<String>,
    tables: BTreeMap<String, TableSchema>,
    security_definer_functions: BTreeSet<FunctionIdentity>,
    non_migration_objects: BTreeSet<String>,
    migration_objects: BTreeSet<String>,
}

impl Accumulator {
    pub(crate) fn add_schema_note(&mut self, note: String) {
        self.schema_notes.push(note);
    }

    pub(crate) fn add(&mut self, extraction: FileExtraction, in_migrations: bool) {
        self.endpoints.extend(extraction.endpoints);
        self.router_notes.extend(extraction.router_notes);
        let objects = if in_migrations {
            &mut self.migration_objects
        } else {
            &mut self.non_migration_objects
        };
        for table in &extraction.tables {
            objects.insert(format!("table `{}`", table.name));
        }
        for change in &extraction.function_changes {
            match change {
                FunctionChange::SetDefiner { function, .. } => {
                    objects.insert(format!("function `{}`", function.name));
                }
                FunctionChange::Rename { from, to } => {
                    objects.insert(format!("function `{}`", from.name));
                    objects.insert(format!("function `{to}`"));
                }
            }
        }
        for table in extraction.tables {
            self.merge_table(table);
        }
        for change in extraction.function_changes {
            self.apply_function_change(change);
        }
    }

    fn apply_function_change(&mut self, change: FunctionChange) {
        match change {
            FunctionChange::SetDefiner { function, definer } => {
                if definer {
                    self.security_definer_functions.insert(function);
                } else {
                    self.security_definer_functions.remove(&function);
                }
            }
            FunctionChange::Rename { from, to } => {
                let candidates: Vec<FunctionIdentity> = self
                    .security_definer_functions
                    .iter()
                    .filter(|existing| rename_may_target(&from, existing))
                    .cloned()
                    .collect();
                for existing in candidates {
                    let renamed = FunctionIdentity {
                        name: to.clone(),
                        ..existing.clone()
                    };
                    if existing == from {
                        self.security_definer_functions.remove(&existing);
                    }
                    // Why: an uncertain schema or type-alias match must keep
                    // the old name flagged and also flag the new name, rather
                    // than risk clearing a live SECURITY DEFINER function.
                    self.security_definer_functions.insert(renamed);
                }
            }
        }
    }

    fn merge_table(&mut self, delta: TableDelta) {
        let TableDelta { name, events, span } = delta;
        let mut notes = Vec::new();
        for event in events {
            match event {
                TableEvent::Create { columns } => {
                    let table = ensure_table(&mut self.tables, &name, &span);
                    for column in columns {
                        if !table.columns.contains(&column) {
                            table.columns.push(column);
                        }
                    }
                }
                TableEvent::Drop => {
                    self.tables.remove(&name);
                }
                TableEvent::SetRlsEnabled(enabled) => {
                    ensure_table(&mut self.tables, &name, &span).rls_enabled = enabled;
                }
                TableEvent::SetRlsForced(forced) => {
                    ensure_table(&mut self.tables, &name, &span).rls_forced = forced;
                }
                TableEvent::Policy(change) => {
                    let table = ensure_table(&mut self.tables, &name, &span);
                    if let Some(note) = apply_policy_change(table, *change) {
                        notes.push(note);
                    }
                }
            }
        }
        self.schema_notes.extend(notes);
    }

    pub(crate) fn finish(mut self) -> WorkspaceIr {
        let overlapping: Vec<String> = self
            .non_migration_objects
            .intersection(&self.migration_objects)
            .cloned()
            .collect();
        for object in overlapping {
            self.schema_notes.push(format!(
                "SQL schema object {object} is modified both by top-level SQL files and by migration files; their relative application order is ambiguous"
            ));
        }
        self.router_notes.sort();
        self.router_notes.dedup();
        if !self.router_notes.is_empty() {
            // A router included from another module cannot be resolved from
            // per-file syntax, so every router-backed endpoint is conservatively
            // left unmodeled until cross-file resolution exists.
            for extracted in &mut self.endpoints {
                if !extracted.router_backed {
                    continue;
                }
                for note in &self.router_notes {
                    if !extracted.endpoint.unmodeled_notes.contains(note) {
                        extracted.endpoint.unmodeled_notes.push(note.clone());
                    }
                }
            }
        }
        self.schema_notes.sort();
        self.schema_notes.dedup();
        if !self.schema_notes.is_empty() {
            for extracted in &mut self.endpoints {
                for note in &self.schema_notes {
                    if !extracted.endpoint.unmodeled_notes.contains(note) {
                        extracted.endpoint.unmodeled_notes.push(note.clone());
                    }
                }
            }
        }
        let mut endpoints: Vec<EndpointIr> = self
            .endpoints
            .into_iter()
            .map(|extracted| extracted.endpoint)
            .collect();
        endpoints.sort_by(|left, right| {
            left.span
                .file
                .cmp(&right.span.file)
                .then(left.span.line.cmp(&right.span.line))
                .then(left.span.column.cmp(&right.span.column))
                .then(left.id.cmp(&right.id))
        });
        let security_definer_functions: BTreeSet<String> = self
            .security_definer_functions
            .into_iter()
            .map(|identity| identity.name)
            .collect();
        WorkspaceIr {
            endpoints,
            tables: self.tables.into_values().collect(),
            security_definer_functions: security_definer_functions.into_iter().collect(),
        }
    }
}

fn ensure_table<'a>(
    tables: &'a mut BTreeMap<String, TableSchema>,
    name: &str,
    span: &SourceSpan,
) -> &'a mut TableSchema {
    tables
        .entry(name.to_string())
        .or_insert_with(|| TableSchema {
            name: name.to_string(),
            columns: Vec::new(),
            rls_enabled: false,
            rls_forced: false,
            policies: Vec::new(),
            span: span.clone(),
        })
}

fn rename_may_target(from: &FunctionIdentity, existing: &FunctionIdentity) -> bool {
    existing.name == from.name
        && args_may_overlap(&existing.args, &from.args)
        && (existing.schema == from.schema || existing.schema.is_none() || from.schema.is_none())
}

fn apply_policy_change(table: &mut TableSchema, change: PolicyChange) -> Option<String> {
    match change {
        PolicyChange::Upsert(policy) => {
            if let Some(existing) = table
                .policies
                .iter_mut()
                .find(|existing| existing.name == policy.name)
            {
                *existing = policy;
            } else {
                table.policies.push(policy);
            }
            None
        }
        PolicyChange::Remove { name, if_exists } => {
            let before = table.policies.len();
            table.policies.retain(|policy| policy.name != name);
            if table.policies.len() == before && !if_exists {
                Some(format!(
                    "SQL policy change `DROP POLICY {name}` on `{}` could not be applied because no matching policy existed at that point in file order",
                    table.name
                ))
            } else {
                None
            }
        }
        PolicyChange::Rename { from, to } => {
            if let Some(policy) = table.policies.iter_mut().find(|policy| policy.name == from) {
                policy.name = to;
                None
            } else {
                Some(format!(
                    "SQL policy change `ALTER POLICY {from} RENAME TO {to}` on `{}` could not be applied because no matching policy existed at that point in file order",
                    table.name
                ))
            }
        }
        PolicyChange::Alter {
            name,
            using_expr,
            with_check_expr,
            roles,
            span,
        } => {
            if let Some(policy) = table.policies.iter_mut().find(|policy| policy.name == name) {
                if let Some(expr) = using_expr {
                    policy.using_expr = Some(expr);
                }
                if let Some(expr) = with_check_expr {
                    policy.with_check_expr = Some(expr);
                }
                if let Some(roles) = roles {
                    policy.roles = roles;
                }
                policy.span = span;
                None
            } else {
                Some(format!(
                    "SQL policy change `ALTER POLICY {name}` on `{}` could not be applied because no matching policy existed at that point in file order",
                    table.name
                ))
            }
        }
    }
}
