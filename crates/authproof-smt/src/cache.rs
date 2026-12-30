//! Deterministic content-addressed IR cache for verified endpoint verdicts.
//!
//! Cache keys hash the canonical JSON of an endpoint's IR, the schemas of the
//! tables it accesses, and the project policy. Any change to those inputs
//! produces a new key, so stale verdicts can never be reused.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use authproof_ir::{
    EndpointIr, EndpointVerdict, PolicySpec, TableSchema, VerificationOutcome, WorkspaceIr,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// On-disk cache file name written inside a project root by CLI runs.
pub const CACHE_FILE_NAME: &str = ".authoof-cache.json";

const CACHE_FORMAT_VERSION: u32 = 1;
const KEY_DOMAIN: &[u8] = b"authoof-ir-cache-v2\0";

/// Failures reading, writing, or constructing the IR cache.
#[derive(Debug, Error)]
pub enum CacheError {
    /// The cache file could not be read.
    #[error("failed to read cache `{path}`: {source}")]
    Read {
        /// Cache file path.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },
    /// The cache file did not match the expected schema or version.
    #[error("invalid cache `{path}`: {message}")]
    Invalid {
        /// Cache file path.
        path: PathBuf,
        /// Description of the schema or version mismatch.
        message: String,
    },
    /// The cache file could not be written.
    #[error("failed to write cache `{path}`: {source}")]
    Write {
        /// Cache file path.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },
    /// A cache key component could not be serialized.
    #[error("failed to serialize cache key: {message}")]
    Serialization {
        /// Underlying serialization error.
        message: String,
    },
}

/// Compute the SHA-256 key for `endpoint` given its table schemas and policy.
pub fn endpoint_cache_key(
    endpoint: &EndpointIr,
    workspace: &WorkspaceIr,
    policy: &PolicySpec,
) -> Result<[u8; 32], CacheError> {
    let referenced: BTreeSet<&str> = endpoint
        .accesses
        .iter()
        .map(|access| access.table.as_str())
        .collect();
    let schemas: Vec<&TableSchema> = referenced
        .iter()
        .filter_map(|table| workspace.tables.iter().find(|schema| schema.name == *table))
        .collect();

    let mut canonical = String::new();
    canonicalize(&to_value(endpoint)?, &mut canonical);
    canonical.push('\n');
    canonicalize(&to_value(&schemas)?, &mut canonical);
    canonical.push('\n');
    canonicalize(
        &to_value(&workspace.security_definer_functions)?,
        &mut canonical,
    );
    canonical.push('\n');
    canonicalize(&to_value(policy)?, &mut canonical);

    Ok(hash_cache_key(
        KEY_DOMAIN,
        env!("CARGO_PKG_VERSION"),
        &canonical,
    ))
}

fn hash_cache_key(domain: &[u8], version: &str, canonical: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(version.as_bytes());
    hasher.update(b"\0");
    hasher.update(canonical.as_bytes());
    hasher.finalize().into()
}

/// Whether `outcome` is deterministic enough to cache across runs.
///
/// Solver timeouts, worker failures, protocol errors, and solver `unknown`
/// results depend on machine load or transient solver state, so they must
/// always be re-evaluated instead of pinning a transient result.
#[must_use]
pub fn is_cacheable(outcome: &VerificationOutcome) -> bool {
    let VerificationOutcome::Unmodeled { reason } = outcome else {
        return true;
    };
    let lower = reason.to_ascii_lowercase();
    !(lower.contains("returned unknown:")
        || lower.contains("solver worker")
        || lower.contains("protocol")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("out of memory")
        || lower.contains("memout"))
}

/// Thread-safe in-memory map of cache keys to endpoint verdicts.
#[derive(Debug, Default)]
pub struct IrCache {
    entries: RwLock<HashMap<[u8; 32], EndpointVerdict>>,
}

impl IrCache {
    /// Create an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up a cached verdict.
    #[must_use]
    pub fn get(&self, key: &[u8; 32]) -> Option<EndpointVerdict> {
        let entries = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.get(key).cloned()
    }

    /// Store a verdict if it is deterministic enough to cache.
    pub fn insert(&self, key: [u8; 32], verdict: EndpointVerdict) {
        if !is_cacheable(&verdict.outcome) {
            return;
        }
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.insert(key, verdict);
    }

    /// Number of cached verdicts.
    #[must_use]
    pub fn len(&self) -> usize {
        let entries = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.len()
    }

    /// Whether the cache holds no verdicts.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Load a cache file, returning an empty cache when the file does not exist.
    pub fn load_file(path: &Path) -> Result<Self, CacheError> {
        let source = match fs::read_to_string(path) {
            Ok(source) => source,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::new()),
            Err(source) => {
                return Err(CacheError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let document: CacheFile =
            serde_json::from_str(&source).map_err(|error| CacheError::Invalid {
                path: path.to_path_buf(),
                message: error.to_string(),
            })?;
        if document.version != CACHE_FORMAT_VERSION {
            return Err(CacheError::Invalid {
                path: path.to_path_buf(),
                message: format!(
                    "unsupported cache version {}; expected {CACHE_FORMAT_VERSION}",
                    document.version
                ),
            });
        }
        let cache = Self::new();
        for (encoded, verdict) in document.entries {
            let bytes = hex::decode(&encoded).map_err(|error| CacheError::Invalid {
                path: path.to_path_buf(),
                message: format!("invalid cache key `{encoded}`: {error}"),
            })?;
            let key: [u8; 32] = bytes.try_into().map_err(|_| CacheError::Invalid {
                path: path.to_path_buf(),
                message: format!("cache key `{encoded}` must decode to 32 bytes"),
            })?;
            cache.insert(key, verdict);
        }
        Ok(cache)
    }

    /// Persist every cacheable verdict to `path` as deterministic JSON.
    pub fn save_file(&self, path: &Path) -> Result<(), CacheError> {
        let entries: BTreeMap<String, EndpointVerdict> = {
            let guard = self
                .entries
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .iter()
                .filter(|(_, verdict)| is_cacheable(&verdict.outcome))
                .map(|(key, verdict)| (hex::encode(key), verdict.clone()))
                .collect()
        };
        let document = CacheFile {
            version: CACHE_FORMAT_VERSION,
            entries,
        };
        let json =
            serde_json::to_string_pretty(&document).map_err(|error| CacheError::Serialization {
                message: error.to_string(),
            })?;
        reject_symlink(path).map_err(|source| CacheError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        fs::write(path, format!("{json}\n")).map_err(|source| CacheError::Write {
            path: path.to_path_buf(),
            source,
        })
    }
}

fn reject_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to write cache through symlink `{}`",
                path.display()
            ),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheFile {
    version: u32,
    entries: BTreeMap<String, EndpointVerdict>,
}

fn to_value<T: Serialize>(value: T) -> Result<Value, CacheError> {
    serde_json::to_value(value).map_err(|error| CacheError::Serialization {
        message: error.to_string(),
    })
}

fn canonicalize(value: &Value, output: &mut String) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            output.push_str(&value.to_string());
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                canonicalize(item, output);
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            output.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&Value::String(key.clone()).to_string());
                output.push(':');
                canonicalize(item, output);
            }
            output.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use authproof_ir::{
        DataAccess, EndpointIr, HttpMethod, PolicySpec, Predicate, QueryOp, SourceSpan,
        TableSchema, VerificationOutcome, WorkspaceIr,
    };

    use super::*;

    fn policy() -> PolicySpec {
        PolicySpec::from_str(
            "version: 1\nroles: [member]\ntenant_tables:\n  - table: invoices\n    tenant_column: org_id\n",
        )
        .unwrap()
    }

    fn workspace() -> WorkspaceIr {
        WorkspaceIr {
            endpoints: Vec::new(),
            tables: vec![TableSchema {
                name: "invoices".to_owned(),
                columns: vec!["id".to_owned(), "org_id".to_owned()],
                rls_enabled: false,
                rls_forced: false,
                policies: Vec::new(),
                span: SourceSpan {
                    file: PathBuf::from("schema.sql"),
                    line: 1,
                    column: 1,
                    byte_start: 0,
                    byte_end: 10,
                },
            }],
            security_definer_functions: Vec::new(),
        }
    }

    fn endpoint() -> EndpointIr {
        EndpointIr {
            id: "GET /api/invoices/{invoice_id}".to_owned(),
            method: HttpMethod::Get,
            path: "/api/invoices/{invoice_id}".to_owned(),
            handler_name: "get_invoice".to_owned(),
            guards: Vec::new(),
            accesses: vec![DataAccess {
                table: "invoices".to_owned(),
                op: QueryOp::Select,
                filters: vec![Predicate::Opaque("raw(x)".to_owned())],
                uses_service_role: false,
                is_raw_dynamic_sql: false,
                span: SourceSpan {
                    file: PathBuf::from("app.py"),
                    line: 10,
                    column: 1,
                    byte_start: 0,
                    byte_end: 10,
                },
            }],
            span: SourceSpan {
                file: PathBuf::from("app.py"),
                line: 10,
                column: 1,
                byte_start: 0,
                byte_end: 10,
            },
            unmodeled_notes: Vec::new(),
            session_gucs: Vec::new(),
            referenced_functions: Vec::new(),
        }
    }

    #[test]
    fn key_changes_with_ir_schema_and_policy() {
        let workspace = workspace();
        let policy = policy();
        let endpoint = endpoint();
        let base = endpoint_cache_key(&endpoint, &workspace, &policy).unwrap();

        let mut changed_endpoint = endpoint.clone();
        changed_endpoint.path = "/api/invoices/{id}".to_owned();
        assert_ne!(
            base,
            endpoint_cache_key(&changed_endpoint, &workspace, &policy).unwrap()
        );

        let mut changed_workspace = workspace.clone();
        changed_workspace.tables[0].rls_enabled = true;
        assert_ne!(
            base,
            endpoint_cache_key(&endpoint, &changed_workspace, &policy).unwrap()
        );

        let mut changed_policy = policy.clone();
        changed_policy.roles.push("admin".to_owned());
        assert_ne!(
            base,
            endpoint_cache_key(&endpoint, &workspace, &changed_policy).unwrap()
        );
    }

    #[test]
    fn key_ignores_unrelated_table_schemas() {
        let mut extended = workspace();
        extended.tables.push(TableSchema {
            name: "unrelated".to_owned(),
            columns: vec!["id".to_owned()],
            rls_enabled: false,
            rls_forced: false,
            policies: Vec::new(),
            span: extended.tables[0].span.clone(),
        });
        let policy = policy();
        let endpoint = endpoint();
        let baseline = endpoint_cache_key(&endpoint, &workspace(), &policy).unwrap();
        assert_eq!(
            baseline,
            endpoint_cache_key(&endpoint, &extended, &policy).unwrap()
        );
    }

    #[test]
    fn disk_roundtrip_is_deterministic_and_skips_timeouts() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(CACHE_FILE_NAME);
        let cache = IrCache::new();
        let verdict = EndpointVerdict {
            endpoint_id: "GET /api/invoices/{invoice_id}".to_owned(),
            span: endpoint().span,
            outcome: VerificationOutcome::ProvenSafe,
        };
        cache.insert([7; 32], verdict.clone());
        cache.insert(
            [9; 32],
            EndpointVerdict {
                endpoint_id: "GET /timeout".to_owned(),
                span: verdict.span.clone(),
                outcome: VerificationOutcome::Unmodeled {
                    reason: "solver timeout".to_owned(),
                },
            },
        );
        cache.save_file(&path).unwrap();
        let first = fs::read_to_string(&path).unwrap();

        let loaded = IrCache::load_file(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(&[7; 32]), Some(verdict));
        assert_eq!(loaded.get(&[9; 32]), None);

        loaded.save_file(&path).unwrap();
        assert_eq!(first, fs::read_to_string(&path).unwrap());
    }

    #[test]
    fn key_changes_with_domain_and_binary_version() {
        let canonical = "{}";
        let base = hash_cache_key(KEY_DOMAIN, env!("CARGO_PKG_VERSION"), canonical);
        assert_eq!(KEY_DOMAIN, b"authoof-ir-cache-v2\0");
        assert_ne!(
            base,
            hash_cache_key(
                b"authoof-ir-cache-v1\0",
                env!("CARGO_PKG_VERSION"),
                canonical
            )
        );
        assert_ne!(base, hash_cache_key(KEY_DOMAIN, "0.0.0", canonical));
    }

    #[test]
    fn transient_failures_are_never_cacheable() {
        let transient = [
            "solver timeout",
            "Solver Timeout",
            "solver returned unknown: incomplete",
            "solver worker crashed",
            "protocol error: unexpected response",
            "request timed out",
            "out of memory",
            "memout while solving",
        ];
        for reason in transient {
            let outcome = VerificationOutcome::Unmodeled {
                reason: reason.to_owned(),
            };
            assert!(!is_cacheable(&outcome), "must not cache {reason:?}");
        }

        let deterministic = [
            "opaque SQL predicate cannot be modeled soundly",
            "unresolved call to `list_invoices` cannot be modeled soundly",
            "custom_invariant 'x' expression is not yet supported by the SMT compiler",
        ];
        for reason in deterministic {
            let outcome = VerificationOutcome::Unmodeled {
                reason: reason.to_owned(),
            };
            assert!(is_cacheable(&outcome), "should cache {reason:?}");
        }

        let cache = IrCache::new();
        for (index, reason) in transient.into_iter().enumerate() {
            cache.insert(
                [u8::try_from(index).unwrap_or(u8::MAX); 32],
                EndpointVerdict {
                    endpoint_id: "GET /transient".to_owned(),
                    span: endpoint().span,
                    outcome: VerificationOutcome::Unmodeled {
                        reason: reason.to_owned(),
                    },
                },
            );
        }
        assert!(cache.is_empty());
    }

    #[test]
    fn missing_disk_cache_starts_empty() {
        let temp = tempfile::tempdir().unwrap();
        let cache = IrCache::load_file(&temp.path().join("missing.json")).unwrap();
        assert!(cache.is_empty());
    }
}
