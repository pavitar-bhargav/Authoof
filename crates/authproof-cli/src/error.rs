//! User-facing errors for configuration, I/O, parsing, and solver failures.

use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;

use authproof_parse::ParseError;
use authproof_smt::{CacheError, SolverError};
use miette::Diagnostic;
use thiserror::Error;

/// Fatal CLI failures that map to exit code `2`.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("project path `{path}` does not exist or is not a directory")]
    InvalidProjectPath { path: PathBuf },
    #[error("configuration file `{path}` already exists")]
    ConfigExists { path: PathBuf },
    #[error("failed to read configuration `{path}`: {source}")]
    ConfigRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid configuration `{path}`: {message}")]
    ConfigInvalid { path: PathBuf, message: String },
    #[error("generated policy draft failed validation: {message}")]
    DraftInvalid { message: String },
    #[error("failed to write configuration `{path}`: {source}")]
    ConfigWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read baseline `{path}`: {source}")]
    BaselineRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid baseline `{path}`: {message}")]
    BaselineInvalid { path: PathBuf, message: String },
    #[error("failed to write baseline `{path}`: {source}")]
    BaselineWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to create SMT output directory `{path}`: {source}")]
    DumpDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write SMT script `{path}`: {source}")]
    DumpWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write report `{path}`: {source}")]
    ReportWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to create test output directory `{path}`: {source}")]
    EmitTestsDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write generated tests `{path}`: {source}")]
    EmitTestsWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read key `{path}`: {source}")]
    KeyRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write key `{path}`: {source}")]
    KeyWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid private key `{path}`: {message}")]
    InvalidPrivateKey { path: PathBuf, message: String },
    #[error("invalid public key `{path}`: {message}")]
    InvalidPublicKey { path: PathBuf, message: String },
    #[error("private and public key output paths refer to the same file `{path}`")]
    KeyPathCollision { path: PathBuf },
    #[error(
        "no API endpoints were discovered; refusing to produce or accept an empty proof bundle"
    )]
    NoEndpoints,
    #[error("failed to read proof bundle `{path}`: {source}")]
    BundleRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write proof bundle `{path}`: {source}")]
    BundleWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to resolve path `{path}`: {source}")]
    PathIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("`--timeout-ms` must be greater than zero")]
    InvalidTimeout,
    #[error("git operation failed: {message}")]
    Git { message: String },
    #[error("failed to serialize output: {message}")]
    Serialization { message: String },
    #[error("failed to write output: {source}")]
    OutputWrite {
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Cache(#[from] CacheError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Solver(#[from] SolverError),
}

impl Diagnostic for CliError {
    fn code(&self) -> Option<Box<dyn fmt::Display + '_>> {
        let code = match self {
            Self::InvalidProjectPath { .. } => "authoof::project-path",
            Self::ConfigExists { .. }
            | Self::ConfigRead { .. }
            | Self::ConfigInvalid { .. }
            | Self::DraftInvalid { .. }
            | Self::ConfigWrite { .. }
            | Self::InvalidTimeout => "authoof::config",
            Self::BaselineRead { .. }
            | Self::BaselineInvalid { .. }
            | Self::BaselineWrite { .. } => "authoof::baseline",
            Self::DumpDir { .. }
            | Self::DumpWrite { .. }
            | Self::ReportWrite { .. }
            | Self::PathIo { .. } => "authoof::io",
            Self::EmitTestsDir { .. } | Self::EmitTestsWrite { .. } => "authoof::emit-tests",
            Self::KeyRead { .. }
            | Self::KeyWrite { .. }
            | Self::InvalidPrivateKey { .. }
            | Self::InvalidPublicKey { .. }
            | Self::KeyPathCollision { .. } => "authoof::keys",
            Self::BundleRead { .. } | Self::BundleWrite { .. } | Self::NoEndpoints => {
                "authoof::bundle"
            }
            Self::Git { .. } => "authoof::git",
            Self::Serialization { .. } | Self::OutputWrite { .. } => "authoof::output",
            Self::Cache(_) => "authoof::cache",
            Self::Parse(_) => "authoof::parse",
            Self::Solver(_) => "authoof::solver",
        };
        Some(Box::new(code))
    }

    fn help(&self) -> Option<Box<dyn fmt::Display + '_>> {
        let help = match self {
            Self::InvalidProjectPath { .. } => {
                "Pass an existing directory as `[PATH]`, for example `authoof check .`."
            }
            Self::ConfigExists { .. } => {
                "Edit the existing policy file, or re-run `authoof init <PATH> --force` to overwrite it."
            }
            Self::ConfigRead { source, .. } if source.kind() == ErrorKind::NotFound => {
                "Run `authoof init <PATH>` to generate a starter `authoof.yaml`, or pass the correct `--config` path."
            }
            Self::ConfigRead { .. } => "Check that the configuration file is readable.",
            Self::ConfigInvalid { .. } => {
                "Fix the YAML syntax or policy fields, or run `authoof init <PATH>` to draft a valid starter policy."
            }
            Self::DraftInvalid { .. } => {
                "Please report this as an authoof bug: the generated draft should always validate."
            }
            Self::ConfigWrite { .. } | Self::BaselineWrite { .. } => {
                "Check that the project directory is writable and try again."
            }
            Self::BaselineRead { source, .. } if source.kind() == ErrorKind::NotFound => {
                "Run `authoof baseline <PATH>` to create a baseline, or point `--baseline` at an existing file."
            }
            Self::BaselineRead { .. } => "Check that the baseline file is readable.",
            Self::BaselineInvalid { .. } => {
                "Regenerate the baseline with `authoof baseline <PATH>`."
            }
            Self::DumpDir { .. } | Self::DumpWrite { .. } => {
                "Choose a writable directory for `--dump-smt` and try again."
            }
            Self::ReportWrite { .. } | Self::BundleWrite { .. } => {
                "Choose a writable destination path for `--out` and try again."
            }
            Self::EmitTestsDir { .. } | Self::EmitTestsWrite { .. } => {
                "Choose a writable directory for `--emit-tests` and try again."
            }
            Self::KeyRead { .. } => "Check that the key file path exists and is readable.",
            Self::KeyWrite { .. } => {
                "Choose a writable destination path for the key file and try again."
            }
            Self::InvalidPrivateKey { .. } => {
                "Provide a raw base64-encoded 32-byte Ed25519 private key generated by `authoof keygen`."
            }
            Self::InvalidPublicKey { .. } => {
                "Provide a raw base64-encoded 32-byte Ed25519 public key generated by `authoof keygen`."
            }
            Self::KeyPathCollision { .. } => {
                "Choose different paths for `--out-private` and `--out-public`."
            }
            Self::NoEndpoints => {
                "Point `authoof prove` at a project containing at least one FastAPI endpoint; use `authoof check` for schema-only workspaces."
            }
            Self::BundleRead { .. } => "Check that the proof bundle path exists and is readable.",
            Self::PathIo { .. } => "Check that the path exists and is accessible to your user.",
            Self::InvalidTimeout => {
                "Pass a positive millisecond timeout, for example `--timeout-ms 2000`."
            }
            Self::Git { .. } => {
                "Run inside a git repository with at least one commit; for `check --diff`, pass a valid commit, branch, or tag ref."
            }
            Self::Serialization { .. } => "Please report this as an authoof bug.",
            Self::OutputWrite { .. } => "Check that standard output is writable and try again.",
            Self::Cache(_) => {
                "Delete `.authoof-cache.json` and re-run `authoof check`, or check that the project directory is writable."
            }
            Self::Parse(_) => {
                "Fix the reported source error, or use a supported FastAPI/SQLAlchemy/PostgreSQL construct so the endpoint can be modeled soundly."
            }
            Self::Solver(SolverError::Z3NotFound) => {
                "Install Z3 and ensure the `z3` binary is on your PATH, then re-run the command."
            }
            Self::Solver(_) => {
                "Check that Z3 is installed and functioning, then re-run the command."
            }
        };
        Some(Box::new(help))
    }
}
