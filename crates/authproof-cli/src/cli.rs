//! Command-line argument definitions for `authoof`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Deterministic authorization and tenant-isolation verifier.
#[derive(Debug, Parser)]
#[command(name = "authoof", version, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `authoof` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a project and draft an `authoof.yaml` policy file.
    Init(InitArgs),
    /// Verify a project against its policy and report findings.
    Check(CheckArgs),
    /// Record current violations in `.authoof-baseline.json`.
    Baseline(BaselineArgs),
    /// Generate a self-contained HTML permissions matrix report.
    Report(ReportArgs),
    /// Generate an Ed25519 signing keypair.
    Keygen(KeygenArgs),
    /// Verify a workspace and emit a signed compliance proof bundle.
    Prove(ProveArgs),
    /// Verify a proof bundle offline against a public key.
    VerifyBundle(VerifyBundleArgs),
    /// Run the local stdio MCP server for coding agents.
    Mcp(McpArgs),
    /// Print ready-to-paste MCP and hook snippets for Claude Code and Cursor.
    SetupAgent(SetupAgentArgs),
}

/// Arguments for `authoof init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Project root to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Overwrite an existing `authoof.yaml`.
    #[arg(long)]
    pub force: bool,
}

/// Output format for `authoof check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Compiler-style diagnostics with a summary footer.
    Human,
    /// Machine-readable JSON document.
    Json,
    /// SARIF 2.1.0 log for code scanning.
    Sarif,
}

/// Arguments for `authoof check`.
#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Project root to verify.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Policy file to load (relative paths resolve against the current directory; default: `<PATH>/authoof.yaml`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
    /// Baseline file whose recorded violations are suppressed.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
    /// Verify only endpoints affected by files changed since `<REF>`.
    #[arg(long, value_name = "REF")]
    pub diff: Option<String>,
    /// Exit non-zero when any endpoint is `Unmodeled`.
    #[arg(long)]
    pub strict_unmodeled: bool,
    /// Write compiled SMT-LIB2 scripts for audit into `<DIR>`.
    #[arg(long, value_name = "DIR")]
    pub dump_smt: Option<PathBuf>,
    /// Write pytest regression tests for proven violations into `<DIR>`.
    #[arg(long, value_name = "DIR")]
    pub emit_tests: Option<PathBuf>,
    /// Per-query Z3 timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
    /// Reuse and persist `.authoof-cache.json` under the project root.
    #[arg(long)]
    pub cache: bool,
}

/// Arguments for `authoof baseline`.
#[derive(Debug, Args)]
pub struct BaselineArgs {
    /// Project root to verify.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Policy file to load (relative paths resolve against the current directory; default: `<PATH>/authoof.yaml`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}

/// Arguments for `authoof report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Project root to verify.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Destination path for the self-contained HTML report.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Policy file to load (relative paths resolve against the current directory; default: `<PATH>/authoof.yaml`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Per-query Z3 timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
}

/// Arguments for `authoof keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Destination path for the private Ed25519 key.
    #[arg(long, value_name = "FILE")]
    pub out_private: PathBuf,
    /// Destination path for the public Ed25519 key.
    #[arg(long, value_name = "FILE")]
    pub out_public: PathBuf,
}

/// Arguments for `authoof prove`.
#[derive(Debug, Args)]
pub struct ProveArgs {
    /// Project root to verify.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Policy file to load (relative paths resolve against the current directory; default: `<PATH>/authoof.yaml`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Ed25519 private key used to sign the proof bundle.
    #[arg(long, value_name = "FILE")]
    pub key: PathBuf,
    /// Destination path for the signed JSON proof bundle.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Per-query Z3 timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
}

/// Arguments for `authoof verify-bundle`.
#[derive(Debug, Args)]
pub struct VerifyBundleArgs {
    /// Signed proof bundle to verify.
    pub bundle: PathBuf,
    /// Ed25519 public key trusted for verification.
    #[arg(long, value_name = "FILE")]
    pub public_key: PathBuf,
}

/// Arguments for `authoof mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Project root to verify.
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
    /// Policy file to load (relative paths resolve against the current directory; default: `<ROOT>/authoof.yaml`).
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Per-query Z3 timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
}

/// Arguments for `authoof setup-agent`.
#[derive(Debug, Args)]
pub struct SetupAgentArgs {
    /// Project root agents should verify.
    #[arg(default_value = ".")]
    pub path: PathBuf,
}
