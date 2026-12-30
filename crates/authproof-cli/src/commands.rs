//! Subcommand execution and exit-code policy.

use std::fs;

use authproof_smt::{CACHE_FILE_NAME, DEFAULT_SOLVER_TIMEOUT_MS, IrCache};

use crate::cli::{
    BaselineArgs, CheckArgs, Cli, Command, InitArgs, KeygenArgs, McpArgs, OutputFormat, ProveArgs,
    ReportArgs, SetupAgentArgs, VerifyBundleArgs,
};
use crate::error::CliError;
use crate::fs_safety;
use crate::output::{stderr_line, stdout_line, write_stdout};
use crate::render::report_html;
use crate::render::{human, json, sarif};
use crate::{baseline, bundle, config, git, init, keys, mcp, pipeline, regen_tests, setup_agent};

/// Dispatch a parsed CLI invocation, returning the process exit code.
pub fn run(cli: Cli) -> Result<u8, CliError> {
    match cli.command {
        Command::Init(args) => run_init(&args),
        Command::Check(args) => run_check(&args),
        Command::Baseline(args) => run_baseline(&args),
        Command::Report(args) => run_report(&args),
        Command::Keygen(args) => run_keygen(&args),
        Command::Prove(args) => run_prove(&args),
        Command::VerifyBundle(args) => run_verify_bundle(&args),
        Command::Mcp(args) => run_mcp(&args),
        Command::SetupAgent(args) => run_setup_agent(&args),
    }
}

fn run_init(args: &InitArgs) -> Result<u8, CliError> {
    init::run(&args.path, args.force)
}

fn run_check(args: &CheckArgs) -> Result<u8, CliError> {
    let timeout_ms = resolve_timeout(args.timeout_ms)?;
    let (policy, config_path) = config::load_policy(&args.path, args.config.as_deref())?;
    let baseline = match &args.baseline {
        Some(path) => Some(baseline::load_baseline(path)?),
        None => None,
    };
    let evaluation = if args.cache {
        let cache_path = args.path.join(CACHE_FILE_NAME);
        let cache = IrCache::load_file(&cache_path)?;
        let evaluation = pipeline::evaluate_cached(
            &args.path,
            &config_path,
            &policy,
            timeout_ms,
            args.diff.as_deref(),
            baseline,
            &cache,
        )?;
        cache.save_file(&cache_path)?;
        evaluation
    } else {
        pipeline::evaluate(
            &args.path,
            &config_path,
            &policy,
            timeout_ms,
            args.diff.as_deref(),
            baseline,
        )?
    };
    if let Some(dir) = &args.dump_smt {
        evaluation.dump_smt(dir)?;
    }
    if let Some(dir) = &args.emit_tests {
        let path = regen_tests::write_tests(dir, &evaluation)?;
        stderr_line(&format!("Wrote regression tests to {}", path.display()));
    }
    if evaluation.report.verdicts.is_empty() {
        stderr_line(
            "warning: no FastAPI endpoints were discovered; check the project path and route definitions, or run `authoof init <PATH>` to see detected routes",
        );
    }
    let summary = evaluation.summary();
    let failed = summary.new_violations > 0 || (args.strict_unmodeled && summary.unmodeled > 0);
    match args.format {
        OutputFormat::Human => write_stdout(&human::render_human(&evaluation))?,
        OutputFormat::Json => stdout_line(&json::render_json(&evaluation)?)?,
        OutputFormat::Sarif => stdout_line(&sarif::render_sarif(&evaluation)?)?,
    }
    Ok(u8::from(failed))
}

fn run_baseline(args: &BaselineArgs) -> Result<u8, CliError> {
    let (policy, config_path) = config::load_policy(&args.path, args.config.as_deref())?;
    let evaluation = pipeline::evaluate(
        &args.path,
        &config_path,
        &policy,
        DEFAULT_SOLVER_TIMEOUT_MS,
        None,
        None,
    )?;
    let (path, count) = baseline::write_baseline(&args.path, &evaluation.report)?;
    stdout_line(&format!(
        "Wrote {count} violation fingerprint(s) to {}",
        path.display()
    ))?;
    stdout_line(&format!(
        "Suppress recorded violations with: authoof check <PATH> --baseline {}",
        path.display()
    ))?;
    Ok(0)
}

fn run_report(args: &ReportArgs) -> Result<u8, CliError> {
    let timeout_ms = resolve_timeout(args.timeout_ms)?;
    let (policy, config_path) = config::load_policy(&args.path, args.config.as_deref())?;
    let evaluation = pipeline::evaluate(&args.path, &config_path, &policy, timeout_ms, None, None)?;
    let html = report_html::render_html(&evaluation);
    fs_safety::ensure_parent_dir(&args.out, &args.path).map_err(|source| {
        CliError::ReportWrite {
            path: args.out.clone(),
            source,
        }
    })?;
    fs_safety::write_file(&args.out, &html).map_err(|source| CliError::ReportWrite {
        path: args.out.clone(),
        source,
    })?;
    stdout_line(&format!(
        "Wrote permissions report to {}",
        args.out.display()
    ))?;
    Ok(0)
}

fn run_keygen(args: &KeygenArgs) -> Result<u8, CliError> {
    keys::ensure_distinct_paths(&args.out_private, &args.out_public)?;
    let keypair = keys::generate_keypair();
    keys::write_private_key(&args.out_private, &keypair.private_key)?;
    keys::write_public_key(&args.out_public, &keypair.public_key)?;
    stdout_line(&format!(
        "Wrote private key to {}",
        args.out_private.display()
    ))?;
    stdout_line(&format!(
        "Wrote public key to {}",
        args.out_public.display()
    ))?;
    Ok(0)
}

fn run_prove(args: &ProveArgs) -> Result<u8, CliError> {
    let timeout_ms = resolve_timeout(args.timeout_ms)?;
    let (policy, config_path) = config::load_policy(&args.path, args.config.as_deref())?;
    let commit = git::commit_info(&args.path)?;
    let evaluation = pipeline::evaluate(&args.path, &config_path, &policy, timeout_ms, None, None)?;
    if evaluation.report.verdicts.is_empty() {
        return Err(CliError::NoEndpoints);
    }
    let signing_key = keys::load_signing_key(&args.key)?;
    bundle::write_bundle(
        &args.out,
        &args.path,
        &evaluation,
        &config_path,
        &commit,
        &signing_key,
    )?;
    stdout_line(&format!(
        "Wrote signed proof bundle to {}",
        args.out.display()
    ))?;
    Ok(0)
}

fn run_verify_bundle(args: &VerifyBundleArgs) -> Result<u8, CliError> {
    let verifying_key = keys::load_verifying_key(&args.public_key)?;
    let bytes = fs::read(&args.bundle).map_err(|source| CliError::BundleRead {
        path: args.bundle.clone(),
        source,
    })?;
    match bundle::verify_bundle(&bytes, &verifying_key) {
        Ok(()) => {
            stdout_line(
                "Proof bundle verified: valid signature, zero violations, clean worktree.",
            )?;
            Ok(0)
        }
        Err(message) => {
            stderr_line(&format!("proof bundle verification failed: {message}"));
            Ok(1)
        }
    }
}

fn run_mcp(args: &McpArgs) -> Result<u8, CliError> {
    let timeout_ms = resolve_timeout(args.timeout_ms)?;
    config::validate_root(&args.root)?;
    let root = fs::canonicalize(&args.root).map_err(|source| CliError::PathIo {
        path: args.root.clone(),
        source,
    })?;
    let config_path = config::resolve_config_path(&root, args.config.as_deref());
    config::load_policy(&root, Some(&config_path))?;
    Ok(mcp::serve(&root, &config_path, timeout_ms))
}

fn run_setup_agent(args: &SetupAgentArgs) -> Result<u8, CliError> {
    stdout_line(&setup_agent::render(&args.path)?)?;
    Ok(0)
}

fn resolve_timeout(timeout_ms: Option<u64>) -> Result<u64, CliError> {
    let value = timeout_ms.unwrap_or(DEFAULT_SOLVER_TIMEOUT_MS);
    if value == 0 {
        Err(CliError::InvalidTimeout)
    } else {
        Ok(value)
    }
}
