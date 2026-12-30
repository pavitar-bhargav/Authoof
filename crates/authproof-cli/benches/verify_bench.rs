//! Reproducible parse-and-verify latency benchmark over all corpus fixtures.
//!
//! The harness lives in `authproof-cli` because a full parse + verify run needs
//! both `authproof-parse` and `authproof-smt`, and the workspace dependency
//! graph keeps those crates disjoint.
//!
//! Cold samples run in a fresh child process so each sample starts with an
//! empty IR cache and a newly spawned Z3 worker pool. Warm samples populate an
//! in-memory [`authproof_smt::IrCache`] once and then measure repeated
//! parse + cache-hit verification passes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use authproof_ir::PolicySpec;
use authproof_parse::parse_workspace;
use authproof_smt::{
    IrCache, VerifyOptions, verify_workspace_cached_with_options, verify_workspace_with_options,
};
use serde_json::{Value, json};

const COLD_RUNS: usize = 10;
const WARM_ITERATIONS: usize = 20;

type BenchResult<T> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    name: String,
    root: PathBuf,
    policy: PolicySpec,
}

fn main() -> BenchResult<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--worker") {
        let mode = args.get(1).map_or("cold", String::as_str);
        return run_worker(mode);
    }
    run_parent()
}

fn run_parent() -> BenchResult<()> {
    let fixtures = discover_fixtures()?;
    let fixture_count = fixtures.len();
    let endpoint_count: usize = fixtures
        .iter()
        .map(|fixture| {
            parse_workspace(&fixture.root, &fixture.policy)
                .map_or(0, |workspace| workspace.endpoints.len())
        })
        .sum();

    let binary = std::env::current_exe()?;
    let mut cold_samples = Vec::with_capacity(COLD_RUNS);
    for _ in 0..COLD_RUNS {
        cold_samples.extend(spawn_worker(&binary, "cold")?);
    }
    let warm_samples = spawn_worker(&binary, "warm")?;

    println!(
        "authoof verification benchmark ({fixture_count} fixtures, {endpoint_count} endpoints)"
    );
    println!();
    print_section("cold (empty IR cache, fresh Z3 worker pool)", &cold_samples);
    print_section("warm (populated IR cache)", &warm_samples);
    Ok(())
}

fn spawn_worker(binary: &Path, mode: &str) -> BenchResult<Vec<Value>> {
    let output = Command::new(binary).arg("--worker").arg(mode).output()?;
    if !output.status.success() {
        return Err(format!(
            "benchmark worker `{mode}` failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let payload: Value = serde_json::from_slice(&output.stdout)?;
    let samples = payload
        .get("samples")
        .and_then(Value::as_array)
        .ok_or("benchmark worker output is missing `samples`")?;
    Ok(samples.clone())
}

fn run_worker(mode: &str) -> BenchResult<()> {
    let fixtures = discover_fixtures()?;
    let options = VerifyOptions::default();
    let samples = match mode {
        "cold" => vec![run_cold_sample(&fixtures, options)?],
        "warm" => run_warm_samples(&fixtures, options)?,
        other => return Err(format!("unknown worker mode `{other}`").into()),
    };
    println!("{}", json!({ "samples": samples }));
    Ok(())
}

fn run_cold_sample(fixtures: &[Fixture], options: VerifyOptions) -> BenchResult<Value> {
    let total_start = Instant::now();
    let mut endpoints = Vec::with_capacity(fixtures.len());
    for fixture in fixtures {
        let start = Instant::now();
        let workspace = parse_workspace(&fixture.root, &fixture.policy)?;
        let report = verify_workspace_with_options(&workspace, &fixture.policy, &options)?;
        let elapsed = duration_ms(start.elapsed());
        endpoints.push(endpoint_measurement(
            &fixture.name,
            workspace
                .endpoints
                .first()
                .map(|endpoint| endpoint.id.as_str()),
            report.verdicts.len(),
            elapsed,
        ));
    }
    Ok(sample_json(duration_ms(total_start.elapsed()), &endpoints))
}

fn run_warm_samples(fixtures: &[Fixture], options: VerifyOptions) -> BenchResult<Vec<Value>> {
    let cache = IrCache::new();
    for fixture in fixtures {
        let workspace = parse_workspace(&fixture.root, &fixture.policy)?;
        let report =
            verify_workspace_cached_with_options(&workspace, &fixture.policy, &options, &cache)?;
        if report.cache_hits != 0 {
            return Err(format!(
                "warm cache for `{}` was already populated before priming",
                fixture.name
            )
            .into());
        }
    }
    let mut samples = Vec::with_capacity(WARM_ITERATIONS);
    for _ in 0..WARM_ITERATIONS {
        let total_start = Instant::now();
        let mut endpoints = Vec::with_capacity(fixtures.len());
        for fixture in fixtures {
            let start = Instant::now();
            let workspace = parse_workspace(&fixture.root, &fixture.policy)?;
            let report = verify_workspace_cached_with_options(
                &workspace,
                &fixture.policy,
                &options,
                &cache,
            )?;
            if report.cache_hits != workspace.endpoints.len() {
                return Err(format!(
                    "warm cache missed for `{}` ({} hits, {} misses)",
                    fixture.name, report.cache_hits, report.cache_misses
                )
                .into());
            }
            let elapsed = duration_ms(start.elapsed());
            endpoints.push(endpoint_measurement(
                &fixture.name,
                workspace
                    .endpoints
                    .first()
                    .map(|endpoint| endpoint.id.as_str()),
                report.verdicts.len(),
                elapsed,
            ));
        }
        samples.push(sample_json(duration_ms(total_start.elapsed()), &endpoints));
    }
    Ok(samples)
}

fn discover_fixtures() -> BenchResult<Vec<Fixture>> {
    let tests_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests");
    let mut roots = Vec::new();
    for directory in [tests_root.join("corpus"), tests_root.join("bench_fixtures")] {
        for entry in fs::read_dir(&directory)? {
            let root = entry?.path();
            let has_app = root.join("app.py").exists() || root.join("app/main.py").exists();
            if root.is_dir() && has_app {
                roots.push(root);
            }
        }
    }
    roots.sort();
    if roots.is_empty() {
        return Err(format!(
            "no benchmark fixtures found under `{}`",
            tests_root.display()
        )
        .into());
    }
    roots
        .into_iter()
        .map(|root| {
            let name = root
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            let config_path = resolve_config(&root)?;
            let source = fs::read_to_string(&config_path)?;
            let policy = PolicySpec::from_str(&source)?;
            Ok(Fixture { name, root, policy })
        })
        .collect()
}

fn resolve_config(root: &Path) -> BenchResult<PathBuf> {
    let preferred = root.join("authoof.yaml");
    if preferred.exists() {
        return Ok(preferred);
    }
    let legacy = root.join("authproof.yaml");
    if legacy.exists() {
        return Ok(legacy);
    }
    Err(format!(
        "no authoof.yaml or authproof.yaml found in `{}`",
        root.display()
    )
    .into())
}

fn endpoint_measurement(
    fixture: &str,
    endpoint_id: Option<&str>,
    verdict_count: usize,
    elapsed_ms: f64,
) -> Value {
    json!({
        "fixture": fixture,
        "endpoint_id": endpoint_id.unwrap_or("unknown"),
        "verdicts": verdict_count,
        "ms": elapsed_ms
    })
}

fn sample_json(total_ms: f64, endpoints: &[Value]) -> Value {
    json!({
        "total_ms": total_ms,
        "endpoints": endpoints
    })
}

fn print_section(label: &str, samples: &[Value]) {
    let mut totals = Vec::with_capacity(samples.len());
    let mut endpoints = Vec::new();
    for sample in samples {
        if let Some(total) = sample.get("total_ms").and_then(Value::as_f64) {
            totals.push(total);
        }
        if let Some(items) = sample.get("endpoints").and_then(Value::as_array) {
            for item in items {
                if let Some(elapsed) = item.get("ms").and_then(Value::as_f64) {
                    endpoints.push(elapsed);
                }
            }
        }
    }
    println!("{label}");
    println!(
        "  total wall time   p50 {:.2} ms | p95 {:.2} ms | mean {:.2} ms",
        percentile(&mut totals, 50),
        percentile(&mut totals, 95),
        mean(&totals)
    );
    println!(
        "  per endpoint      p50 {:.2} ms | p95 {:.2} ms | {} observations",
        percentile(&mut endpoints, 50),
        percentile(&mut endpoints, 95),
        endpoints.len()
    );
    println!();
}

fn percentile(values: &mut [f64], percent: usize) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let rank = (percent * values.len())
        .div_ceil(100)
        .clamp(1, values.len());
    values.get(rank - 1).copied().unwrap_or(0.0)
}

fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "benchmark sample counts are far below 2^53"
    )]
    let count = values.len() as f64;
    values.iter().sum::<f64>() / count
}

fn duration_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}
