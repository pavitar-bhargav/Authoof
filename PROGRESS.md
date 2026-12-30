# Authoof Industry-Ready Audit Progress

## Baseline

- Environment: macOS darwin arm64; rustc/cargo 1.100.1; z3 5.5.0 (`/opt/homebrew/bin/z3`); Python 3.14.6; git 2.50.1; audit date 2026-12-30.
- Branch: `audit/industry-ready` created from clean `main` (`70a9618`).
- Baseline workspace reset: `cargo clean` was required because stale `target/` artifacts from the pre-rename checkout embedded old absolute paths and caused `tests/common/mod.rs:23` `fs::copy(...).unwrap()` to panic in `setup_agent_emits_claude_code_cursor_and_hook_snippets` and `check_with_cache_writes_and_reuses_disk_cache`. No test files were changed; after `cargo clean` all tests pass.
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: PASS (zero warnings).
- `cargo test --workspace --locked`: PASS — 150 passed, 0 failed, 0 ignored (cli 43, ir 25, parse 36, smt 46, doc-tests 0).
- `cargo build --workspace --release --locked`: PASS — `Finished \`release\` profile [optimized] target(s) in 52.52s`; `target/release/authoof` present (5,121,664 bytes).
- Dependency audit tooling: `cargo-audit` and `cargo-deny` are NOT installed in this environment (external blocker). Workaround: manual review of `Cargo.lock` and GitHub workflows; recorded here.

## Findings

### CRITICAL

#### CRIT-01 — `api_route` without `methods` silently drops the endpoint
- Location: `crates/authproof-parse/src/python/routes.rs:252-267`
- Failure mode: `@app.api_route("/path")` with no `methods=` returns `None` from `decorator_methods` because `ast::keyword_value(\`methods\`)` is `?`-propagated, so `collect_route_decorators` skips the route entirely. Any auth/tenant bug in that handler is reported as `0` endpoints and exit 0 (false safe).
- Reproduction (`/tmp/authoof-e2e-verify/repro-a`, release binary): workspace with `@app.api_route("/invoices/{invoice_id}")` and an unfiltered `select(Invoice)...`; actual output:
  ```text
  Proven Safe (UNSAT): 0 | Violations (SAT): 0 | Unmodeled: 0 | Time: 2ms
  ```
  exit 0. Expected: endpoint modeled as GET (FastAPI default) and tenant-isolation violation reported.
- Status: [FIXED] — commit `db95b42`; regression tests `api_route_without_methods_defaults_to_get` (parse) and `api_route_without_methods_is_modeled_as_get_and_checks_tenant_isolation` (CLI); full fmt/clippy/test gate passed.

### HIGH

#### HIGH-01 — Route decorator/method/path metadata is silently dropped or mis-modeled
- Location: `crates/authproof-parse/src/python/routes.rs:132-133, 163-166, 229-243, 269-277`
- Failure mode: (a) `@app.head`, `@app.options`, `@app.trace` return `None` from `parse_method` and the route is skipped entirely; (b) any non-literal decorator path becomes `""` (endpoint becomes `/`) so route rules do not match; (c) dynamic `APIRouter(prefix=...)`/`include_router(prefix=...)` becomes `""`; (d) `api_route(methods=...)` unknown/HEAD names are filtered or turned into `Any` without recording uncertainty. All are silent false-safe vectors.
- Reproduction: direct source inspection + release repro workspaces (covered by new regression tests).
- Status: [FIXED] — commit `8c04c7a`; regression tests `head_options_trace_decorators_are_modeled`, `dynamic_route_path_and_router_prefix_are_unmodeled_not_dropped` (parse), `dynamic_route_path_is_unmodeled_not_proven_safe` (CLI); full gate passed.

#### HIGH-02 — Router resolution loses repeated includes and cross-file routers
- Location: `crates/authproof-parse/src/python/routes.rs:190` (`includes.iter().find(...)` only first edge); `crates/authproof-parse/src/python/mod.rs` extracts each Python file in isolation
- Failure mode: if a router is mounted more than once with different prefixes/guards, only the first mount is considered, silently omitting guards/prefixes for the others. If a router defined in `routers.py` is mounted in `main.py` via `app.include_router(imported_router, prefix=..., dependencies=...)`, the router is treated as un-mounted root, losing the prefix and guards -> route rules may not match and a protected endpoint can be ProvenSafe.
- Reproduction: source inspection; regression tests to be added.
- Status: [FIXED] — commit `d7b4e02`; all repeated mounts resolved, unresolved/cross-file includes conservatively mark router-backed endpoints Unmodeled; regression tests `router_mounted_multiple_times_yields_each_mount`, `cross_file_router_include_marks_router_endpoints_unmodeled` (parse), `cross_file_router_cannot_be_proven_safe` (CLI); full gate passed.

#### HIGH-03 — Custom `tenant_column`/`owner_column` is conflated with literal `org_id`/`owner_id`
- Location: `crates/authproof-smt/src/expr.rs:299-331` (`field_expr`, `FieldRef::ResourceField`)
- Failure mode: when a tenant rule specifies `tenant_column: tenant_id` and the table also has an unrelated `org_id` column, the tenant rule match fails and the fallback `match column.as_str() { "org_id" => "resource_org_id", ... }` maps the unrelated column to the tenant symbol. A handler filtering `Invoice.org_id == user.org_id` is checked as if it filtered `tenant_id`, yielding false `ProvenSafe`.
- Reproduction (`/tmp/authoof-e2e-verify/repro-b`, release binary): schema `invoices(id, tenant_id, org_id)`, policy `tenant_column: tenant_id`, handler filters `Invoice.id == invoice_id, Invoice.org_id == user.org_id`; actual output:
  ```text
  Proven Safe (UNSAT): 1 | Violations (SAT): 0 | Unmodeled: 0 | Time: 40ms
  ```
  exit 0. Expected: `ProvenViolation` (`tenant-isolation`) because `tenant_id` is unfiltered.
- Status: [FIXED] (commit `d6abfe7`) — added custom tenant/owner column mapping that only aliases the configured columns to the base symbols and uses collision-free symbols for unrelated columns; regression test `custom_tenant_column_does_not_conflate_unrelated_org_id_filter` (CLI); full gate passed.

#### HIGH-04 — `ALTER POLICY` / `DROP POLICY` silently ignored, causing stale-policy false safe
- Location: `crates/authproof-parse/src/sql/statements.rs:107-145` (`_ => {}` catch-all); `crates/authproof-parse/src/lib.rs:357-381` (`merge_table` only extends policies)
- Failure mode: a later migration loosening a policy via `ALTER POLICY ... USING (true) WITH CHECK (true)` or removing it via `DROP POLICY` has no effect on the IR; the stale strict policy remains and the endpoint is ProvenSafe even though the database is now permissive.
- Reproduction (`/tmp/authoof-e2e-verify/repro-c`, release binary): `CREATE POLICY tenant ... USING (org_id = current_setting('app.tenant_id')::int)`, then `ALTER POLICY tenant ON invoices USING (true) WITH CHECK (true);`; actual output:
  ```text
  Proven Safe (UNSAT): 1 | Violations (SAT): 0 | Unmodeled: 0 | Time: 5ms
  ```
  exit 0. Expected: `ProvenViolation` (`rls-permissive` and/or `tenant-isolation`).
- Status: [FIXED] — ordered policy deltas (`Upsert`/`Remove`/`Rename`/`Alter`) applied across migration files; `ALTER POLICY` updates using/with-check predicates and `DROP POLICY` removes the policy. Regression tests: `alter_policy_permissive_loosening_is_detected` (CLI), `alter_policy_apply_updates_existing_policy`, `alter_policy_rename_updates_policy_name`, `drop_policy_removes_policy`, `duplicate_create_policy_replaces_same_name`, `alter_policy_applies_across_migration_files` (parse); full gate passed.

#### HIGH-05 — `ALTER FUNCTION` / `DROP FUNCTION` and duplicate policy names mishandled
- Location: `crates/authproof-parse/src/sql/statements.rs:107-145`; `crates/authproof-parse/src/sql/statements.rs:121-136`
- Failure mode: (a) `ALTER FUNCTION ... SECURITY DEFINER` is ignored so a function becoming `SECURITY DEFINER` is not flagged `Unmodeled`; `ALTER FUNCTION ... SECURITY INVOKER` after `CREATE FUNCTION ... SECURITY DEFINER` leaves a stale detection (conservative false Unmodeled, but semantics wrong); `DROP FUNCTION` leaves stale detector; (b) `CREATE POLICY` with an existing policy name on the same table should replace per PostgreSQL semantics but the parser accumulates duplicates (`Accumulator::merge_table` extends), making policy conjunctions/disjunctions stale.
- Reproduction: source inspection of sqlparser 0.64 AST and `statements.rs`.
- Status: [FIXED] — `CREATE/ALTER/DROP FUNCTION` security-definer deltas (`SetDefiner`, `Rename`) applied sequentially across files; duplicate `CREATE POLICY` replaces same-name policy in place. Regression tests: `alter_function_security_definer_is_unmodeled` (CLI), `alter_and_drop_function_update_security_definer_state`, `alter_function_rename_preserves_security_definer`, `duplicate_create_policy_replaces_same_name` (parse); full gate passed.

### MEDIUM

#### MED-01 — Key writer follows symlinks and writes before setting permissions
- Location: `crates/authproof-cli/src/keys.rs:43-83`
- Failure mode: `write_key` uses `OpenOptions::create(true).truncate(true)` without `O_NOFOLLOW`, then writes the private key payload before `set_permissions(0600)`. A pre-existing symlink at the key path can clobber an arbitrary file, and an existing file can be briefly readable with broader permissions. Fix with unique sibling temp file (`create_new`, mode set at creation) + atomic rename, and reject symlink target.
- Reproduction: source inspection; regression tests to be added.
- Status: [FIXED] — `write_key` rejects symlink targets, writes to a unique sibling temp file created with `create_new` and the final permissions set before any key material is written, fsyncs, then atomically renames. Regression tests `keygen_rejects_symlink_targets`, `keygen_replaces_existing_key_with_owner_only_permissions` (CLI); full gate passed.

#### MED-02 — MCP tools accept undeclared arguments despite `additionalProperties: false`
- Location: `crates/authproof-cli/src/mcp/tools.rs:229-260, 474-488`
- Failure mode: tool schemas advertise `additionalProperties: false`, but `tools::call` only checks required keys and ignores extra keys; clients get silent acceptance instead of JSON-RPC `-32602` Invalid params.
- Reproduction: live MCP `tools/call` with extra argument.
- Status: [FIXED] — each tool now rejects undeclared keys with `InvalidArguments` (JSON-RPC `-32602`) matching its published `additionalProperties: false` schema. Regression test `mcp_rejects_unknown_tool_arguments` (CLI MCP tests); full gate passed.

#### MED-03 — README says `prove` requires clean worktree; implementation checks only at `verify-bundle`
- Location: `README.md:140`; `crates/authproof-cli/src/commands.rs` (`run_prove` / `run_verify_bundle`); `crates/authproof-cli/tests/proof_bundles.rs:231-250`
- Failure mode: docs drift: `prove` succeeds on a dirty tree and records `git.dirty=true`; `verify-bundle` rejects dirty bundles. Existing test locks this contract, so the accurate fix is documentation.
- Reproduction: read README + existing test; live run in Phase 5.
- Status: [FIXED] — README now states `prove` records commit SHA and dirty flag while `verify-bundle` rejects dirty-tree bundles, documents that bundles with proven violations are rejected while unmodeled endpoints are recorded, and documents cross-file router mounting as conservatively `Unmodeled`. Existing `verify_bundle_rejects_dirty_repository_proof` locks the behavior; full gate passed.

#### MED-04 — `init` ignores existing legacy `authproof.yaml`
- Location: `crates/authproof-cli/src/init.rs:16-22`
- Failure mode: if only legacy `authproof.yaml` exists, `authoof init` creates `authoof.yaml` (allowed, but `init` reports "drafted new config" and shadows the legacy file; user may unknowingly overwrite effective policy precedence). Also `--force` behavior with legacy config unclear. Fix to refuse unless `--force` when either config exists.
- Reproduction: source inspection.
- Status: [FIXED] — `init` now refuses when either `authoof.yaml` or legacy `authproof.yaml` exists unless `--force` is passed, naming the existing file. Regression test `init_refuses_to_overwrite_legacy_authproof_yaml` (CLI); full gate passed.

### LOW

#### LOW-01 — Baseline JSON accepts unknown fields
- Location: `crates/authproof-cli/src/baseline.rs:18-31`
- Failure mode: `BaselineDocument`/`BaselineEntry` lacked `#[serde(deny_unknown_fields)]`, so typos in baseline files were silently ignored.
- Status: [FIXED] — added `#[serde(deny_unknown_fields)]` to both structs; regression test `baseline_rejects_unknown_fields` (CLI); full gate passed.

#### LOW-02 — Violation fingerprint concatenation has no separators
- Location: `crates/authproof-cli/src/baseline.rs` (`violation_fingerprint`)
- Failure mode: concatenating normalized file + endpoint id + rule id without length prefix/separators allows theoretical ambiguity (`ab`+`c` vs `a`+`bc`).
- Status: [OPEN] — intentionally left unchanged for baseline compatibility: existing baselines and test `baseline_suppresses_debt_and_fails_on_new_violations` lock the `sha256(file + endpoint_id + rule_id)` fingerprint; changing it would invalidate every existing baseline file. Documented as a LOW residual risk.

#### LOW-03 — Sanitized SMT symbol collisions
- Location: `crates/authproof-smt/src/expr.rs:518-534` (`sanitize`)
- Failure mode: hex-escaping non-alphanumeric characters with `_xx` collides with literal underscores/digits in distinct identifier names, merging distinct fields/GUCs.
- Status: [FIXED] — non-identifier bytes now escape as `$xx` (a valid SMT-LIB simple-symbol character not valid in Python/SQL identifiers), making the encoding injective while preserving ordinary names; unit test `expr::tests::sanitize_is_injective_for_escaped_names`; full gate passed.

#### LOW-04 — `rls_forced` parsed but unused in verification model
- Location: `crates/authproof-parse/src/sql/statements.rs`; `crates/authproof-smt/src/rls.rs`
- Failure mode: `ALTER TABLE ... FORCE ROW LEVEL SECURITY` is tracked but never influences checks; owner-role bypass assumptions may differ from PostgreSQL semantics.
- Status: [FIXED] — limitation documented in README ("What it does not prove"): verifier assumes the application database role is not the table owner because `rls_forced`/owner-bypass semantics are not modeled.

#### LOW-05 — SQL policy `TO` roles ignored
- Location: `crates/authproof-parse/src/sql/statements.rs`; `crates/authproof-ir/src/model.rs`; `crates/authproof-smt/src/compiler.rs`; `crates/authproof-smt/src/rls.rs`
- Failure mode: RLS `TO role` clause was discarded; policies were applied to all roles, which could be unsound for role-restricted restrictive policies.
- Status: [FIXED] — `RlsPolicy.roles` now preserves `TO` roles for CREATE and ALTER POLICY (with `PUBLIC` normalized to all roles); non-`PUBLIC` role-scoped policies produce an explicit `Unmodeled` issue instead of being applied to every role. Regression tests `policy_role_targets_are_preserved_and_public_means_all_roles` (parse), `role_scoped_rls_policy_is_unmodeled_not_safe` (CLI); README documents the limitation; full gate passed.
