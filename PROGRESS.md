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
- Status: [FIXED] (commit `db100d9`) — ordered policy deltas (`Upsert`/`Remove`/`Rename`/`Alter`) applied across migration files; `ALTER POLICY` updates using/with-check predicates and `DROP POLICY` removes the policy. Regression tests: `alter_policy_permissive_loosening_is_detected` (CLI), `alter_policy_apply_updates_existing_policy`, `alter_policy_rename_updates_policy_name`, `drop_policy_removes_policy`, `duplicate_create_policy_replaces_same_name`, `alter_policy_applies_across_migration_files` (parse); full gate passed.

#### HIGH-05 — `ALTER FUNCTION` / `DROP FUNCTION` and duplicate policy names mishandled
- Location: `crates/authproof-parse/src/sql/statements.rs:107-145`; `crates/authproof-parse/src/sql/statements.rs:121-136`
- Failure mode: (a) `ALTER FUNCTION ... SECURITY DEFINER` is ignored so a function becoming `SECURITY DEFINER` is not flagged `Unmodeled`; `ALTER FUNCTION ... SECURITY INVOKER` after `CREATE FUNCTION ... SECURITY DEFINER` leaves a stale detection (conservative false Unmodeled, but semantics wrong); `DROP FUNCTION` leaves stale detector; (b) `CREATE POLICY` with an existing policy name on the same table should replace per PostgreSQL semantics but the parser accumulates duplicates (`Accumulator::merge_table` extends), making policy conjunctions/disjunctions stale.
- Reproduction: source inspection of sqlparser 0.64 AST and `statements.rs`.
- Status: [FIXED] (commit `db100d9`) — `CREATE/ALTER/DROP FUNCTION` security-definer deltas (`SetDefiner`, `Rename`) applied sequentially across files; duplicate `CREATE POLICY` replaces same-name policy in place. Regression tests: `alter_function_security_definer_is_unmodeled` (CLI), `alter_and_drop_function_update_security_definer_state`, `alter_function_rename_preserves_security_definer`, `duplicate_create_policy_replaces_same_name` (parse); full gate passed.

#### HIGH-06 — `SECURITY DEFINER` state keyed by bare function name, so overloads/schemas clear it
- Location: pre-fix `crates/authproof-parse/src/lib.rs:347-375` (`BTreeSet<String>` and `SetDefiner`/`Rename` on bare names); `crates/authproof-parse/src/sql/statements.rs` function-change extraction dropped argument signatures and schema.
- Failure mode: `CREATE FUNCTION public.audit(integer) ... SECURITY DEFINER; CREATE OR REPLACE FUNCTION public.audit(text) ... SECURITY INVOKER;` removes `"audit"` from the definer set, so an endpoint calling `audit(1)` is reported `ProvenSafe` even though the live overload is `SECURITY DEFINER` and may bypass RLS. The same false-safe occurs when a `DROP`/`ALTER`/rename targets a different schema or overload of the same bare name.
- Reproduction: schema with a definer overload plus an invoker overload and an endpoint calling the definer overload; pre-fix IR had empty `security_definer_functions`. Regression tests `invoker_overload_does_not_clear_security_definer_unmodeled` (CLI), `function_overloads_and_schemas_do_not_clear_security_definer`, `function_rename_only_moves_matching_overload_identity` (parse).
- Status: [FIXED] (commit `ad46ca3`) — functions are tracked by `FunctionIdentity { schema, name, args }` with PostgreSQL type canonicalization (`crates/authproof-parse/src/sql/functions.rs`); drops/alters target exact identities and ambiguous renames conservatively keep the old name flagged as well as flagging the new one (`crates/authproof-parse/src/accumulate.rs`).

#### HIGH-07 — Policy deltas sorted before schema creation and unmatched deltas were silently dropped
- Location: pre-fix `crates/authproof-parse/src/lib.rs:160,271` (lexicographic sort only), `crates/authproof-parse/src/lib.rs:454-500` (`apply_policy_change` silently ignored missing `DROP`/`ALTER`/`RENAME` targets).
- Failure mode: `schema.sql` defines a restrictive policy and `migrations/001_loosen.sql` runs `ALTER POLICY ... USING (true) WITH CHECK (true)`; `migrations/...` sorts before `schema.sql`, so the `ALTER` is silently discarded and the endpoint is reported `ProvenSafe` even though the migrated database is permissive. Any policy delta whose target is absent at that point in file order had the same silent-drop failure.
- Reproduction: root `schema.sql` + `migrations/001_loosen.sql` fixture with a tenant-scoped query; pre-fix output `Proven Safe (UNSAT): 1`. Regression tests `migration_directory_policy_loosening_after_root_schema_is_detected`, `policy_delta_sorted_before_schema_is_unmodeled_not_safe` (CLI); `root_schema_policy_is_altered_by_migration_directory`, `unmatched_policy_deltas_are_reported_as_unmodeled`, `drop_policy_if_exists_is_a_safe_noop_when_policy_is_absent` (parse).
- Status: [FIXED] (commit `ad46ca3`) — SQL sources outside migration directories are applied before `migrations`/`migration` directories (`source_order_key` in `crates/authproof-parse/src/lib.rs:278-289`); unmatched non-`IF EXISTS` `DROP`/`ALTER`/`RENAME` policy deltas emit `Unmodeled` notes attached to every endpoint rather than being dropped (`crates/authproof-parse/src/accumulate.rs:210-272`); `DROP POLICY IF EXISTS` on an absent policy remains a safe no-op.

#### HIGH-08 — Unpadded migration prefixes silently apply in the wrong order
- Location: `crates/authproof-parse/src/lib.rs:303-350` (`migration_ordering_note`, `numeric_prefix`, `compare_numeric_prefixes`)
- Failure mode: migration files are applied in lexical path order, so `10_tenth.sql` runs before `2_second.sql` even though the numeric prefixes imply the opposite. If the later migration restores a strict policy or drops a permissive one, the verifier can conclude `ProvenSafe` from the wrong final schema state.
- Reproduction: migration directory with `2_second.sql` and `10_tenth.sql` whose lexical order conflicts with numeric order; pre-fix output was `Proven Safe (UNSAT): 1` with no warning.
- Status: [FIXED] — commit `f5d85d9`; `migration_ordering_note` emits an `Unmodeled` ordering note when lexical order conflicts with or does not resolve numeric prefixes (including equal prefixes). Regression tests `unpadded_migration_numeric_order_ambiguity_is_unmodeled`, `equal_numeric_migration_prefixes_are_ambiguous` (parse); live release fixture reported `Unmodeled` (exit 0, `--strict-unmodeled` exit 1).

#### HIGH-09 — `DROP TABLE` left stale RLS and policy state in the IR
- Location: `crates/authproof-parse/src/sql/statements.rs:97-102,130-145`; `crates/authproof-parse/src/accumulate.rs:139-165`
- Failure mode: SQL extraction ignored `Statement::Drop` for tables (fell through the `_ => {}` catch-all), and `CREATE TABLE` only appended columns to accumulated state. A migration that dropped an RLS-protected table and recreated it without RLS/policies therefore kept the stale restrictive policy, so the verifier could report `ProvenSafe` against a schema that no longer exists.
- Reproduction: `schema.sql` with an RLS policy followed by a migration `DROP TABLE invoices; CREATE TABLE invoices (...)` without RLS; pre-fix verifier used the stale policy.
- Status: [FIXED] — commit `f5d85d9`; table schema changes now flow through ordered `TableEvent`s including `Create`, `Drop`, `SetRlsEnabled`, `SetRlsForced`, and `Policy`; `Drop` removes accumulated table state and `Create` replaces columns. Regression tests `drop_table_and_recreate_resets_rls_state`, `dropped_table_is_removed_when_not_recreated` (parse); live release fixture reported `Unmodeled` with `no table schema available for invoices` (exit 0, `--strict-unmodeled` exit 1).

#### HIGH-10 — `OUT` arguments excluded from function identity let invoker overloads clear `SECURITY DEFINER`
- Location: `crates/authproof-parse/src/sql/functions.rs:92-112` (`identity`)
- Failure mode: PostgreSQL function identity excludes `OUT` parameters, so `f(IN integer, OUT integer)` is the same overload as `f(integer)`, and `f(IN integer, OUT integer)` matches a second `f(integer, integer)`. The pre-fix identity included the `OUT` parameter type, so `CREATE FUNCTION f(IN a integer, OUT b integer) SECURITY DEFINER` was keyed as `f(integer, integer)`; a later `CREATE OR REPLACE FUNCTION f(integer, integer) SECURITY INVOKER` matched that identity and cleared the `SECURITY DEFINER` flag, producing a false `ProvenSafe` for a handler calling `f(1)`.
- Reproduction: schema defining `f(IN a integer, OUT b integer) SECURITY DEFINER` plus `f(integer, integer) SECURITY INVOKER`, with a handler calling `f(1)`; pre-fix IR reported an empty `security_definer_functions`.
- Status: [FIXED] — commit `f5d85d9`; `identity` filters `ArgMode::Out` arguments before canonicalizing types. Regression test `out_argument_overload_does_not_clear_security_definer` (CLI `audit_regressions.rs`); live release fixture reported `Unmodeled` with a `SECURITY DEFINER` reason (exit 0, `--strict-unmodeled` exit 1).

#### HIGH-11 — README proof quickstart wrote keys/bundles into the repository and failed verification
- Location: `README.md:138-152`
- Failure mode: the quickstart wrote `authoof.key`, `authoof.pub`, and `compliance.authoof.json` into the project root. Running `prove` after key generation left the working tree dirty, so `verify-bundle` rejected the bundle produced by the README's own command sequence; committing the private key was also encouraged by the paths.
- Reproduction: follow README quickstart in a clean git repo -> `verify-bundle` exits 1 with `repository was dirty when the proof was generated`.
- Status: [FIXED] — commit `3ac9b7c`; quickstart stores keys and bundles under `$HOME/.authoof`, warns never to commit the private key, and documents the clean-worktree and at-least-one-endpoint requirements. Live verification ran the README commands verbatim with `HOME=/tmp/authoof-e2e-verify/home` in a clean git repo: `verify-bundle` exited 0 (`Proof bundle verified: valid signature, zero violations, clean worktree.`) and `git status --porcelain` was empty.

### MEDIUM

#### MED-01 — Key writer follows symlinks and writes before setting permissions
- Location: `crates/authproof-cli/src/keys.rs:43-83`
- Failure mode: `write_key` uses `OpenOptions::create(true).truncate(true)` without `O_NOFOLLOW`, then writes the private key payload before `set_permissions(0600)`. A pre-existing symlink at the key path can clobber an arbitrary file, and an existing file can be briefly readable with broader permissions. Fix with unique sibling temp file (`create_new`, mode set at creation) + atomic rename, and reject symlink target.
- Reproduction: source inspection; regression tests to be added.
- Status: [FIXED] (commit `c0d7e1a`) — `write_key` rejects symlink targets, writes to a unique sibling temp file created with `create_new` and the final permissions set before any key material is written, fsyncs, then atomically renames. Regression tests `keygen_rejects_symlink_targets`, `keygen_replaces_existing_key_with_owner_only_permissions` (CLI); full gate passed.

#### MED-02 — MCP tools accept undeclared arguments despite `additionalProperties: false`
- Location: `crates/authproof-cli/src/mcp/tools.rs:229-260, 474-488`
- Failure mode: tool schemas advertise `additionalProperties: false`, but `tools::call` only checks required keys and ignores extra keys; clients get silent acceptance instead of JSON-RPC `-32602` Invalid params.
- Reproduction: live MCP `tools/call` with extra argument.
- Status: [FIXED] (commit `ad2abb7`) — each tool now rejects undeclared keys with `InvalidArguments` (JSON-RPC `-32602`) matching its published `additionalProperties: false` schema. Regression test `mcp_rejects_unknown_tool_arguments` (CLI MCP tests); full gate passed.

#### MED-03 — README says `prove` requires clean worktree; implementation checks only at `verify-bundle`
- Location: `README.md:140`; `crates/authproof-cli/src/commands.rs` (`run_prove` / `run_verify_bundle`); `crates/authproof-cli/tests/proof_bundles.rs:231-250`
- Failure mode: docs drift: `prove` succeeds on a dirty tree and records `git.dirty=true`; `verify-bundle` rejects dirty bundles. Existing test locks this contract, so the accurate fix is documentation.
- Reproduction: read README + existing test; live run in Phase 5.
- Status: [FIXED] (commit `5bb7078`) — README now states `prove` records commit SHA and dirty flag while `verify-bundle` rejects dirty-tree bundles, documents that bundles with proven violations are rejected while unmodeled endpoints are recorded, and documents cross-file router mounting as conservatively `Unmodeled`. Existing `verify_bundle_rejects_dirty_repository_proof` locks the behavior; full gate passed.

#### MED-04 — `init` ignores existing legacy `authproof.yaml`
- Location: `crates/authproof-cli/src/init.rs:16-22`
- Failure mode: if only legacy `authproof.yaml` exists, `authoof init` creates `authoof.yaml` (allowed, but `init` reports "drafted new config" and shadows the legacy file; user may unknowingly overwrite effective policy precedence). Also `--force` behavior with legacy config unclear. Fix to refuse unless `--force` when either config exists.
- Reproduction: source inspection.
- Status: [FIXED] (commit `8584afe`) — `init` now refuses when either `authoof.yaml` or legacy `authproof.yaml` exists unless `--force` is passed, naming the existing file. Regression test `init_refuses_to_overwrite_legacy_authproof_yaml` (CLI); full gate passed.

#### MED-05 — `CLAUDE.md` / `SECURITY.md` used outdated product and verdict names
- Location: `CLAUDE.md:1-9,33-37,74`; `SECURITY.md:15,19`
- Failure mode: contract and security docs referred to `authproof` and verdicts `Verified`/`Violated`, while the binary/package is `authoof` and the IR enum variants are `ProvenSafe`/`ProvenViolation`, misleading contributors and reporters.
- Reproduction: read docs against `crates/authproof-ir/src/model.rs` and CLI binary name.
- Status: [FIXED] (commit `c5c0cb4`) — docs now name Authoof (noting the `authproof-*` crate prefix) and use `ProvenSafe`/`ProvenViolation` consistently.

#### MED-06 — Mixed top-level schema dumps and migration directories gave silently ambiguous state
- Location: `crates/authproof-parse/src/accumulate.rs:62-77,166-178`; `crates/authproof-parse/src/lib.rs:284-300`
- Failure mode: top-level SQL files are ordered before migration directories, but a repository that keeps both a current schema dump and historical migrations modifying the same table/function has no single well-defined application order. Depending on which file the verifier picked, policy deltas could be applied against the wrong starting state and yield a false `ProvenSafe`.
- Reproduction: root `schema.sql` plus `migrations/` both modifying the same table; pre-fix verifier silently applied them in its chosen order.
- Status: [FIXED] — commit `f5d85d9`; the accumulator records schema objects touched by top-level SQL and by migration files and emits an `Unmodeled` note when the sets overlap (`modified both by top-level SQL files and by migration files`). Regression test `mixed_top_level_and_migration_schema_overlap_is_unmodeled` (parse); live release fixture reported the `Unmodeled` reason (exit 0).

#### MED-07 — Double-quoted SQL function references were not scanned for `SECURITY DEFINER`
- Location: `crates/authproof-parse/src/python/guc.rs:70-140` (`sql_function_references`, `quoted_identifier`)
- Failure mode: raw SQL in `text("SELECT \"public\".\"bypass_tenant\"()")` was scanned only for bare identifiers, so a call to a quoted `SECURITY DEFINER` function was not recorded in `referenced_functions`; the endpoint could be reported `ProvenSafe`. Also `CREATE PROCEDURE ... SECURITY DEFINER` was not covered by a fail-closed regression test.
- Reproduction: schema with `CREATE FUNCTION public.bypass_tenant() ... SECURITY DEFINER`, handler calling `text("SELECT \"public\".\"bypass_tenant\"()")`; pre-fix output lacked the function reference.
- Status: [FIXED] — commit `f5d85d9`; quoted identifiers followed by `(` are extracted (with `""` escape handling) and lowercased; regression tests `quoted_raw_sql_security_definer_reference_is_unmodeled` (CLI) and `procedure_security_definer_fails_closed_as_parse_error` (parse); live release fixture reported `Unmodeled` including `references SECURITY DEFINER function 'bypass_tenant'` and the procedure fixture exited 2.

#### MED-08 — Broken stdout pipe panicked the CLI
- Location: `crates/authproof-cli/src/output.rs:1-45`; `crates/authproof-cli/src/commands.rs`, `init.rs`, `main.rs`, `mcp.rs` output calls
- Failure mode: `println!` panics when stdout is a closed pipe (for example `authoof check . | head` closing early), producing a Rust panic message on stderr and a non-zero exit instead of a clean exit 0; JSON/SARIF consumers could also see partial output plus panic diagnostics.
- Reproduction: spawn `authoof check` with a piped stdout that is closed immediately; pre-fix process panicked with `failed printing to stdout: Broken pipe`.
- Status: [FIXED] — commit `7fe50cc`; all CLI output goes through `output::{write_stdout, stdout_line, stderr_line}`; `BrokenPipe` is treated as success and other write errors return structured `CliError::OutputWrite`. Unit tests `broken_pipe_is_treated_as_success`, `other_write_errors_surface_structured_output_error`; integration test `broken_stdout_pipe_does_not_panic_or_write_stderr`; live release check via Python `Popen` with stdout closed produced exit 0 and zero stderr bytes.

#### MED-09 — Proof commands accepted or produced empty proof bundles
- Location: `crates/authproof-cli/src/commands.rs:148`; `crates/authproof-cli/src/bundle.rs:148-149,220-224`
- Failure mode: `prove` on a workspace with zero discovered endpoints signed and emitted a bundle claiming zero violations; `verify-bundle` accepted a validly signed empty bundle as a clean proof. A repository with no analyzable endpoints could therefore obtain a passing compliance artifact, violating the soundness law that unmodeled/absent coverage must not pass.
- Reproduction: run `prove` on an empty git repository with a policy file; pre-fix wrote a bundle and `verify-bundle` exited 0. Manually constructed signed payload with `endpoints: []` also verified.
- Status: [FIXED] — commit `7fe50cc`; `run_prove` and `build_payload` return `CliError::NoEndpoints`, and `validate_payload` rejects empty endpoints. Regression tests `prove_rejects_workspace_with_zero_endpoints`, `verify_bundle_rejects_validly_signed_bundle_with_zero_endpoints` (proof_bundles); live release `prove` on empty workspace exited 2 with `no API endpoints were discovered` and wrote no bundle.

#### LOW-06 — Unrelated resource column names could collide with base symbols
- Location: `crates/authproof-smt/src/expr.rs:320-331`
- Failure mode: unrelated resource columns used `resource_<sanitized>` except for the exact reserved names `resource_org_id`, `resource_owner_id`, and `resource_id`, which were rewritten to `resource_col_*`. A table with an unrelated column literally named `col_org_id` (or `col_owner_id`/`col_id`) therefore produced `resource_col_org_id`, colliding with the rewritten symbol for `org_id` and merging two distinct columns' constraints.
- Reproduction: schema containing both `org_id` and `col_org_id`, with a policy whose `tenant_column` is not `org_id`; pre-fix both mapped to the same SMT symbol.
- Status: [FIXED] — commit `f5d85d9`; every unrelated resource column is prefixed as `resource_col_<sanitized_name>`, while only configured tenant/owner columns alias the base tenant/owner symbols. Snapshot `compiler_snapshots__vuln_04.snap` updated to the collision-free symbols; parse/CLI regression tests pass.

### LOW

#### LOW-01 — Baseline JSON accepts unknown fields
- Location: `crates/authproof-cli/src/baseline.rs:18-31`
- Failure mode: `BaselineDocument`/`BaselineEntry` lacked `#[serde(deny_unknown_fields)]`, so typos in baseline files were silently ignored.
- Status: [FIXED] (commit `85929ca`) — added `#[serde(deny_unknown_fields)]` to both structs; regression test `baseline_rejects_unknown_fields` (CLI); full gate passed.

#### LOW-02 — Violation fingerprint concatenation has no separators
- Location: `crates/authproof-cli/src/baseline.rs` (`violation_fingerprint`)
- Failure mode: concatenating normalized file + endpoint id + rule id without length prefix/separators allows theoretical ambiguity (`ab`+`c` vs `a`+`bc`).
- Status: [OPEN] — intentionally left unchanged for baseline compatibility: existing baselines and test `baseline_suppresses_debt_and_fails_on_new_violations` lock the `sha256(file + endpoint_id + rule_id)` fingerprint; changing it would invalidate every existing baseline file. Documented as a LOW residual risk.

#### LOW-03 — Sanitized SMT symbol collisions
- Location: `crates/authproof-smt/src/expr.rs:518-534` (`sanitize`)
- Failure mode: hex-escaping non-alphanumeric characters with `_xx` collides with literal underscores/digits in distinct identifier names, merging distinct fields/GUCs.
- Status: [FIXED] (commit `1440cca`) — non-identifier bytes now escape as `$xx` (a valid SMT-LIB simple-symbol character not valid in Python/SQL identifiers), making the encoding injective while preserving ordinary names; unit test `expr::tests::sanitize_is_injective_for_escaped_names`; full gate passed.

#### LOW-04 — `rls_forced` parsed but unused in verification model
- Location: `crates/authproof-parse/src/sql/statements.rs`; `crates/authproof-smt/src/rls.rs`
- Failure mode: `ALTER TABLE ... FORCE ROW LEVEL SECURITY` is tracked but never influences checks; owner-role bypass assumptions may differ from PostgreSQL semantics.
- Status: [FIXED] (commit `7bf39e9`) — limitation documented in README ("What it does not prove"): verifier assumes the application database role is not the table owner because `rls_forced`/owner-bypass semantics are not modeled.

#### LOW-05 — SQL policy `TO` roles ignored
- Location: `crates/authproof-parse/src/sql/statements.rs`; `crates/authproof-ir/src/model.rs`; `crates/authproof-smt/src/compiler.rs`; `crates/authproof-smt/src/rls.rs`
- Failure mode: RLS `TO role` clause was discarded; policies were applied to all roles, which could be unsound for role-restricted restrictive policies.
- Status: [FIXED] (commits `0155943`, `7136eea`) — `RlsPolicy.roles` now preserves `TO` roles for CREATE and ALTER POLICY (with `PUBLIC` normalized to all roles); non-`PUBLIC` role-scoped policies produce an explicit `Unmodeled` issue instead of being applied to every role. Regression tests `policy_role_targets_are_preserved_and_public_means_all_roles` (parse), `role_scoped_rls_policy_is_unmodeled_not_safe` (CLI); README documents the limitation; full gate passed.

#### LOW-07 — `keygen` could clobber the same file as both private and public key
- Location: `crates/authproof-cli/src/keys.rs:36-75` (`ensure_distinct_paths`, `resolve_path`, `lexical_normalize`)
- Failure mode: passing the same path (or equivalent paths such as `key` and `./sub/../key`) for `--out-private` and `--out-public` wrote the private key, then overwrote it with the public key (or vice versa), silently losing key material while reporting success.
- Reproduction: `authoof keygen --out-private same.key --out-public same.key`; pre-fix exited 0 and replaced the file.
- Status: [FIXED] — commit `7fe50cc`; `ensure_distinct_paths` resolves existing paths via canonicalization and non-existent paths lexically (with nearest existing ancestor canonicalization) and rejects equivalent destinations with `CliError::KeyPathCollision` (`authoof::keys`, exit 2) before writing either file. Unit tests `equivalent_key_paths_are_rejected`, `distinct_key_paths_are_accepted`; integration test `keygen_rejects_same_private_and_public_path_without_clobbering`; live release check preserved a sentinel file and exited 2.

#### LOW-08 — CLI help implied explicit `--config` paths were project-relative
- Location: `crates/authproof-cli/src/cli.rs:66,101,115,140,170`
- Failure mode: `--config` help said `default: <PATH>/authoof.yaml` without stating explicit relative paths resolve against the current directory, while `run_check` and policy loading pass explicit paths through unchanged; users invoking from a parent directory could get unexpected config-not-found errors.
- Reproduction: read help vs `config.rs`/`commands.rs`; live grouping under a parent path.
- Status: [FIXED] — commit `3ac9b7c`; help text for `check`/`prove`/`mcp` now states `(relative paths resolve against the current directory; default: <PATH>/authoof.yaml)` and README documents the same; live release check with relative `--config custom.yaml` from the project directory exited 0.

#### LOW-09 — GitHub Actions used floating tags and one-sided Z3 checksum
- Location: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `action.yml`
- Failure mode: third-party actions were referenced by mutable tags, and the Z3 download checksum covered only the x64 archive; a compromised tag or corrupted arm64 download could execute or break CI/release without detection.
- Reproduction: review of workflow pins and download steps.
- Status: [FIXED] — commit `3ac9b7c`; all actions pinned to full commit SHAs with version comments, and both x64 (`20039fc7c6d9298da5deca1bee8d2f38a5ab820080fbaa9b3df02875f2c286f1`) and arm64 (`ee0afc8a316653cf3b81a6aeb715d69fe910b761465d2e9f0d8d42de2e6bc44b`) Z3 archives are verified with `sha256sum -c`.

#### LOW-10 — Python sdist build was not reproducible with the lockfile
- Location: `.github/workflows/release.yml:192-196`
- Failure mode: `maturin sdist` ran without `--locked`, allowing Cargo to update `Cargo.lock` during release packaging so the sdist could differ from the tested dependency set.
- Reproduction: review of release workflow sdist job.
- Status: [FIXED] — commit `3ac9b7c`; sdist args now `--out dist --locked`.

## Phase 5 Verification

- Final gate: `cargo fmt --all -- --check` PASS; `cargo clippy --workspace --all-targets -- -D warnings` PASS; `cargo test --workspace` PASS — 176 passed, 0 failed, 0 ignored.
- Release build: `cargo build --release` PASS; binary `target/release/authoof` reports `authoof 0.1.1`.
- Live release checks in `/tmp/authoof-e2e-verify`:
  - `init` on a FastAPI + SQLAlchemy + PostgreSQL RLS workspace drafted `authoof.yaml` and exit 0; `init` against an existing legacy `authproof.yaml` refused with exit 2.
  - `check` on the RLS-safe workspace: human/JSON/SARIF 2.1.0 all report 1 proven-safe endpoint, exit 0; `--format sarif` emitted valid SARIF with `version: 2.1.0`, no results.
  - `check --dump-smt smt-out`: wrote 5 SMT-LIB2 scripts; running `z3` directly on each yielded `unsat` for the 4 safety checks and `sat` for the vacuity check.
  - `check --cache`: created `workspace/.authoof-cache.json`; second run reported 1 cache hit and 0ms.
  - `check --diff HEAD` on a modified git workspace verified successfully; invalid ref exited 2 with a git hint.
  - `check` on a violating workspace: human diagnostics with counter-example, exit 1; JSON summary had `violations: 1`, SARIF 2.1.0 had one `role-enforcement` error result with `app.py` location, exit 1.
  - `baseline` wrote `.authoof-baseline.json`; `check --baseline` exit 0 with `Baselined: 1` / `new_violations: 0`.
  - `check --emit-tests tests-out` wrote `test_authoof_regressions.py`; `python3 -m py_compile` passed; running it with `pytest` against the vulnerable app failed with the expected 200-instead-of-403/404 assertion.
  - `report` on safe and violating workspaces wrote self-contained HTML (inline `<style>`/`<script>`, no external `<link>`/URL references) and contained the violating endpoint.
  - `keygen` wrote `priv.pem` with mode `0600` and `pub.pem` with mode `0644`.
  - `prove` + `verify-bundle` on a clean git workspace verified with exit 0; a 1-byte payload flip failed verification exit 1; a dirty worktree bundle failed verification exit 1; a bundle containing a proven violation failed verification exit 1; no-git workspace failed `prove` exit 2.
  - `setup-agent` emitted valid JSON containing Claude Code and Cursor MCP configs.
  - Live stdio `mcp`: `initialize` -> `tools/list` -> `tools/call` returned 4 tool names and clean JSON-RPC on stdout, empty stderr, exit 0; invalid JSON, unknown method, unknown tool, and extra tool argument returned `-32700`, `-32601`, `-32602`, `-32602` respectively with empty stderr.
  - Bad inputs: nonexistent path exit 2; malformed YAML exit 2; unknown YAML key exit 2; broken Python syntax exit 2; broken SQL syntax exit 2; missing config file exit 2; missing `z3` on PATH exit 2 with install hint; empty workspace `init` + `check` exit 0 with zero endpoints; role-scoped RLS policy workspace reported `Unmodeled` (exit 0 normally, exit 1 with `--strict-unmodeled`).

## Phase 6 Re-Audit

- Fresh cold-eyes re-audit of the full branch diff, parser soundness, CLI/MCP/proof flows, README, CI workflows, and release binary.
- Closed MED-05 (documentation alignment, `c5c0cb4`) and two new HIGH soundness findings:
  - HIGH-06: bare-name `SECURITY DEFINER` tracking cleared by overload/schema invoker or drop/alter (`FIXED` — function identities with schema/args; regression tests in parse and CLI suites).
  - HIGH-07: migration policy deltas sorted before schema and unmatched deltas silently dropped (`FIXED` — non-migration SQL ordered first, unmatched deltas surfaced as `Unmodeled`; regression tests in parse and CLI suites).
- Post-fix verification on commit `ad46ca3`: `cargo fmt --all -- --check` PASS; `cargo clippy --workspace --all-targets -- -D warnings` PASS; `cargo test --workspace` PASS — 184 passed, 0 failed, 0 ignored; `cargo build --release` PASS (`authoof 0.1.1`).
- Live release re-checks in `/tmp/authoof-e2e-verify/phase6`:
  - HIGH-06 fixture (`public.audit(integer) SECURITY DEFINER` + `public.audit(text) SECURITY INVOKER`, endpoint calls `func.audit(1)`): `check` reports `Proven Safe 0 | Violations 0 | Unmodeled 1` with reason `references SECURITY DEFINER function 'audit' which may bypass RLS`, exit 0; `--strict-unmodeled` exits 1; schema-qualified `private.audit(text)` invoker variant also remains `Unmodeled`.
  - HIGH-07 fixture (`schema.sql` restrictive policy + `migrations/001_loosen.sql` `ALTER POLICY ... USING (true) WITH CHECK (true)`): `check` reports `rls-permissive` with counter-example `user: role=member, org_id=2 -> accesses notes row with org_id=1`, exit 1.
  - HIGH-07 unmatched delta fixture (`00_loosen.sql` sorts before `schema.sql`): `check` reports `Unmodeled` with reason `SQL policy change 'ALTER POLICY notes_tenant_isolation' on 'notes' could not be applied because no matching policy existed at that point in file order`, exit 0; `--strict-unmodeled` exits 1.
  - Re-verified happy paths on release binary: safe workspace `check` human/JSON/SARIF 2.1.0 exit 0, `--dump-smt` wrote 5 files, `--emit-tests` wrote valid Python, `--cache` second run 0ms, `baseline` + `check --baseline` exit 0, `report --out` wrote self-contained HTML with counter-example, `keygen` yielded mode `0600` private / `0644` public, `prove` + `verify-bundle` clean exit 0, 1-byte tamper failed with signature error exit 1, `setup-agent` valid JSON, live MCP `initialize`/`tools/list`/`tools/call` returned 4 tools and clean stdout/empty stderr, invalid JSON `-32700`, extra argument `-32602`.
  - Re-verified bad inputs: nonexistent path, malformed YAML, broken Python, broken SQL, and missing `z3` all exit 2 with diagnostics on stderr; empty workspace `init`/`check` exit 0 with zero endpoints.

### Final Phase 6 Verification (HEAD `3ac9b7c`)

- Final gate: `cargo fmt --all -- --check` PASS; `cargo clippy --workspace --all-targets -- -D warnings` PASS; `cargo test --workspace` PASS — 201 passed, 0 failed, 0 ignored.
- Release build: `cargo build --release` PASS; `target/release/authoof` reports `authoof 0.1.1`.
- Live release E2E in `/tmp/authoof-e2e-verify` (all flows rerun against the final binary):
  - Happy paths: `init` on a source-only workspace exit 0; `check` human/JSON/SARIF 2.1.0 on safe workspace exit 0 (1 proven safe, 0 SARIF results) and on violating workspace exit 1 (1 violation, 1 SARIF result, counter-example present); `--dump-smt` wrote 4 scripts with direct Z3 `unsat` for auth/role/tenant and `sat` for vacuity; `--cache` second run 0ms; `--diff HEAD` exit 0; `baseline vuln` wrote `vuln/.authoof-baseline.json` and `check vuln --baseline vuln/.authoof-baseline.json` exit 0 with `baselined: 1`, `new_violations: 0`; `--emit-tests` wrote a Python file that passes `py_compile`; `report` wrote self-contained HTML (inline style/script, no external URLs) containing the endpoint; `keygen` exit 0 with private key mode `0600` and public key `0644`; `prove` + `verify-bundle` clean bundle exit 0 (`Proof bundle verified: valid signature, zero violations, clean worktree.`); 1-byte tamper exit 1; wrong public key exit 1; dirty-tree bundle exit 1; bundle with a proven violation exit 1; `setup-agent` valid JSON with `claude_code`, `claude_code_post_tool_use_hook`, and `cursor` keys.
  - MCP: live stdio session with `initialize`, `notifications/initialized`, `tools/list`, `verify_workspace`, `list_unmodeled`, `verify_file`, `generate_regression_test` returned 9 valid JSON-RPC lines on stdout (4 tools listed), empty stderr, exit 0; malformed JSON `-32700`, unknown method `-32601`, non-object params `-32602`.
  - Bad inputs: nonexistent project path exit 2; malformed YAML exit 2; unknown YAML key exit 2 with allowed-field list; missing config exit 2; broken Python syntax exit 2 with `file:line` source error on stderr and empty stdout; broken SQL syntax exit 2; missing `z3` on a PATH without `/opt/homebrew/bin` exit 2 with install hint; empty workspace `init` exit 0 + `check` exit 0 with zero endpoints; `--strict-unmodeled` on an unmodeled endpoint exit 1 (normal check exit 0); safe workspace `--strict-unmodeled` exit 0.
  - Soundness fixtures: ambiguous `2_`/`10_` migration ordering reported `Unmodeled`; `DROP TABLE` then recreate without RLS reported `Unmodeled` (`no table schema available for invoices`); top-level + migration overlap reported `Unmodeled`; quoted raw SQL `SECURITY DEFINER` call reported `Unmodeled`; `OUT`-argument overload reported `Unmodeled`; `CREATE PROCEDURE ... SECURITY DEFINER` failed closed as parse error exit 2; empty-workspace `prove` exit 2 (`no API endpoints were discovered`) with no bundle written; `keygen` same private/public path exit 2 without clobbering.
  - README quickstart: the exact commands in `README.md` proof quickstart, run with `HOME=/tmp/authoof-e2e-verify/home` in a clean git repo, produced exit 0 for `keygen`, `prove`, and `verify-bundle`, and `git status --porcelain` remained empty.
  - Broken pipe: Python `Popen` closing `authoof check` stdout immediately yielded exit 0 and zero stderr bytes.
