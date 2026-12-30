# Authoof

`authoof` is a deterministic verifier that proves whether your backend authorization and tenant-isolation checks actually hold — or returns a concrete counter-example when they do not.

It lowers Python/FastAPI routes, SQLAlchemy queries, and SQL schemas into a language-agnostic IR, compiles each authorization question to SMT-LIB2, and asks Z3 whether an unauthorized access exists. `UNSAT` means proven safe; `SAT` produces a model you can act on; anything it cannot model soundly is reported as `Unmodeled`, never silently passed.

![Authoof demo](https://raw.githubusercontent.com/pavitar-bhargav/Authoof/main/docs/demo.gif?v=2)

## See it catch a real bug

Running `authoof check` on the `tests/corpus/vuln_01_missing_org_filter_invoice_get` fixture:

```text
$ authoof check tests/corpus/vuln_01_missing_org_filter_invoice_get
tenant-isolation

  × GET /api/invoices/{invoice_id} violates `tenant-isolation`: Endpoint `GET /api/invoices/
  │ {invoice_id}` permits `invoices` rows whose org_id differs from the authenticated user's
  │ org_id (resource_org_id != user_org_id).
    ╭─[app.py:52:1]
 51 │     @app.get("/api/invoices/{invoice_id}")
 52 │ ╭─▶ def get_invoice(
 53 │ │       invoice_id: int,
 54 │ │       db: Session = Depends(get_db),
 55 │ │       user: User = Depends(get_current_user),
 56 │ │   ):
 57 │ │       # Filtering only by primary key lets any authenticated user read another
 58 │ │       # tenant's invoice by guessing its id (BOLA/IDOR).
 59 │ │       invoice = db.execute(select(Invoice).where(Invoice.id == invoice_id)).scalar_one_or_none()
 60 │ │       if invoice is None:
 61 │ │           raise HTTPException(status_code=404, detail="Invoice not found")
 62 │ ├─▶     return invoice
    · ╰──── counter-example: user: role=member, org_id=1 -> accesses invoices row with org_id=2; db_bypasses_rls=false; request_body_org_id=1
    ╰────
  help: Scope the query by the tenant column using the authenticated user's tenant id (for example
        `.where(Invoice.org_id == user.org_id)`) and never trust a tenant id from request input.

Proven Safe (UNSAT): 0 | Violations (SAT): 1 | Unmodeled: 0 | Time: 7ms
```

The counter-example is a Z3 model of a real unauthorized access: a `member` belonging to org `1` reads an invoice owned by org `2`.

## 60-second quickstart

Prerequisite: `z3` must be on `PATH` (`brew install z3` on macOS, `sudo apt-get install z3` on Debian/Ubuntu, or a release binary from [Z3Prover/z3](https://github.com/Z3Prover/z3/releases)).

```sh
# Draft a policy from the existing routes, tables, roles, and guards.
uvx authoof init .

# Verify against it.
uvx authoof check .
```

Or install the binary:

```sh
pip install authoof
# or, from source:
cargo install --path crates/authproof-cli
# or, from GitHub:
cargo install --git https://github.com/pavitar-bhargav/Authoof.git --bin authoof
```

`authoof` discovers `<project>/authoof.yaml` by default. Repositories that still have the legacy `authproof.yaml` continue to work without changes unless `authoof.yaml` is also present. An explicit `--config` path is resolved relative to the current working directory.

A policy names the roles, tenant tables, and route requirements to verify:

```yaml
version: 1
roles: [member, admin]
admin_role: admin
tenant_tables:
  - table: invoices
    tenant_column: org_id
    owner_column: owner_id
    require_rls: false
route_rules:
  - path: /api/invoices/*
    methods: [GET]
    required_roles: [member, admin]
```

Useful commands:

```sh
authoof check . --format sarif           # SARIF 2.1.0 for code scanning
authoof check . --strict-unmodeled       # fail if anything could not be modeled
authoof check . --dump-smt out/smt/      # inspect the exact SMT-LIB2 sent to Z3
authoof check . --emit-tests out/tests/  # generate pytest regressions for violations
authoof baseline .                       # suppress existing violations in a baseline
authoof report . --out report.html       # self-contained permissions matrix
```

## Drop-in GitHub Action

```yaml
name: Authoof

on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  authoof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pavitar-bhargav/Authoof@v0.1.1
        with:
          path: .
          config: authoof.yaml
```

The composite action downloads the prebuilt Linux binary for `x86_64` or `aarch64`, verifies it against `checksums.txt`, installs Z3 if missing, runs `authoof check --format sarif`, uploads `authoof.sarif` with `github/codeql-action/upload-sarif@v4`, and fails the job when violations are found. Optional inputs: `baseline`, `upload-sarif`, `fail-on-violation`, `version` (default `latest`).

## Agent integration (MCP)

`authoof mcp` is a local stdio JSON-RPC 2.0 MCP server exposing `verify_workspace`, `verify_file`, `list_unmodeled`, and `generate_regression_test`. Run `authoof setup-agent .` to print ready-to-paste Claude Code and Cursor snippets.

For Claude Code, add `.mcp.json`:

```json
{
  "mcpServers": {
    "authoof": {
      "command": "authoof",
      "args": ["mcp", "--root", "."]
    }
  }
}
```

For Cursor, place the same object in `.cursor/mcp.json`.

## Signed compliance proof bundles

`authoof prove` runs verification and signs the verdict report with Ed25519. `verify-bundle` checks the signature and report offline against the trusted public key. `prove` records the git commit SHA and whether the working tree was dirty; `verify-bundle` rejects bundles produced from a dirty tree so a clean proof identifies an exact commit. Commit your changes and re-run `prove` before distributing a bundle.

Store signing keys outside the repository so generating or writing them does not dirty the working tree; never commit a private key.

```sh
mkdir -p "$HOME/.authoof"
authoof keygen --out-private "$HOME/.authoof/authoof.key" --out-public "$HOME/.authoof/authoof.pub"
authoof prove . --key "$HOME/.authoof/authoof.key" --out "$HOME/.authoof/compliance.authoof.json"
authoof verify-bundle "$HOME/.authoof/compliance.authoof.json" --public-key "$HOME/.authoof/authoof.pub"
```

`prove` requires at least one discovered endpoint and refuses to sign an empty report. The bundle records the commit SHA, git dirty flag, policy SHA-256, per-endpoint verdicts, SMT-LIB2 script hashes, and summary counts. `verify-bundle` rejects bundles from a dirty working tree, bundles containing proven violations, bundles with no endpoint verdicts, and any tampered payload or signature; unmodeled endpoints are recorded in the bundle summary.

## What Authoof proves vs. what it does not prove

**What it proves.** For each modeled endpoint, relative to your `authoof.yaml` policy and the project's SQL schema, Authoof proves one of:

- `ProvenSafe` (Z3 `UNSAT`): no request satisfying the route guards and policy can access a row outside the caller's tenant (or violate the configured role/RLS requirement). Vacuity checks reject contradictory filters that would otherwise produce an empty, meaningless proof.
- `ProvenViolation` (Z3 `SAT`): a concrete counter-example (roles, tenant ids, accessed row, bypass flags) exists.
- `Unmodeled`: the code uses a construct or pattern that cannot be lowered soundly, with an explicit reason.

**What it does not prove.**

- It is not a general-purpose SAST tool. It does not check SQL injection, XSS, authentication implementation, secrets, or business logic outside the policy's role and tenant predicates.
- It models the supported adapter surface: Python `FastAPI` routes (decorators, `APIRouter` prefixes, dependencies, guards), `SQLAlchemy` queries (`Query`/`select`/`update`/`delete`), and SQL files parsed with `sqlparser` (schemas, migrations, PostgreSQL RLS policies and policy/function alterations). Other languages, frameworks, and unreachable/unsupported ORM patterns are not silently accepted; they appear as `Unmodeled` when encountered on a discovered endpoint.
- Router mounts are resolved within the declaring module, including repeated mounts of the same router with different prefixes or dependencies. When a module imports and mounts a router from another file (for example `from routers import router as invoice_router; app.include_router(invoice_router, prefix="/api")`) or computes mounts dynamically, the include cannot be modeled statically: every router-backed endpoint in the workspace is reported as `Unmodeled` rather than assumed mounted or unmounted.
- Dynamic SQL, unresolved helper indirection beyond the supported analysis, opaque filters, and solver timeouts are `Unmodeled` — never counted as `ProvenSafe`. Summary output always accounts for them separately; pass `--strict-unmodeled` in CI to fail on any of them.
- The proof is as accurate as the declared policy. Tables or routes omitted from `authoof.yaml`, wrong tenant columns, or misconfigured exemptions are outside what Z3 checks. `authoof init` drafts a starting point; review it.
- RLS policies that target specific database roles (`CREATE POLICY ... TO role`) are reported as `Unmodeled`; only policies applying to `PUBLIC` (all roles) are modeled. The verifier also assumes the application's database role is not the table owner, because PostgreSQL lets table owners bypass row-level security unless `FORCE ROW LEVEL SECURITY` is set (`rls_forced` is parsed into the IR but owner-bypass semantics are not modeled).
- Runtime semantics not represented in the IR (database triggers, application middleware outside the analyzed route graph, serialization, concurrency) are outside the model. Z3 reasons over the encoded authorization predicates, not over a full execution of the Python interpreter or database.

## Architecture

```text
backend source + schema.sql + authoof.yaml
                  |
                  v
          authproof-parse
     (tree-sitter Python, sqlparser SQL)
                  |
                  v
           authproof-ir
     (endpoints, tables, policy, spans)
                  |
                  v
           authproof-smt
   (SMT-LIB2 compiler + vacuity + Z3)
                  |
                  v
           authproof-cli
 human/miette | sarif | json | mcp | proof bundles
```

The workspace dependency graph is strictly one-way: `authproof-cli -> {authproof-parse, authproof-smt, authproof-ir}`, `authproof-parse -> authproof-ir`, `authproof-smt -> authproof-ir`, and `authproof-ir` depends on no workspace crate. `authproof-smt` never parses source, and `authproof-parse` never generates SMT-LIB2 or invokes a solver.

## Performance benchmark

The timing harness runs full parse + verify over all 20 corpus fixtures (20 endpoints). Reproduce with:

```sh
cargo bench -p authproof-cli --bench verify_bench
```

The harness lives in `authproof-cli` because it needs both the parser and the SMT verifier, which the architecture contract keeps in separate crates. **Cold** samples each start in a fresh process with an empty IR cache and a fresh Z3 worker pool (`N=10` runs; per-endpoint observations `N=200`). **Warm** samples populate an in-memory content-addressed IR cache once, then measure repeated parse + cache-hit verification (`N=20` iterations; per-endpoint observations `N=400`).

Measured on Apple Silicon macOS (optimized bench profile):

| Mode | Total wall p50 | Total wall p95 | Per-endpoint p50 | Per-endpoint p95 |
| --- | ---: | ---: | ---: | ---: |
| Cold (fresh process, empty cache, fresh Z3 workers) | 19.54 ms | 48.64 ms | 0.81 ms | 2.16 ms |
| Warm (populated IR cache) | 6.48 ms | 6.71 ms | 0.34 ms | 0.40 ms |

## Development

See [CONTRIBUTING.md](https://github.com/pavitar-bhargav/Authoof/blob/main/CONTRIBUTING.md) for adding framework/language adapters and running the workspace checks. Report security issues per [SECURITY.md](https://github.com/pavitar-bhargav/Authoof/blob/main/SECURITY.md).

## License

MIT — see [LICENSE](https://github.com/pavitar-bhargav/Authoof/blob/main/LICENSE).
