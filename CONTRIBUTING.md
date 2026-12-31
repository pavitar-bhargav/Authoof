# Contributing to Authoof

Keep the crate dependency graph one-way, never treat unmodeled code as safe, prefer boring minimal code, and keep library errors typed. All source extraction belongs in `authproof-parse`, all SMT-LIB2 generation and solver interaction belongs in `authproof-smt`, and shared types belong in `authproof-ir`.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Z3 must be installed (`brew install z3` on macOS, `sudo apt-get install z3` on Debian/Ubuntu) for the SMT tests and the end-to-end fixtures.

For benchmark changes:

```sh
cargo bench -p authproof-cli --bench verify_bench
```

## Adding a framework or language adapter

All source extraction belongs in `authproof-parse`. Do not add a parser dependency to `authproof-smt` or emit SMT-LIB2 from `authproof-parse`.

1. **Decide the supported surface.** Name the exact framework constructs you will lower (for example, Flask decorators, Express route registrations). Anything outside that surface must produce an `EndpointIr` note or an `Unmodeled` reason rather than a guessed safe result.
2. **Check the IR vocabulary first.** If the adapter needs a concept shared with the SMT layer (a new access kind, guard form, or predicate shape), add it to `authproof-ir` with `///` docs and keep the type language-agnostic. Do not leak framework-specific syntax into shared types.
3. **Create a focused module.** Existing mappings live under `crates/authproof-parse/src/python/` and `crates/authproof-parse/src/sql/`. Add a sibling module for a new language or framework (for example `src/node/`), with a module-level `//!` doc comment. Dispatch from `parse_workspace_with_options` based on discovered files, preserving deterministic ordering in the resulting `WorkspaceIr`.
4. **Lower queries and guards soundly.**
   - Resolve route prefixes, mounted routers, auth dependencies/guards, and path/body parameters.
   - Record every table access with its filters and whether it originates from request input, auth context, or an unresolved expression.
   - When a construct cannot be resolved statically (dynamic SQL, reflection, helper indirection beyond the supported analysis), attach an explicit reason to the endpoint so `authproof-smt` emits `Unmodeled`.
   - Preserve source spans so `miette` diagnostics point at real lines.
5. **Keep the solver layer unchanged if possible.** Prefer lowering new syntax into existing IR predicates. If new compiler rules are strictly required, add them in `authproof-smt` with focused unit tests and check vacuity behavior.
6. **Add positive and negative fixtures.** Every corpus fixture under `tests/corpus/` contains `app.py`, `schema.sql`, `authproof.yaml`, and `expected.json`. Add at least one safe fixture (proven) and one vulnerable fixture (counter-example), plus a soundness test proving each unsupported construct produces `Unmodeled`, not `Verified`. Update the IR, parser, and CLI end-to-end expectations where fixtures are enumerated.
7. **Run the full checks above.** Include a regression test for every bug fix.

## Style

- Public types and functions get `///` docs; crates and modules get `//!` docs.
- Comments explain why, not what. No narrating comments.
- No `.unwrap()` or `.expect()` in non-test code; return structured `thiserror` errors from library crates and `miette` diagnostics from `authproof-cli`.
- Keep modules under roughly 350 lines where practical and split by responsibility.

## Release dry run (local, publishes nothing)

Release runs only from a pushed `v*` tag; the workflow builds the four target tarballs, checksums, wheels, sdist, and publishes on tag push. To validate release inputs locally without touching any tag, remote, registry, or environment:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
./target/release/authoof --version
```

The binary version comes from `Cargo.toml` and `crates/authproof-cli/Cargo.toml`; `pyproject.toml` takes its version dynamically from the CLI manifest. `action.yml` downloads `authoof-<target>.tar.gz` plus `checksums.txt` from the GitHub release and verifies SHA-256 before running `authoof check --format sarif`. Do not create or push tags, publish to PyPI, or create GitHub releases as part of a local dry run.
