# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's private vulnerability reporting:

https://github.com/pavitar-bhargav/Authoof/security/advisories/new

Do not open a public issue for a security report.

Include:

- The affected version or commit.
- A minimal reproduction (source files, `authoof.yaml`, and schema) or a description of the policy/report where the issue occurs.
- The observed result and why it is wrong (for example, a `ProvenSafe` verdict for code that is actually exploitable, a malformed proof bundle accepted by `verify-bundle`, or a command execution path reachable from untrusted repository files).

## Scope

Reports with the highest priority are soundness flaws in the verifier: cases where unparsed, dynamic, or unsupported code is reported as `ProvenSafe`, where a `ProvenViolation` counter-example is fabricated or invalid, or where proof-bundle signature verification can be bypassed. Parser panics or crashes on untrusted source and solver-output handling bugs are also in scope.

General dependency vulnerabilities without a demonstrated impact on Authoof should be reported upstream.

## Disclosure

Maintainers will acknowledge the report through the GitHub advisory thread, investigate, and coordinate a fix and disclosure timeline with the reporter. There is no bug bounty program.

## Dependency advisory status

`cargo audit` reports no known vulnerabilities. One transitive dependency is
currently flagged unmaintained: `unsafe-libyaml` (RUSTSEC-2024-0449), used by
`serde_yaml` to parse the repository's `authoof.yaml`. No fixed upgrade is
available, and maintained Serde YAML forks available at this time either
depend on the same crate or require a newer Rust toolchain than the project
supports. Policy files are repository-controlled input, not network input,
and parsing performs no code execution. Replacing the YAML parser is tracked
in `PROGRESS.md` as follow-up work once a maintained MSRV-compatible parser is
available.
