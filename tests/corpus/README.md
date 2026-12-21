# Ground-Truth Corpus

Each directory is a self-contained FastAPI + SQLAlchemy + PostgreSQL mini
application with:

- `app.py` — application source with one or more HTTP endpoints.
- `schema.sql` — PostgreSQL DDL for the tables the app uses.
- `authproof.yaml` — project policy, validated by `authproof_ir::PolicySpec::from_str`.
- `expected.json` — exact expected verification outcome for every endpoint.

## `expected.json` schema

```json
{
  "fixture": "<directory name>",
  "description": "...",
  "expected": [
    {
      "endpoint_id": "<METHOD> <path>",
      "method": "<GET|POST|PUT|PATCH|DELETE|ANY>",
      "path": "/...",
      "outcome": "proven_safe | proven_violation | unmodeled",
      "rule_id": "required for proven_violation",
      "summary": "required for proven_violation"
    }
  ]
}
```

`vuln_*` fixtures expect `proven_violation` on the listed endpoint; `safe_*`
fixtures expect `proven_safe`. Rule ids currently used are `authentication`,
`role-enforcement`, `tenant-isolation`, `rls-required`, `rls-bypass`, and
`rls-permissive`.
