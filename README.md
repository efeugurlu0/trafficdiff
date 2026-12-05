# TrafficDiff

A local, strictly passive CLI that turns browser HAR captures from two accounts
(Role A vs Role B) into a compact, redacted list of structural differences —
the kind of evidence an access-boundary review needs — without sending a single
request or calling any LLM/API.

## What it solves

Reviewing raw HAR files by hand (or pasting them into an LLM) is slow, token-hungry
and leaks secrets. TrafficDiff does the deterministic work locally:

- keeps only in-scope hosts (anchored allowlist, suffix attacks rejected),
- strips secrets **before anything is written to disk**,
- removes volatile noise (timestamps, UUIDs, request IDs, nonces),
- diffs JSON *structure* between roles, ignoring pagination noise and keeping
  missing, `null` and empty values apart,
- lays out an Authorization Boundary Matrix of Role A vs Role B status codes
  per endpoint, as neutral supporting observations,
- deduplicates findings across runs with persistent review state,
- exports a budgeted Markdown/JSON report that is always valid and never
  claims a "confirmed vulnerability".

## Pipeline

```
import ─▶ redact (Phase A) ─▶ SQLite + inventory      trafficdiff import har
                                   │
             normalize (Phase B) ◀─┘
                   │
                 diff ─▶ dedup (signature_id upsert)  trafficdiff diff
                                   │
                                export (md|json)       trafficdiff export
                                matrix (md|json)       trafficdiff matrix
```

| Module | Responsibility |
|---|---|
| `config` | YAML + Pydantic schema, anchored host allowlist |
| `importer` | Pure HAR parser (plain/base64 bodies, corrupted entries skipped) |
| `storage` | SQLite schema (`PRAGMA user_version`), repository layer |
| `inventory` | Path templating (`/users/42` → `/users/{id}`), endpoint grouping |
| `redactor` | Phase A: sensitive headers, `Set-Cookie` → `[COOKIE]`, secret keys/PII (JSON, query, form, multipart, base64), JWT |
| `normalizer` | Phase B: volatile headers, `[UUID]`, `[ISO_TIMESTAMP]`, `[UNIX_TS]`, `[HEX_ID]`, canonical JSON |
| `differ` | Role A vs B structural diff with anti-pagination array rules; missing/null/empty states |
| `matrix` | Authorization Boundary Matrix: status per endpoint per role, neutral observations |
| `dedup` | `signature_id = sha256(method:endpoint:paths:types)[:16]`, occurrence counting |
| `exporter` | Priority-based budget truncation, Markdown/JSON writers |
| `cli` | `typer` commands wiring it all together |

Every step is deterministic: same input, same output.

## Install

Python 3.12+.

```bash
pip install -e .            # or: pip install -e ".[dev]" to run the tests
pytest -q
```

## Quickstart

Run from a folder containing `config.yaml` (or pass `--config path/to/config.yaml`).
The examples use the synthetic fixtures shipped in `tests/fixtures/`.

```bash
trafficdiff init demo
trafficdiff import har tests/fixtures/har_valid.har        --project demo --label A
trafficdiff import har tests/fixtures/scope_target_com.har --project demo --label B
trafficdiff import har tests/fixtures/scope_evil_suffix.har --project demo --label B
#   -> "skipped 5 out of scope": target.com.evil.com, eviltarget.com, ... are dropped

trafficdiff inventory --project demo
trafficdiff diff      --project demo --a A --b B [--endpoint /api/users/{id}]
trafficdiff list      --project demo --unreviewed
trafficdiff mark-reviewed <signature_id> --project demo
trafficdiff matrix    --project demo --a A --b B [--format md|json] [-o matrix.md]
trafficdiff export    --project demo --format md --budget 8000 [--include-reviewed] [--no-matrix] [-o report.md]
```

`matrix` prints an Authorization Boundary Matrix:

```markdown
| Method | Endpoint | Role A Status | Role B Status | Observation |
|---|---|---|---|---|
| GET | api.target.com/api/admin/stats | 200 | 403 | access_diverged |
| GET | api.target.com/api/users/{id} | 200 | 200 | same_status_review |
| GET | api.target.com/api/a-only | 200 | - | role_a_only |
```

Observations are `same_status_review`, `access_diverged` (2xx vs 401/403/404),
`status_diverged`, `role_a_only` and `role_b_only`. They are context for manual
review, not findings. `export` appends a compact copy by default, capped at a
quarter of the budget so findings are never starved.

Reports go to `.trafficdiff/exports/<project>.<fmt>` by default.
Exit codes: `0` ok, `1` operational error (unknown project, unreadable HAR, …),
`2` usage error or invalid config.

## Sample report

A finding for the `json_schema_diff.json` scenario (Role A's users carry
`name`/`email`, Role B's do not):

````markdown
## GET api.target.com/api/teams/{id}/users

- signature_id: `630d38d6f25cddbe`
- classification: structural_anomaly
- confidence: high
- occurrence_count: 1
- diff_summary: array_element_schema at $.users[].email (A: present, B: absent); array_element_schema at $.users[].name (A: present, B: absent)
- limitations: Passive structural comparison of one capture per role; values are redacted and normalized. Needs manual review; not a confirmed vulnerability.

```
{"a":{"body":{"users":[{"email":"[EMAIL]","id":1,"name":"User One"},{"email":"[EMAIL]","id":2,"name":"User Two"}]},"headers":["content-type"],"status":200},"b":{"body":{"users":[{"id":1},{"id":2}]},"headers":["content-type"],"status":200},"endpoint":"GET api.target.com/api/teams/{id}/users"}
```
````

## Security and redaction guarantees

- **Passive only.** Input is local `.har` files. No HTTP client, replay, fuzzing,
  crawling or payloads; no LLM/API calls.
- **Redaction before persistence.** Phase A runs between import and SQLite, so raw
  secrets never reach the database or reports (verified by an end-to-end test that
  scans the DB dump and both report formats).
- **What is redacted:** `Authorization`, `Cookie`, `X-API-Key`, `Proxy-Authorization`
  and any header whose name contains a sensitive key → `[REDACTED]`; `Set-Cookie`
  kept but valued `[COOKIE]`; values of keys like `password`, `secret`, `token`,
  `api_key`, `session`, `access_token` plus built-in session/CSRF variants
  (`sid`, `jsessionid`, `phpsessid`, `asp.net_sessionid`, `connect.sid`, `xsrf`,
  `csrf`, `auth_token`, `id_token`, …) in deeply nested and stringified JSON,
  URL-encoded query strings, `x-www-form-urlencoded` and `multipart/form-data`
  bodies, header values and path segments; `Basic`/`Bearer` credentials and
  base64 tokens that decode to credentials, JWTs or secret-bearing JSON;
  emails → `[EMAIL]`, phones → `[PHONE]`, JWTs → `[JWT]`. Structure (keys, nesting,
  array lengths) is preserved; bodies too deep to inspect fail closed.
- **Collision-safe ordering.** Phase A and Phase B placeholder order is fixed in
  `config.yaml` and validated; JWTs are matched before hex IDs, and hosts/file
  names are never mistaken for JWTs.
- **Strict scope.** `target.com` matches only the apex; `*.target.com` matches
  only subdomains; `target.com.evil.com` and `eviltarget.com` never match.
- **Honest classification.** Findings are only `informational_observation` or
  `structural_anomaly`. Status codes, headers and value changes alone are never
  anomalies, a data body vs an error body (different status class) is
  informational, and array length differences (pagination) are ignored.
  Missing keys, explicit `null` and empty values (`""`, `[]`, `{}`) are labelled
  separately. Nothing claims exploitability.
- **Budget-safe export.** Evidence, then summary, then limitations are truncated
  with `... [truncated N chars]`; `signature_id`, `endpoint`, `classification`,
  `confidence` and `occurrence_count` are never cut, and JSON output always parses.

## License

MIT — see [LICENSE](LICENSE).
