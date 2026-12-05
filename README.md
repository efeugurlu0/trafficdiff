# TrafficDiff

A local, strictly passive CLI that turns browser HAR captures or Burp Suite XML
exports from several accounts (Role A vs Role B, or any number of auth contexts such as
`admin`, `member`, `guest`, `unauth`) into a compact, redacted list of structural
differences — showing researchers which authorization boundaries to inspect — without
sending a single request or calling any LLM/API. It never emits vulnerability verdicts.

## What it solves

Reviewing raw HAR files by hand (or pasting them into an LLM) is slow, token-hungry
and leaks secrets. TrafficDiff does the deterministic work locally:

- imports HAR and Burp Suite "Save items" XML (DTD/XXE-safe) through one pipeline,
- keeps only in-scope hosts (anchored allowlist, suffix attacks rejected),
- strips secrets **before anything is written to disk**,
- removes volatile noise (timestamps, UUIDs, request IDs, nonces),
- diffs JSON *structure* between roles, ignoring pagination noise and keeping
  missing, `null` and empty values apart,
- keys GraphQL per operation (`POST /graphql::GetBilling`), not one `/graphql` bucket,
  and splits batched GraphQL arrays into one record per operation,
- lays out an Authorization Boundary Matrix of status codes per endpoint for any
  number of auth contexts, plus concrete-resource counts (keyed hashes, never raw IDs),
- orders everything by a deterministic Review Priority (`R0`–`R3`), which ranks
  analyst attention and is **not** a vulnerability severity,
- reports `passive_security_observation`s: CORS with credentials, cache directives
  on authenticated responses, JWT structure differences (no token is ever stored),
- suppresses configured noise (`ignore_paths`, `ignore_json_paths`, `ignore_identifiers`),
- surfaces passive review signals: identifiers from Role A responses that show up
  in Role B 2xx responses (hashed, never stored raw) and sensitive read fields
  (`role`, `isAdmin`, `plan`, ...) in resource families that accept writes,
- deduplicates findings across runs with persistent review state,
- exports a budgeted Markdown/JSON report that is always valid and never
  claims a "confirmed vulnerability".

## Pipeline

```
import ─▶ redact (Phase A) ─▶ SQLite + inventory      trafficdiff import FILE...
                                   │
             normalize (Phase B) ◀─┘
                   │
                 diff ─▶ dedup (signature_id upsert)  trafficdiff diff
                                   │
                                export (md|json)       trafficdiff export
                                matrix (md|json)       trafficdiff matrix
                                signals (md|json)      trafficdiff signals
```

| Module | Responsibility |
|---|---|
| `config` | YAML + Pydantic schema, anchored host allowlist, noise and review settings |
| `identity` | Explicit identity model: endpoint, method, operation, concrete resource hash, auth context, outcome |
| `importer` | Pure HAR and Burp XML parsers (plain/base64, gzip/deflate/chunked; DTD/XXE rejected), format auto-detection |
| `storage` | SQLite schema (`PRAGMA user_version` 2, transactional v1 → v2 migration), repository layer |
| `graphql` | Batched GraphQL request decomposition, response items paired by index |
| `noise` | Config-driven noise filters (paths, JSON paths, shared identifiers by HMAC) |
| `inventory` | Path templating (`/users/42` → `/users/{id}`), GraphQL operation keys, endpoint grouping |
| `redactor` | Phase A: sensitive headers, `Set-Cookie` → `[COOKIE]`, secret keys/PII (JSON, query, form, multipart, base64), JWT |
| `normalizer` | Phase B: volatile headers, `[UUID]`, `[ISO_TIMESTAMP]`, `[UNIX_TS]`, `[HEX_ID]`, canonical JSON |
| `differ` | Role A vs B structural diff with anti-pagination array rules; missing/null/empty states |
| `matrix` | Authorization Boundary Matrix: two-role layout or N auth contexts + concrete-resource view |
| `priority` | Deterministic Review Priority `R0`–`R3` (attention order, not severity) |
| `signals` | Passive review signals: cross-role identifier overlap (keyed hashes), mass-assignment surface |
| `observations` / `jwtmeta` | `passive_security_observation`: CORS, cache, JWT structure (alg, `kid` presence, claim names) |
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
trafficdiff import tests/fixtures/har_valid.har        --project demo --label A
trafficdiff import tests/fixtures/scope_target_com.har --project demo --label B
trafficdiff import tests/fixtures/scope_evil_suffix.har --project demo --label B
#   -> "skipped 5 out of scope": target.com.evil.com, eviltarget.com, ... are dropped
trafficdiff import tests/fixtures/burp_valid.xml       --project demo --label A
#   format is auto-detected (.har / .xml, then content); force with --format har|burp-xml.
#   `trafficdiff import har FILE` still works.

trafficdiff inventory --project demo
trafficdiff diff      --project demo --a A --b B [--endpoint /api/users/{id}]
trafficdiff list      --project demo --unreviewed
trafficdiff mark-reviewed <signature_id> --project demo
trafficdiff matrix    --project demo --a A --b B [--format md|json] [-o matrix.md]
trafficdiff matrix    --project demo [--roles admin,member,guest,unauth|all]    # N auth contexts
trafficdiff signals   --project demo --a A --b B [--format md|json] [-o signals.md]
trafficdiff export    --project demo --format md --budget 8000 [--include-reviewed] [--no-matrix] [--no-signals] [--roles all] [-o report.md]
```

### N auth contexts and Review Priority (v0.3)

Import one file per auth context (`--label admin`, `--label member`, `--label unauth`, …).
`matrix` without `--a/--b` (or with `--roles`) shows every context side by side;
`--a/--b` keeps the two-role layout below unchanged.

```markdown
| Priority | Method | Endpoint | admin | guest | member | unauth | Schema (2xx) | Observation |
|---|---|---|---|---|---|---|---|---|
| R0 | GET | api.target.com/api/public/config | 200 | 200 | 200 | 200 | same | same_status_review |
| R1 | GET | api.target.com/api/invoices/{id} | 200 | 403 | 200 | 401 | diverged | access_diverged |
| R2 | GET | api.target.com/api/admin/stats | 200 | - | 403 | - | - | access_diverged |
```

A second table counts concrete resources per context (`/api/invoices/101` and `/202`
are different resources, compared by per-project HMAC, never shown), how many were
captured by several contexts, and how many of those got different status classes.

**Review Priority orders analyst attention; it is NOT a vulnerability severity rating.**

| Priority | Meaning | Examples |
|---|---|---|
| `R0` | immediate manual review | cross-role identifier overlap on 2xx; sensitive field present for one context only (2xx); `unauth` 2xx alongside other contexts |
| `R1` | high-value anomaly | same-status structural JSON divergence; write-surface field never sent in a captured write |
| `R2` | normal review | status divergence in the matrix; notable `passive_security_observation`s |
| `R3` | informational | body differences across status classes; value or metadata drift; single-context rows |

`diff`, `list`, `export` and `signals` show the priority and sort `R0` → `R3`
(budget trimming drops `R3` first). Unauthenticated labels and the sensitive field
list live under `review:` in `config.yaml`.

### Noise filtering

Optional, empty by default (nothing suppressed):

```yaml
noise:
  ignore_paths: ["/static/*", "*.png", "re:^/api/v[0-9]+/telemetry"]  # skipped at import and in analysis
  ignore_json_paths: ["*.requestId", "meta.timestamp"]                # ignored by the structural diff
  ignore_identifiers: ["<shared tenant id>"]                          # matched by HMAC; never stored
```

### GraphQL batches

A batched request (`[{"operationName": "A", ...}, {"query": "{ b }"}]`, HAR or
Burp) becomes `POST /graphql::A` and `POST /graphql::<anonymous>`. When the
response is a JSON array of the same length, items are paired by index;
otherwise each operation keeps the status and headers but no body.

### Passive security observations

`signals` (and the export's signals section) include `passive_security_observation`
items: `cors_wildcard_with_credentials`, `cors_null_origin_with_credentials`,
`cors_reflected_origin_with_credentials`, `cors_divergence_across_contexts`,
`cache_public_on_authenticated_response`, `cache_missing_private_no_store`,
`jwt_alg_none`, `jwt_claim_set_divergence`, `jwt_header_divergence`. JWT data is
structural only: header `alg`, whether a `kid` exists, and claim key *names*,
taken in memory before redaction. A reflected Origin counts as cross-site when its registrable
domain differs (a built-in list of two-label suffixes such as `co.uk` and `com.tr`
keeps `attacker.co.uk` and `victim.co.uk` apart; not a full Public Suffix List).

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
review, not findings. `export` appends a compact matrix by default, capped at a
quarter of the budget so findings are never starved: the N-role matrix over every
role in the database, or this two-role layout for `--a/--b` (or a two-role project
whose pair `diff` recorded).

GraphQL POSTs (path containing `/graphql`, or a JSON body with a GraphQL
`query`) are keyed per operation: `operationName`, else the first named
operation in `query`, else `<anonymous>`. Inventory, diff, matrix, export and
dedup all see `POST api.target.com/graphql::GetBilling` and
`POST api.target.com/graphql::GetUser` as separate endpoints.

`signals` lists passive review signals (no requests sent, never stored as findings):

- **Cross-role identifier overlap:** UUIDs, emails, high-entropy tokens and the
  literal canaries in `signals.identifier_markers` seen in a Role A 2xx
  response that also appear in a Role B 2xx response body. Values are hashed
  in memory before redaction (HMAC-SHA256 with a per-project random key); only
  the hash and a value-free JSON path are stored, and reports show a 12-char
  hash prefix. Shared identifiers (same tenant) also match, so each row needs review.
- **Mass assignment surface:** for each resource family (`/api/users/{id}` and
  `/api/users` are one family) with a captured POST/PUT/PATCH, sensitive-looking
  fields returned by GET (`signals.mass_assignment_fields`: `role`, `roles`,
  `isAdmin`, `is_admin`, `permissions`, `plan`, `tier`, `orgId`, `tenantId`,
  `ownerId`, `verified`, `balance`, `credits`) and whether any captured write
  body already sends that key. Candidates for manual write-access review only.

`diff` prints a one-line signal count; `export` appends the signals section by
default, capped at 15% of the budget (matrix 25%), so findings keep at least 60%.

Reports go to `.trafficdiff/exports/<project>.<fmt>` by default.
Exit codes: `0` ok, `1` operational error (unknown project, unreadable HAR, …),
`2` usage error or invalid config.

## Sample report

A finding for the `json_schema_diff.json` scenario (Role A's users carry
`name`/`email`, Role B's do not):

````markdown
## GET api.target.com/api/teams/{id}/users

- signature_id: `630d38d6f25cddbe`
- review_priority: R0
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

- **Passive only.** Input is local `.har` / Burp `.xml` files. No HTTP client, replay, fuzzing,
  crawling or payloads; no LLM/API calls.
- **Redaction before persistence.** Phase A runs between import and SQLite, so raw
  secrets never reach the database or reports (verified by end-to-end tests that
  scan the DB dump and both report formats, for HAR and Burp imports).
- **Fail-closed redaction.** Phase A checks its own output (no JWT left, every
  sensitive header replaced). Any error while handling raw data aborts the whole
  file before anything is written, with a fixed error message that carries no
  captured data or chained traceback.
- **Zero-secret leak suite.** Canary secrets in headers, cookies, URLs, JSON,
  multipart, base64, JWTs, GraphQL batches and Burp XML are searched for in the
  SQLite file and its `-wal`/`-shm` files (WAL mode), Markdown/JSON reports,
  CLI output, DEBUG logs, failure/crash tracebacks and temporary files: zero hits.
- **No raw IDs at rest.** Concrete path and query IDs are stored as `{id}`
  (`/api/invoices/987654321` → `/api/invoices/{id}`, also in `Referer`/`Location`);
  resources stay distinguishable through a per-project keyed hash. Opening an
  older database scrubs it in one transaction, and SQLite runs with `secure_delete`.
- **Request bodies are never stored.** They are redacted in memory; only their
  key paths (for the mass-assignment signal) and a GraphQL operation name,
  derived after redaction, are persisted. Identifier values for the overlap
  signal are stored only as keyed hashes, and so is each concrete resource
  identity (`concrete_resource_hash`). JWTs leave only structural metadata.
- **Safe XML.** Burp exports are parsed with the stdlib after the prolog is
  checked: any `<!ENTITY`, external DTD (`SYSTEM`/`PUBLIC`) or parameter entity
  rejects the file; Burp's own `ELEMENT`/`ATTLIST` DTD is stripped before
  parsing, so nothing is expanded or resolved. Decompressed bodies are capped.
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
