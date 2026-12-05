# TrafficDiff — Design Document

## 1. Purpose

TrafficDiff is a local, strictly passive Python CLI for access-boundary review.
It takes HAR captures or Burp Suite XML exports recorded by two or more accounts
(Role A and Role B, or any set of auth contexts such as `admin`, `member`, `guest`,
`unauth`) against the same application, removes secrets and volatile noise, and
reports where the **structure** of their JSON responses and their status codes
differ. It is a deterministic analysis engine that shows researchers which
authorization boundaries to inspect; it never emits vulnerability verdicts. The output is a compact,
redacted, size-budgeted Markdown or JSON report.

The analysis engine makes no network requests and calls no LLM or external API.
The only exception is the opt-in controlled replay of v0.4 (section 12), a separate
layer that is dry-run by default and sends traffic only with `--allow-active`, for
explicitly authorized, in-scope programs.

### Goals
- Deterministic: the same inputs always yield the same findings and report bytes.
- Safe by default: secrets are redacted before anything touches disk.
- Low noise: pagination, timestamps, IDs and per-request headers do not create findings.
- Honest output: findings are observations, never "confirmed vulnerabilities".
  Review Priority (`R0`–`R3`) orders analyst attention and is not a severity rating.

### Non-goals
- Active testing beyond the gated controlled replay: fuzzing, crawling, payload
  generation, scanning or mass requests.
- Input formats other than HAR and Burp Suite "Save items" XML.
- A web dashboard or any hosted component.

## 2. Architecture

A `src/` layout package on Python 3.12+, using `typer` (CLI), `pydantic` v2 and
`PyYAML` (config), and stdlib `sqlite3` (storage). Modules have one job each and
depend only on modules earlier in this list:

| # | Module | Responsibility |
|---|---|---|
| 1 | `config` | YAML schema and validation; anchored host allowlist matcher; `noise` and `review` settings |
| 1b | `identity` | Identity model (endpoint, method, operation, concrete resource hash, auth context, outcome) |
| 2 | `importer` | Pure HAR and Burp XML parsers, format detection and scope filter; it never redacts |
| 3 | `storage` | SQLite schema, migrations, typed repository layer |
| 4 | `inventory` | Path templating, GraphQL operation keys and endpoint grouping |
| 4b | `graphql` | Batched GraphQL request decomposition |
| 5 | `redactor` | Phase A: security-critical redaction |
| 6 | `normalizer` | Phase B: noise reduction and canonical form |
| 7 | `differ` | Role A vs Role B structural diff and classification |
| 7b | `noise` | `ignore_paths`, `ignore_json_paths`, `ignore_identifiers` |
| 7c | `priority` | Deterministic Review Priority `R0`–`R3` |
| 7d | `observations`, `jwtmeta` | `passive_security_observation`: CORS, cache, JWT structure |
| 8 | `matrix` | Authorization Boundary Matrix: two-role layout and N auth contexts |
| 8b | `signals` | Passive review signals: identifier overlap, mass-assignment surface, passive observations |
| 9 | `dedup` | Deterministic signatures, evidence and occurrence counting |
| 10 | `exporter` | Budgeted Markdown and JSON reports (with compact matrix and signals sections) |
| 11 | `cli` | Command surface; the only module that wires the others together |
| 12 | `replay/*` | v0.4 controlled replay (`reader`, `hostguard`, `scrub`, `transport`, `runner`, `outcome`, `persist`); no passive module imports it |

Core logic has no CLI dependency, so other front ends (a read-only query tool,
HAR producers, a ranker) can reuse it unchanged.

## 3. Pipeline

```
import:  HAR / Burp XML ─▶ importer (scope filter) ─▶ noise.ignore_paths ─▶ GraphQL batch split
         ─▶ identifier hashes + JWT structure (in memory) ─▶ redactor (Phase A, fail closed)
         ─▶ GraphQL op + request key paths + concrete resource hash ─▶ storage + inventory
diff:    storage ─▶ normalizer (Phase B) ─▶ differ ─▶ dedup ─▶ storage (anomalies)
matrix:  storage ─▶ normalizer (Phase B) ─▶ matrix ─▶ stdout or file
signals: storage ─▶ normalizer (Phase B) ─▶ signals ─▶ stdout or file
export:  storage ─▶ exporter (+ matrix, + signals) ─▶ report file
replay:  HAR / Burp XML ─▶ reader (scope, noise, dedup; RAM only) ─▶ scrub + auth swap + pre-send gate
         ─▶ [dry-run: masked eligibility report] or hostguard (DNS once, IP policy, pin)
         ─▶ transport (pinned IP, TLS verify, limits) ─▶ outcome ─▶ persist (Phase A) ─▶ storage
```

Phase A runs **before** persistence, so the database holds only redacted captures.
It is **fail closed**: the whole file is prepared in memory first; any error while
handling raw data, or a failed post-check (a JWT left anywhere, a sensitive header
not replaced), aborts the file before anything is written. The error message is
fixed text with no chained exception, so no raw value can surface in output,
logs or tracebacks. Skipped-entry warnings never echo input values.

**GraphQL batches.** A POST whose JSON body is an array of operation objects
(on a `/graphql` path, or each with a GraphQL-shaped `query`; at most 100) is split
into one record per operation (`::<opName>` or `::<anonymous>`). If the response is
a JSON array of the same length, item `i` pairs with operation `i`; otherwise each
operation record keeps status and headers but no body.

**Noise filtering** (`noise:` in config.yaml, empty by default): `ignore_paths`
(glob, or regex with `re:`) are skipped at import (raw path) and in every analysis
(stored path, where concrete IDs read `{id}`);
`ignore_json_paths` (`*.requestId`, `meta.timestamp`; a match covers the subtree)
drop structural diff changes before classification and signatures;
`ignore_identifiers` are hashed with the project key in memory and removed from
identifier overlap, so their raw values never reach SQLite.
Phase B runs at diff time, so normalization rules can change without re-importing.

### 3.1 Scope filtering (`config.yaml`)
```yaml
scope:
  allowed_hosts: ["target.com", "*.target.com"]
  allow_port_variation: true
```
- Hosts are lowercased, the port is stripped only when port variation is allowed,
  and every label is validated. Substring matching is never used.
- `target.com` matches only the apex. `*.target.com` compiles to
  `^([a-z0-9-]+\.)+target\.com$` and matches only subdomains.
- Suffix attacks such as `target.com.evil.com` and `eviltarget.com` fail because
  the patterns are anchored. No separate rule exists for them.
- Out-of-scope entries are dropped at import.

### 3.2 HAR import
- The importer reads `log.entries[].request` and `log.entries[].response`.
- It keeps the method, URL, host, path, sorted query keys, status, headers, MIME
  type and decoded body.
- It handles a missing `content.text`, an empty body, and base64 or plain text.
  An entry with corrupted base64 is logged and skipped, and the import continues.
- `request.postData.text` (or re-encoded `params`) is read as the request body.
  It stays in memory: it is redacted like a response body, and only its key
  paths and a GraphQL operation name, derived after redaction, are stored.

### 3.2b Burp Suite XML import
- `trafficdiff import FILE...` detects the format by extension (`.har`, `.xml`),
  then by the first non-blank character; `--format har|burp-xml` forces it.
  `import har FILE` remains as a legacy form.
- Each `<item>`'s `<request>`/`<response>` (`base64="true"` or plain) is split
  into request line or status line, headers and body. Chunked transfer coding
  and `gzip`/`deflate` are decoded (capped at 50 MiB); other encodings drop the
  body. The URL comes from `<url>` (or protocol/host/port/path).
- Items then go through the same scope filter, Phase A redaction and storage as HAR.
- XML safety: before stdlib `ElementTree` sees the document, the prolog is
  checked. Any `<!ENTITY`, external DTD (`SYSTEM`/`PUBLIC`), parameter-entity
  reference or declaration other than `ELEMENT`/`ATTLIST` rejects the file.
  Burp's own `ELEMENT`/`ATTLIST` DTD is stripped, so no DTD is ever processed,
  no entity is expanded and nothing external is resolved.

### 3.3 Endpoint inventory
Endpoints are grouped by method, host, path template, sorted query keys and
content type. Numeric, UUID and hex (16 or more characters) path segments
collapse to `{id}`, so `/api/users/42` becomes `/api/users/{id}`.

GraphQL: a POST whose path contains `/graphql`, or whose JSON body has a
GraphQL-shaped `query` (`{...}` or `query|mutation|subscription|fragment`),
gets its operation appended to the path template: `POST /graphql::GetBilling`.
The name is `operationName`, else the first named top-level operation in
`query` (strings and comments ignored), else `<anonymous>`. Because the
operation is part of the template, inventory, diff, matrix, dedup signatures and
export all compare operations separately.

## 4. Redaction and normalization

The order of the steps is fixed and validated in config:

```yaml
redaction:
  placeholder_order:
    phase_a_redactor:   [sensitive_headers, set_cookie, sensitive_json_keys_pii, jwt]
    phase_b_normalizer: [volatile_headers, uuid, iso_timestamp, unix_timestamp, hex_id]
```

### Phase A — redactor (security)

| Step | Rule |
|---|---|
| `sensitive_headers` | `Authorization`, `Cookie`, `X-API-Key`, `Proxy-Authorization`, plus any header whose name contains a sensitive key, become `[REDACTED]` |
| `set_cookie` | `Set-Cookie` is kept and its value becomes `[COOKIE]`, so cookie presence stays visible |
| `sensitive_json_keys_pii` | Values under sensitive keys become `[REDACTED]` (see below). This applies in JSON at any depth, in query strings, `x-www-form-urlencoded` and `key=value` text, `multipart/form-data` parts, header values and URL path segments. Emails become `[EMAIL]` and phone numbers become `[PHONE]`, including percent-encoded ones. |
| `jwt` | Three-part base64url tokens whose header segment starts with `eyJ` become `[JWT]` |

Only leaf values are replaced. Keys, nesting, array lengths and nulls are kept,
so redacted payloads can still be diffed.

**Sensitive keys.** The configured `sensitive_json_keys` plus a built-in set that
config cannot remove: keys whose normalized form contains `password`, `passwd`,
`secret`, `token`, `apikey`, `session`, `sessid`, `csrf`, `xsrf`, `credential`
or `privatekey`, and keys with a whole word `sid`, `sess` or `pwd`. This covers
`sid`, `jsessionid`, `phpsessid`, `asp.net_sessionid`, `connect.sid`, `xsrf`,
`csrf`, `auth_token`, `access_token`, `refresh_token` and `id_token` without
matching `side` or `assessment`.

**Hardened inputs** (all inside step `sensitive_json_keys_pii`):
- Stringified JSON inside a JSON string is parsed and redacted recursively. A
  body too deep to parse or walk becomes `[REDACTED]` (fail closed).
- Query and form keys are URL-decoded before matching; values are decoded up to
  three layers and redacted recursively (e.g. a redirect URL carrying a token).
- `multipart/form-data`: a part named by a sensitive key is blanked; other parts
  are redacted according to their own content type.
- `Basic`/`Bearer` credentials anywhere become `Basic [REDACTED]`. A base64 or
  base64url token becomes `[REDACTED]` when it decodes to printable text that is
  a `user:pass` pair, contains a JWT, or holds JSON/text with secrets or PII.
  Binary data, hex IDs and UUIDs are left alone.
- Request bodies get the same body redaction in memory and are never stored.

### Phase B — normalizer (noise)

| Step | Rule |
|---|---|
| `volatile_headers` | Removes `Date`, `ETag`, `Age`, `Expires`, `X-Request-Id`, `X-Correlation-Id`, `CF-Ray` and `Server-Timing` |
| `uuid` | UUID v1–v5 become `[UUID]` |
| `iso_timestamp` | ISO-8601 date-times become `[ISO_TIMESTAMP]`. A time part is required, so plain dates are kept as data. |
| `unix_timestamp` | 10- or 13-digit numbers on numeric boundaries become `[UNIX_TS]`. This includes JSON integers, which become strings so the body stays valid JSON. |
| `hex_id` | `\b[a-fA-F0-9]{16,}\b` becomes `[HEX_ID]`, which also covers hex nonces and trace IDs |

After these steps, JSON bodies are re-serialized with sorted keys and compact
separators. Headers and query parameters are sorted. Array order is never changed.

### Collision safety
- Fixed ordering keeps one pattern from consuming another's match. For example,
  JWT redaction runs before hex IDs are normalized, and UUIDs are replaced before
  hex IDs.
- Every pattern is bounded so that it never starts or ends inside a larger token.
- The bare three-part JWT shape would also match `api.target.com` or
  `report.final.pdf`, so the `eyJ` prefix is required.
- A phone number needs a `+` or separators, so timestamps and ISO dates are not
  mistaken for phone numbers.

## 5. Structural diff

The differ matches endpoints across roles by their inventory key and compares
the first capture for each role.

**Array rules.** A difference in array length alone is never reported. An array
is a `structural_anomaly` only when:
- (a) a key is an array in one role and absent in the other;
- (b) the merged element schema differs, for example A has `{id, name, email}`
  and B has `{id}`;
- (c) one role has `[]` and the other has a non-empty array.

Array elements are compared through their merged schema, which is the union of
keys and types across all elements. They are never compared one by one, so
optional fields and page boundaries do not create noise.

**Array edge cases.**
- Nested arrays recurse one level per `[]` (`$.g[][]`), so `[[1]]` vs
  `[[{"a": 1}]]` is an element schema change and `[[]]` vs `[[x]]` is rule (c).
- Heterogeneous arrays compare the set of concrete element types
  (`number|object|string`) and still compare the object and array members both
  sides share.
- `null` mixed with concrete elements is nullable noise. A position that is only
  ever `null` in one role is reported (element: schema change; property of
  object elements: `value_changed`).

**Missing vs null vs empty.** A key's state is `absent`, `null`, `empty_string`,
`empty_array`, `empty_object` or `present`, and change descriptors use these
labels, so the three cases never share evidence:

| Role A | Role B | Change |
|---|---|---|
| `{}` | `{"k": null}` | `null_vs_missing` (informational) |
| `{}` | `{"k": ""}`, `{"k": {}}` | `key_presence` (`absent` / `empty_*`) |
| `{}` | `{"k": []}` | `array_presence` (`absent` / `empty_array`) |
| `{"k": null}` | `{"k": ""}`, `[]`, `{}` or a value | `value_changed` (`null` / `empty_*` or type) |
| `{"k": ""}` | `{"k": "x"}` | `value_changed` (`empty_string` / `string`) |

**Classification and confidence**

| Change | Classification | Confidence |
|---|---|---|
| Array rules (a), (b), (c) | structural_anomaly | high |
| Non-array key present in one role only; type mismatch | structural_anomaly | medium |
| Status code, header presence, value change, missing vs null, body format, endpoint seen by one role only | informational_observation | low |
| Any body difference when the roles' status classes differ (e.g. 200 vs 403) | informational_observation | low |

A status code difference never makes a finding a `structural_anomaly`, and
neither does an error body compared with a data body. Diff summaries list paths,
types and state labels, never values.

### Authorization Boundary Matrix

`trafficdiff matrix` lists, per normalized endpoint (method included), the
status of the first capture for each role, with one neutral observation:

| Observation | Meaning |
|---|---|
| `same_status_review` | Same status in both roles; the response shape needs manual review |
| `access_diverged` | One role 2xx, the other 401, 403 or 404 |
| `status_diverged` | Any other status difference |
| `role_a_only` / `role_b_only` | Endpoint captured for one role only |

These are supporting observations. They are not stored as findings, do not
affect classification, and never state that anything is exploitable.

**N auth contexts.** `matrix --roles a,b,c` (or `--roles all`, or no role flags)
generalizes the table to any number of contexts, auto-discovered from role labels.
Endpoint rows carry one status column per context, a `Schema (2xx)` column (`same`
/ `diverged` / `-`: any structural difference between the 2xx responses, honouring
`ignore_json_paths`), an observation (`same_status_review`, `access_diverged`,
`status_diverged`, `single_context_only`) and a Review Priority. A separate
concrete-resource view (never mixed with endpoint rows) counts, per endpoint,
distinct `concrete_resource_hash` values per context, resources captured for two or
more contexts, and how many of those got different status classes. `--a/--b`
keeps the two-role layout above byte for byte.

### Review Priority

Every finding, signal, matrix row and passive observation gets a deterministic
Review Priority. **It orders analyst attention; it is NOT a vulnerability
severity rating**, and output says so.

| Priority | Rule |
|---|---|
| `R0` | Cross-role identifier overlap on 2xx; a field from `review.sensitive_fields` present for one context and absent for the other on same-status 2xx responses; an `review.unauthenticated_roles` context getting 2xx alongside another context (endpoint or same concrete resource) |
| `R1` | Same-status structural JSON divergence; a mass-assignment candidate never seen in a captured write body |
| `R2` | Status divergence in the matrix; concrete resources answered with different status classes; notable passive observations; write candidates already sent |
| `R3` | Body differences across status classes, value/header/metadata drift, single-context rows, routine observations |

### Passive security observations

Items labelled `passive_security_observation`, computed from captured traffic only:

| Check | Priority |
|---|---|
| `cors_wildcard_with_credentials`, `cors_null_origin_with_credentials`, `cors_reflected_origin_with_credentials` (cross-site Origin echoed, ACAC true) | R2 |
| `cors_divergence_across_contexts` (value-free profile differs per context) | R3 |
| `cache_public_on_authenticated_response` (authenticated 2xx JSON with `public`) | R2 |
| `cache_missing_private_no_store` (neither `no-store` nor `private`) | R3 |
| `jwt_alg_none` | R2 |
| `jwt_claim_set_divergence`, `jwt_header_divergence` | R3 |

Authenticated = context not in `review.unauthenticated_roles` and a credential
header name present in the request. JWT metadata is taken before Phase A and holds
only the location (e.g. `request_header:authorization`), header `alg`, whether `kid`
exists, and claim key names; values, signatures and tokens are never kept.

### Review signals

`trafficdiff signals --a A --b B` (and a one-line count after `diff`) lists
passive review signals. They are never stored as findings, never affect
classification, and never state that anything is exploitable.

- **Cross-role identifier overlap.** At import, before Phase A, identifier values
  are extracted in memory from each response body: UUIDs, emails (lowercased),
  literal `signals.identifier_markers`, and high-entropy tokens (16-128 chars of
  `[A-Za-z0-9_-]`, letters and digits, >= 3 bits/char). Values under sensitive
  keys and JWTs are skipped. Only `HMAC-SHA256(project key, kind:value)` (128
  bits) and a value-free JSON path are stored (`identifier_sightings`); the key
  is random per project (`project_keys`). The signal lists identifiers seen in
  a Role A 2xx response that also appear in a Role B 2xx response body, with a
  12-char hash prefix as `ref`. Shared identifiers (same tenant) also match.
- **Mass assignment surface.** Resource family = host + path template with
  trailing `{id}` segments dropped (GraphQL operations excluded). For each
  family with a captured POST/PUT/PATCH, fields of 2xx GET responses whose key
  name (case and separators ignored) is in `signals.mass_assignment_fields`
  (default `role`, `roles`, `isAdmin`, `is_admin`, `permissions`, `plan`,
  `tier`, `orgId`, `tenantId`, `ownerId`, `verified`, `balance`, `credits`) are
  listed with `observed_in_write_body` (whether any captured write sends that key).

## 6. Deduplication and review state

```
signature_id = sha256(f"{method}:{endpoint_template}:{','.join(sorted(diff_paths))}:"
                      f"{','.join(sorted(anomaly_types))}").hexdigest()[:16]
```

- Values and path IDs are not part of the signature, so the same structural
  finding seen again collapses onto one row.
- A repeat increments `occurrence_count` and updates `last_seen_at`. The first
  evidence and the review state are kept.
- Evidence is compact JSON containing each role's status, header names and
  redacted body. It passes a final JWT and email guard.
- **Finding IDs (v1.0).** `finding_id = "df_" + signature_id` for diff findings; for
  replay results that received a response, `finding_id = "rp_" +
  sha256(json(["trafficdiff/replay-finding/v1", method, endpoint_identity,
  operation_identity, concrete_resource_hash, source_role, auth_context, status_code,
  baseline_status, baseline_comparison, structure_comparison,
  response_observation]))[:16]`. Review Priority, review state, notes, export format,
  run id, sequence and timestamps are excluded, so IDs survive restarts, repeated
  exports, priority changes and triage. The role pair is not part of `df_` IDs (one
  dedup row per structural finding, as before). Replay IDs use the per-project keyed
  resource hash, so they are stable within one project database.
- **Review state.** Diff findings keep it in `anomalies.reviewed`; replay findings in
  `finding_reviews.reviewed_at`. Notes for both live in `finding_reviews.note`,
  redacted before storage. `reviewed_at` keeps its first value.

## 7. Data model (SQLite)

The schema version is tracked with `PRAGMA user_version = 5`, foreign keys are on,
and every connection sets `PRAGMA secure_delete = ON` (replaced or deleted content
is zeroed rather than left in free pages).
Opening a v1 database upgrades it in one transaction: identity columns are added
when missing, existing rows are backfilled (`endpoint_identity`, `status_class`,
`concrete_resource_hash` from the stored URL, `review_priority` from the
classification), the `exchange_identity` view is created and `user_version` is set
to 2. Any error rolls back to the untouched v1 database; running it again is a no-op.
Opening a v2 database (v0.3.0) then upgrades it to 3 the same way: missing resource
hashes are backfilled from the raw path first, then raw IDs are scrubbed from the
stored rows (see below). Opening a v3 database (v0.3.1) upgrades it to 4 in one
transaction: `replay_runs` and `replay_results` are created, `captures` gains
`origin` (`capture` | `replay`, existing rows become `capture`) and
`replay_run_id`, and the `exchange_identity` view gains `origin`. Each step adds
only missing objects, so a repeated or interrupted migration is safe (an
interrupted one rolls back to v3 and completes on the next open). A newer version
than supported is refused. Opening a v4 database (v0.4) upgrades it to 5 in one
transaction: `anomalies.finding_id` and `replay_results.finding_id` are added and
backfilled (unique index per project on anomalies), and `finding_reviews` is
created. No evidence is rewritten; a repeat is a no-op and an interrupted upgrade
rolls back to v4.

**No raw IDs at rest.** Before a capture is written, ID path segments (numeric,
UUID, 16+ hex) and ID-valued query parameters become `{id}` in `url` and `path`,
and in URL-bearing headers (`Referer`, `Location`, `Content-Location`).
`/api/invoices/987654321` is stored as `/api/invoices/{id}`; inventory, diff and the
matrix only need the template, and concrete resources stay distinguishable through
`concrete_resource_hash`, which is computed from the unscrubbed path. Response
bodies are not rewritten (Phase B normalizes their IDs at diff time).

The identity model (`exchange_identity` view) names each field explicitly:
`endpoint_identity` (normalized route), `http_method`, `operation_identity`
(GraphQL operation or null), `concrete_resource_hash` (HMAC-SHA256 with the project
key over host, raw path, sorted query pairs and GraphQL operation + variables;
method excluded), `auth_context` (role label), `response_structure` (redacted body;
missing / null / empty stay distinct) and `authorization_outcome` (status code, plus
`status_class`).

| Table | Key columns |
|---|---|
| `projects` | `name UNIQUE`, `config_path`, `created_at` |
| `endpoints` | `project_id`, `method`, `host`, `path_template`, `query_keys`, `content_type`, `hit_count`; unique on all six |
| `captures` | `project_id`, `endpoint_id`, `role_label`, `source_file`, request and response fields (Phase A redacted), `graphql_operation`, `request_key_paths` (JSON list; never request body values), `endpoint_identity`, `concrete_resource_hash`, `status_class`, `jwt_metadata` (structure only) |
| `identifier_sightings` | `capture_id`, `kind` (`marker`/`email`/`uuid`/`token`), `id_hash`, `json_path`; never raw values |
| `project_keys` | `project_id`, random `hmac_key` for identifier hashing |
| `replay_runs` | `project_id`, `mode`, `source_role`, `target_role`, `settings` (non-secret limits as JSON), `planned`/`sent`/`refused`/`errors`, `stop_reason`, `tool_version` |
| `replay_results` | `run_id`, `seq`, `source_fingerprint` (HMAC), `endpoint_identity`, `http_method`, `operation_identity`, `concrete_resource_hash`, `auth_context`, `source_role`, `outcome`, `reason`, `status_code`, `baseline_status`, `baseline_comparison`, `structure_comparison`, `response_observation`, `review_priority`, `response_bytes`, `truncated`, `redirect_hops`, `capture_id`, `baseline_capture_id`, `finding_id` (`rp_...`, v5; null when no response); never a URL, header value or body |
| `finding_reviews` | `project_id`, `finding_id` (primary key together), `reviewed_at` (replay findings), `note` (redacted, at most 500 chars), `updated_at` |
| `anomalies` | `finding_id` (`df_...`, v5), `signature_id TEXT NOT NULL`, `classification` and `confidence` (CHECK-constrained), `anomaly_types`, `diff_paths`, `diff_summary`, `redacted_evidence`, `limitations`, `occurrence_count INTEGER NOT NULL DEFAULT 1`, `first_seen_at`, `last_seen_at`, `reviewed INTEGER NOT NULL DEFAULT 0`, `reviewed_at TEXT`, `review_priority` (`R0`–`R3`); `UNIQUE(project_id, signature_id)` |

The uniqueness constraint is composite rather than global, so two projects can
hold the same signature.

## 8. Export

Each record has exactly these fields: `signature_id`, `review_priority`, `endpoint`,
`classification` (`informational_observation` or `structural_anomaly`),
`confidence` (`low`, `medium` or `high`), `occurrence_count`, `diff_summary`,
`redacted_evidence` and `limitations`.

**Budgets.** The per-item budget defaults to 1,500 characters of the record's
JSON, and the total budget (`--budget`, default 8,000) counts characters of the
final file. When a budget is exceeded:
1. `redacted_evidence` is truncated, then `diff_summary`, then `limitations`.
   Each cut ends with `... [truncated N chars]`, where N is measured against the
   original text.
2. `signature_id`, `review_priority`, `endpoint`, `classification`, `confidence` and
   `occurrence_count` are never truncated.
3. If the report is still too large, whole lowest-priority records are omitted
   and counted in `omitted`.

**Ordering and output.**
- Records are ordered by Review Priority (`R0` first), then structural first, then
  by confidence, then by occurrence count; budget trimming drops from the end.
- Any non-empty report states that Review Priority orders analyst attention and is
  not a vulnerability severity rating (`review_priority_note` in JSON).
- Reviewed records are excluded unless `--include-reviewed` is given.
- Reports contain no timestamps. JSON is generated from objects, so it always parses.

**Boundary matrix section.** By default the export appends the N-role matrix over
every role label in the database. The two-role layout (Markdown table, or
`boundary_matrix` with `role_a`/`role_b` in JSON) is used instead for explicit
`--a/--b`, or when the project has exactly two roles and `diff` recorded that pair. It may use at most 25% of the total budget, so findings keep
the rest; rows that do not fit are dropped lowest priority first
(`role_b_only`, `role_a_only`, `status_diverged`, `same_status_review`,
`access_diverged`) and counted in the section's `omitted`. `--no-matrix` turns it off.
`--roles a,b,c|all` restricts the N-role matrix to those contexts. N-role rows are
endpoint rows, then concrete-resource rows, both trimmed lowest Review Priority first.

**Review signals section.** Also by default (`review_signals` in JSON), for the
same role pair, capped at 15% of the total budget, so matrix plus signals never
take more than 40%. Items are kept by Review Priority across overlaps,
mass-assignment candidates and passive security observations; the rest are
counted in `omitted`. An empty signal
set adds nothing. `--no-signals` turns it off.

**Claude profile (v1.0).** `export --profile claude` is a separate, bounded
briefing (see §13); the report above is unchanged when `--profile` is absent, and
`--limit`, `--priority` and `--unreviewed-only` are usage errors without it.

## 9. CLI

```text
trafficdiff init <project_name>
trafficdiff import <file.har|file.xml>... --project <name> --label <role_label> [--format auto|har|burp-xml]
trafficdiff import har <file.har> --project <name> --label <role_label>      (legacy form)
trafficdiff inventory --project <name>
trafficdiff diff --project <name> --a <label_a> --b <label_b> [--endpoint <template>]
trafficdiff matrix --project <name> [--a <label_a> --b <label_b> | --roles <a,b,...>|all] [--format md|json] [-o <file>]
trafficdiff signals --project <name> --a <label_a> --b <label_b> [--format md|json] [-o <file>]
trafficdiff export --project <name> --format md|json --budget 8000 [--include-reviewed]
                   [--matrix|--no-matrix] [--signals|--no-signals] [--a <label_a> --b <label_b>]
                   [--roles <a,b,...>|all] [-o <file>]
trafficdiff export --project <name> --profile claude [--format md|json] [--limit 20] [--priority R0,R1]
                   [--unreviewed-only] [--include-replay] [-o <file>]
trafficdiff status --project <name> [--json] [--include-replay]
trafficdiff show <finding_id> --project <name> [--json] [--include-replay]
trafficdiff mark-reviewed [<finding_id|signature_id>...] --project <name> [--endpoint <template|glob>]
                   [--priority R0,R1] [--signal-type <kind,...>] [--note <text>] [--dry-run] [--include-replay]
trafficdiff list --project <name> [--unreviewed]
trafficdiff replay <file.har|file.xml>... --project <name> --source-role <label> --as-role <label>
                   [--allow-active | --dry-run] [--allow-mutations] [--max-requests 25] [--rate 1.0]
                   [--concurrency 1] [--timeout 10] [--max-response-bytes 1048576]
                   [--max-request-bytes 65536] [--follow-redirects 0] [--ca-bundle <pem>]
                   [--endpoint <template>] [--format auto|har|burp-xml] [--json]
trafficdiff replay-results --project <name> [--run <id>] [--format md|json]
```

`matrix` and `export` accept `--include-replay` (v0.4); without it they read only
imported captures, exactly as in v0.3.1.

Global options are `--config/-c` (also `TRAFFICDIFF_CONFIG`; default
`./config.yaml`), `--verbose` and `--version`. The database path from config is
resolved from the working directory.

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operational error: unknown or duplicate project, unreadable or unsafe capture file, no captures for a label, unknown signature |
| `2` | Usage error, or missing or invalid config |
| `3` | Active `replay` stopped by a scope / fail-closed safety check (rejected destination, failed redirect check, cross-origin redirect with credentials, runtime pre-send refusal) |
| `4` | Active `replay` stopped by an unexpected transport failure or repeated transport errors |
| `5` | Active `replay` stopped because the target pushed back (429, or 503 with `Retry-After`) |

Completion and reaching `--max-requests` exit `0`, as do dry-runs and plan-time
refusals (for example a mutation without `--allow-mutations`). Precedence is
3 > 4 > 5; the reason is printed to stderr.

## 10. Design trade-offs

- **Redact before storing, normalize at diff time.** Raw secrets never reach disk,
  while noise rules stay easy to change. The cost is that original secret values
  cannot be recovered, by design.
- **One representative capture per endpoint and role.** This keeps the output
  deterministic and cheap, but it can miss differences that appear only in later
  captures.
- **Schema-level array comparison.** This suppresses pagination noise, but
  differences in element values are not reported.
- **Non-array key presence counts as structural (medium).** This is the strongest
  access-boundary signal, at the cost of some noise from optional fields.
- **Over-redaction is preferred.** Sensitive keys match by normalized substring,
  so `client_secret` and `X-Auth-Token` are caught, along with an occasional
  harmless field.
- **Burp's internal DTD is accepted, then stripped.** Real Burp exports carry an
  `ELEMENT`/`ATTLIST` DTD, so rejecting every DTD would reject every export.
  Anything that can expand or resolve (`ENTITY`, `SYSTEM`/`PUBLIC`, `%`) is refused.
- **Identifier hashes are keyed, not anonymous.** The HMAC key sits in the same
  database, so someone holding the file and a guessed value could confirm it; it
  is never reversible and never stored raw.
- **Overlap is plain set intersection.** Identifiers both roles legitimately see
  (a shared tenant ID) match too; the signal points at places to look, nothing more.
- **Concrete IDs are traded for a keyed hash.** Stored URLs and paths hold `{id}`,
  so the original concrete path cannot be read back from the database; only the
  per-project HMAC tells resources apart. IDs inside response bodies are kept, as
  body structure is the diff input.
- **Unpaired GraphQL batch responses get no body.** Guessing which response item
  belongs to which operation would create false structural differences.
- **Same site is a lightweight built-in heuristic, not a full Public Suffix List**
  (offline, dependency-free). The registrable domain is the last two DNS labels, or
  three under a built-in list of common two-label public suffixes (`co.uk`,
  `org.uk`, `ac.uk`, `com.tr`, `org.tr`, `gov.tr`, `edu.tr`, `com.au`, `co.jp`,
  `com.br`, `co.in`, `co.nz`, `co.za`, ...), so `attacker.co.uk` and
  `victim.co.uk` are cross-site. Suffixes outside the list fall back to two labels.
- **Budget overflow drops whole records.** Protected metadata is never cut. The
  number of dropped records is reported instead.

## 11. Testing

- Tests are offline and behaviour-driven with `pytest`. Each module has
  happy-path, edge-case and security-critical tests.
- End-to-end tests scan the SQLite dump, both report formats and the matrix
  output to confirm that no secret survives, across JSON, query, form,
  multipart, base64 and session/CSRF key inputs.
- Fixtures in `tests/fixtures/` are synthetic only: `har_valid.har`,
  `har_base64_valid.har`, `har_missing_content_text.har`,
  `har_corrupted_base64.har`, `scope_target_com.har`, `scope_evil_suffix.har`,
  `json_array_visibility.json`, `json_array_pagination.json`,
  `json_schema_diff.json`, `redaction_leak_check.json`,
  `budget_truncation.json`, `burp_valid.xml` (base64, gzip, chunked, plain,
  out-of-scope and corrupted items), and the rejected `burp_xxe.xml`,
  `burp_billion_laughs.xml`, `burp_external_dtd.xml` and
  `burp_parameter_entity.xml`.
- Signal tests check that no raw email, marker, token or UUID reaches the
  sightings table or any signals output, and that request body values never
  reach SQLite.
- The zero-secret leak suite plants canaries in headers, cookies, URLs, JSON,
  multipart, base64, JWTs, GraphQL batches and Burp XML, runs every command in
  WAL journal mode, and scans the `.db`, `-wal` and `-shm` files, md/json reports,
  CLI output, DEBUG logs, the tracebacks of simulated redaction failures and
  crashes, and the temp directory for zero occurrences.
- Migration tests cover fresh databases, v1 upgrades with and without Phase 2A
  columns, idempotency and rollback on failure.

- v1.0 tests: v0.1-v0.4 outputs (inventory, diff, list, matrix, signals,
  export md/json, replay dry-run, replay-results) are compared byte for byte with
  golden outputs generated by the v0.4.0 release (`tests/fixtures/v04_golden`, see
  `tests/gen_v04_golden.py`); finding ID stability, collisions (10,000 synthetic
  findings per kind) and the v4 -> v5 migration (backfill, data preserved,
  idempotent, rollback); every replay exit code through the CLI; canary leak checks
  over `status`, the Claude briefing (md/json), `show` (text/json), all templates
  and stored notes; and an end-to-end workflow (HAR + Burp import -> mock replay ->
  status -> briefing -> show -> mark-reviewed dry-run and live -> status).
- Replay tests (v0.4) use in-memory fakes for the resolver, the connect function,
  the TLS context and the transport. An autouse fixture makes every DNS lookup and
  socket connect raise in every test, and fails a test that attempted one, so the
  suite proves zero external network traffic.

## 12. Controlled replay (v0.4)

Replay re-sends captured requests as another role. It is a separate package
(`trafficdiff.replay`); the passive core never imports it, and replay feeds the
core only through stored, Phase A-redacted captures.

**Layers.**
1. *Capture reader*: the passive importer (same scope filter), noise filter,
   exact-duplicate removal; raw requests stay in RAM.
2. *Safety and auth swap* (`scrub`, `hostguard`):
   - Headers are rebuilt from an allowlist (`Accept`, `Accept-Language`,
     `X-Requested-With`, `replay.forward_headers`); credential-like names cannot be
     allowlisted. Fixed `User-Agent`, `Accept-Encoding: identity` and
     `replay.extra_headers` are added, then the target role's credentials.
   - Credentials come only from `replay.credentials.<role>` as `env:VAR`
     references, read from the environment only in active mode. Roles in
     `review.unauthenticated_roles` get none; other roles must have some.
   - Secret-looking query, urlencoded-form and JSON keys (redaction rules plus
     `replay.secret_params`, nested objects and arrays included) are replaced by
     the operator value for that key or the request is refused.
   - Bodies: JSON and urlencoded only; multipart, binary, unknown, malformed,
     non-UTF-8, too deep (32) or too large bodies, and bodies on `GET`, are refused.
   - Pre-send gate: refuses a request that still contains any source credential
     value (raw, URL-encoded, URL-decoded, base64), a JWT anywhere, or a
     Bearer/Basic value in the URL or headers, outside the injected credentials.
     Any internal error refuses (`scrub_failed`). Reasons are fixed codes.
   - Methods: `GET` only; `POST`/`PUT`/`PATCH`/`DELETE` need `--allow-mutations`;
     anything else is refused.
3. *Transport*: stdlib `http.client`, one connection per request, `Connection:
   close`. It connects to the pinned IP, verifies the peer address, then TLS with
   `CERT_REQUIRED`, `check_hostname` and SNI = original hostname (TLS 1.2+;
   `--ca-bundle` adds trust, nothing disables it). `Host` is the original hostname.
   No proxy is ever used. A per-request deadline covers connect, TLS, send and
   every read. The response is read in 16 KiB chunks and counted; past
   `--max-response-bytes` reading stops and only status and headers are kept.
   gzip/deflate answers are decoded under the same cap. No retries.
4. *Runner*: `concurrency` workers (1–4, default 1) share a rate limiter (default
   1 req/s); `--max-requests` (default 25, max 1000) caps every send including
   redirect hops. The run stops on 429, 503 with `Retry-After`, three transport
   errors in a row, an unknown transport failure, a rejected destination or a
   failed redirect check; unsent requests are recorded as `not_sent_run_stopped`.
   Redirects are followed only with `--follow-redirects N` (max 5): each hop is
   re-checked (allowlist, port, scheme, method gate, DNS + IP), 303 (and 301/302
   after a non-GET) becomes `GET` without body, and a cross-origin hop drops the
   injected headers (a cross-origin hop carrying a credential body stops the run).
5. *Persistence*: known secret values (injected and source, with their parts and
   encodings) are replaced by `[REDACTED]`, then Phase A runs, then a final check
   looks for any known secret form; on failure only the outcome row is stored
   (`redaction_failed`). Replayed captures are stored with `origin = 'replay'`,
   no endpoint row (inventory unchanged) and no identifier sightings.

**Destination policy.** Hostnames are case-folded, IDNA-encoded and stripped of
one trailing dot; `userinfo@`, backslashes, percent-escapes, whitespace, control
characters and non-canonical numeric hosts are refused. `replay.allowed_hosts`
entries match exactly or, as `*.base`, subdomains only. The host is resolved once
per request (literal IPs are not resolved); every answer must be public unicast
(`ipaddress.is_global` plus an explicit block list covering loopback, RFC 1918,
link-local, CGNAT, ULA, documentation, benchmarking, multicast, reserved and
IPv4-mapped/NAT64/6to4/Teredo embeddings), or inside `replay.allow_private_networks`
(CIDR, at least /8 or /32; never unspecified, multicast or broadcast). Otherwise
the run stops. The first validated address is pinned and used for the socket.

**Baseline linkage.** Each result row holds an HMAC source fingerprint (method,
Phase A-redacted URL, digest of the redacted body), the same `endpoint_identity`,
`operation_identity` and `concrete_resource_hash` that import computes (so it
links to the stored capture of the source role, `baseline_capture_id`), the target
`auth_context`, the outcome, the replay status, the source capture's status and
the comparison (`same_status_review`, `access_diverged`, `status_diverged`), a
JSON key-structure comparison (`same`, `diverged`, `-`), the neutral response
observation and a Review Priority (unauth 2xx JSON resource `R0`; other role 2xx
JSON with the baseline's structure `R1`, with a different structure `R2`;
everything else `R3`).

**Response observations** (heuristic, neutral): `login_page` (redirect to a
login/SSO route, or HTML with a password form), `soft_404` (2xx HTML/text that
reads "not found"), `spa_fallback` (2xx HTML app shell, or HTML where the baseline
was JSON), `json_resource_response` (2xx non-empty JSON), `generic_error_page`
(5xx or an HTML error title), `other`.

**Dry-run.** Default. Prints the masked eligibility report (method, host, path
template, query key names, header count, credential names, refusal reason).
It performs no DNS lookup, opens no socket, reads no credential value from the
environment and writes nothing to the database.

**Known limitations.**
- One request per source exchange; observations are heuristics and can mislabel
  (a JSON error body with content reads as `json_resource_response`).
- Requests whose secret parameters have no operator value, or that reuse a source
  credential value elsewhere, are refused rather than adapted.
- HTTP/1.1 only; no HTTP/2, WebSocket or streaming request bodies.
- A request that hits its deadline after sending may still have been processed.
- The target's own behaviour (caches, side effects of `GET`) is out of scope;
  replay only targets what the operator lists.
- IDNA uses Python's built-in IDNA 2003 codec.
- Replay rows add no identifier sightings, so `signals` remains capture-only.

## 13. Analyst workflow (v1.0)

Three layers with strictly separated purpose and size. All read redacted storage
only and add a final JWT / email guard; none is a vulnerability verdict.

**Layer 1, `status`.** Roles with capture counts, total requests, unique
endpoints, findings by Review Priority (total / unreviewed), reviewed vs
unreviewed, and up to 10 unreviewed R0/R1 finding IDs. Replay data appears as one
"N runs stored (hidden)" line unless `--include-replay`, which adds run count,
sent count, replay findings and the last run's summary. Never a body, evidence
block or raw capture field. `--json` is a single compact line.

**Layer 2, `export --profile claude`.** Findings sorted R0 -> R3, then structural
first, then occurrence count, then `finding_id`; filtered by `--priority` and
`--unreviewed-only`; capped by `--limit` (default 20). Each record: `finding_id`,
priority, kind, method, endpoint, tags, roles, statuses, classification /
confidence, signal types, up to 5 ID-scrubbed diff paths (+ count), occurrences,
review state, note (first 120 chars), resource linkage counts and a `curl`
template. A truncation footer gives the remaining count per priority and how to
expand. Output goes to stdout unless `-o`. JSON schema `trafficdiff.claude-briefing/v1`.

**Layer 3, `show <finding_id>`.** One finding: differences (diff summary with
ID-scrubbed paths, or replay comparisons and observation), baseline vs compared
structure with every value replaced by its JSON type (bounded: depth 6, 30 keys per
object, 250 nodes), passive observations for the endpoint's captures (plus the
replayed response), concrete-resource-hash linkage per role (12-char keyed
prefixes, shared count), review note, `curl` and raw HTTP templates, limitations.
Accepts a full `df_`/`rp_` ID or a bare 16-hex signature.

**Endpoint tags.** Whole-word keyword rules over path words (split on separators
and camelCase, adjacent words joined, ID placeholders and host ignored) and the
GraphQL operation: `auth`, `admin`, `billing`, `export`, `upload`, `graphql`,
`user_profile`. Computed at read time; nothing is stored.

**Verification templates.** Display-only; built from an allowlist, never by
copying stored values. URL = stored scheme + host (+ port; userinfo dropped), path
template with ID segments as `<RESOURCE_ID>` and other value-like segments as
`<VALUE>`, every query value `<VALUE>`. Credential headers the role sent (or, for
replay findings, the headers `replay.credentials` injects) become
`<ROLE_<LABEL>_COOKIE|AUTH|API_KEY|...>`; unauthenticated roles get none. Bodies
come from stored request key paths with `<VALUE>` leaves (ID-like keys `<KEY>`;
GraphQL keeps only the operation name). A fail-closed check (redactor text pass,
JWT, email, UUID, long hex, 6+ digit runs, caller-supplied forbidden strings)
replaces a failing template with "template unavailable".

**Bulk triage, `mark-reviewed`.** IDs and filters (`--endpoint` exact or glob over
`host/path`, `/path` or `METHOD host/path`; `--priority`; `--signal-type` over diff
kinds, classifications, replay observations and comparisons) combine with AND; at
least one is required. Unknown IDs fail the command before any write. The plan
lists newly reviewed, note-updated and unchanged IDs; `--dry-run` prints it and
writes nothing; a live run applies it in one transaction. Notes go through the
Phase A free-text redaction, a loose `key: value` pass, high-entropy / UUID /
long-hex sweeps, control-character stripping and a 500-character cap.
