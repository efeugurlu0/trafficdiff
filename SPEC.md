# TrafficDiff — Design Document

## 1. Purpose

TrafficDiff is a local, strictly passive Python CLI for access-boundary review.
It takes HAR captures or Burp Suite XML exports recorded by two accounts (Role A and Role B) against the
same application, removes secrets and volatile noise, and reports where the
**structure** of their JSON responses differs. The output is a compact,
redacted, size-budgeted Markdown or JSON report.

It makes no network requests, replays nothing and calls no LLM or external API.

### Goals
- Deterministic: the same inputs always yield the same findings and report bytes.
- Safe by default: secrets are redacted before anything touches disk.
- Low noise: pagination, timestamps, IDs and per-request headers do not create findings.
- Honest output: findings are observations, never "confirmed vulnerabilities".

### Non-goals
- Active testing of any kind: HTTP clients, replay, fuzzing, crawling or payloads.
- Input formats other than HAR and Burp Suite "Save items" XML.
- A web dashboard or any hosted component.

## 2. Architecture

A `src/` layout package on Python 3.12+, using `typer` (CLI), `pydantic` v2 and
`PyYAML` (config), and stdlib `sqlite3` (storage). Modules have one job each and
depend only on modules earlier in this list:

| # | Module | Responsibility |
|---|---|---|
| 1 | `config` | YAML schema and validation; anchored host allowlist matcher |
| 2 | `importer` | Pure HAR and Burp XML parsers, format detection and scope filter; it never redacts |
| 3 | `storage` | SQLite schema, migrations, typed repository layer |
| 4 | `inventory` | Path templating, GraphQL operation keys and endpoint grouping |
| 5 | `redactor` | Phase A: security-critical redaction |
| 6 | `normalizer` | Phase B: noise reduction and canonical form |
| 7 | `differ` | Role A vs Role B structural diff and classification |
| 8 | `matrix` | Authorization Boundary Matrix: per-endpoint status observations |
| 8b | `signals` | Passive review signals: identifier overlap, mass-assignment surface |
| 9 | `dedup` | Deterministic signatures, evidence and occurrence counting |
| 10 | `exporter` | Budgeted Markdown and JSON reports (with compact matrix and signals sections) |
| 11 | `cli` | Command surface; the only module that wires the others together |

Core logic has no CLI dependency, so other front ends (a read-only query tool,
HAR producers, a ranker) can reuse it unchanged.

## 3. Pipeline

```
import:  HAR / Burp XML ─▶ importer (scope filter) ─▶ identifier hashes (in memory)
         ─▶ redactor (Phase A) ─▶ GraphQL op + request key paths ─▶ storage + inventory
diff:    storage ─▶ normalizer (Phase B) ─▶ differ ─▶ dedup ─▶ storage (anomalies)
matrix:  storage ─▶ normalizer (Phase B) ─▶ matrix ─▶ stdout or file
signals: storage ─▶ normalizer (Phase B) ─▶ signals ─▶ stdout or file
export:  storage ─▶ exporter (+ matrix, + signals) ─▶ report file
```

Phase A runs **before** persistence, so the database holds only redacted captures.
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

## 7. Data model (SQLite)

The schema version is tracked with `PRAGMA user_version = 1`, and foreign keys are on.
Additive extensions (new columns with defaults, new tables) are applied
idempotently on every connect, so existing v1 databases keep working.

| Table | Key columns |
|---|---|
| `projects` | `name UNIQUE`, `config_path`, `created_at` |
| `endpoints` | `project_id`, `method`, `host`, `path_template`, `query_keys`, `content_type`, `hit_count`; unique on all six |
| `captures` | `project_id`, `endpoint_id`, `role_label`, `source_file`, request and response fields (Phase A redacted), `graphql_operation`, `request_key_paths` (JSON list; never request body values) |
| `identifier_sightings` | `capture_id`, `kind` (`marker`/`email`/`uuid`/`token`), `id_hash`, `json_path`; never raw values |
| `project_keys` | `project_id`, random `hmac_key` for identifier hashing |
| `anomalies` | `signature_id TEXT NOT NULL`, `classification` and `confidence` (CHECK-constrained), `anomaly_types`, `diff_paths`, `diff_summary`, `redacted_evidence`, `limitations`, `occurrence_count INTEGER NOT NULL DEFAULT 1`, `first_seen_at`, `last_seen_at`, `reviewed INTEGER NOT NULL DEFAULT 0`, `reviewed_at TEXT`; `UNIQUE(project_id, signature_id)` |

The uniqueness constraint is composite rather than global, so two projects can
hold the same signature.

## 8. Export

Each record has exactly these fields: `signature_id`, `endpoint`,
`classification` (`informational_observation` or `structural_anomaly`),
`confidence` (`low`, `medium` or `high`), `occurrence_count`, `diff_summary`,
`redacted_evidence` and `limitations`.

**Budgets.** The per-item budget defaults to 1,500 characters of the record's
JSON, and the total budget (`--budget`, default 8,000) counts characters of the
final file. When a budget is exceeded:
1. `redacted_evidence` is truncated, then `diff_summary`, then `limitations`.
   Each cut ends with `... [truncated N chars]`, where N is measured against the
   original text.
2. `signature_id`, `endpoint`, `classification`, `confidence` and
   `occurrence_count` are never truncated.
3. If the report is still too large, whole lowest-priority records are omitted
   and counted in `omitted`.

**Ordering and output.**
- Records are ordered structural first, then by confidence, then by occurrence count.
- Reviewed records are excluded unless `--include-reviewed` is given.
- Reports contain no timestamps. JSON is generated from objects, so it always parses.

**Boundary matrix section.** By default the export appends the matrix (Markdown
table, or `boundary_matrix` in JSON) for `--a/--b`, or for the single role pair
recorded by `diff`. It may use at most 25% of the total budget, so findings keep
the rest; rows that do not fit are dropped lowest priority first
(`role_b_only`, `role_a_only`, `status_diverged`, `same_status_review`,
`access_diverged`) and counted in the section's `omitted`. `--no-matrix` turns it off.

**Review signals section.** Also by default (`review_signals` in JSON), for the
same role pair, capped at 15% of the total budget, so matrix plus signals never
take more than 40%. Overlaps are kept first, then mass-assignment candidates not
yet seen in a write body; the rest are counted in `omitted`. An empty signal
set adds nothing. `--no-signals` turns it off.

## 9. CLI

```text
trafficdiff init <project_name>
trafficdiff import <file.har|file.xml>... --project <name> --label <role_label> [--format auto|har|burp-xml]
trafficdiff import har <file.har> --project <name> --label <role_label>      (legacy form)
trafficdiff inventory --project <name>
trafficdiff diff --project <name> --a <label_a> --b <label_b> [--endpoint <template>]
trafficdiff matrix --project <name> --a <label_a> --b <label_b> [--format md|json] [-o <file>]
trafficdiff signals --project <name> --a <label_a> --b <label_b> [--format md|json] [-o <file>]
trafficdiff export --project <name> --format md|json --budget 8000 [--include-reviewed]
                   [--matrix|--no-matrix] [--signals|--no-signals] [--a <label_a> --b <label_b>] [-o <file>]
trafficdiff mark-reviewed <signature_id> --project <name>
trafficdiff list --project <name> [--unreviewed]
```

Global options are `--config/-c` (also `TRAFFICDIFF_CONFIG`; default
`./config.yaml`), `--verbose` and `--version`. The database path from config is
resolved from the working directory.

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operational error: unknown or duplicate project, unreadable or unsafe capture file, no captures for a label, unknown signature |
| `2` | Usage error, or missing or invalid config |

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
