# TrafficDiff — Design Document

## 1. Purpose

TrafficDiff is a local, strictly passive Python CLI for access-boundary review.
It takes HAR captures recorded by two accounts (Role A and Role B) against the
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
- Input formats other than HAR (for example Burp XML).
- A web dashboard or any hosted component.

## 2. Architecture

A `src/` layout package on Python 3.12+, using `typer` (CLI), `pydantic` v2 and
`PyYAML` (config), and stdlib `sqlite3` (storage). Modules have one job each and
depend only on modules earlier in this list:

| # | Module | Responsibility |
|---|---|---|
| 1 | `config` | YAML schema and validation; anchored host allowlist matcher |
| 2 | `importer` | Pure HAR parser and scope filter; it never redacts |
| 3 | `storage` | SQLite schema, migrations, typed repository layer |
| 4 | `inventory` | Path templating and endpoint grouping |
| 5 | `redactor` | Phase A: security-critical redaction |
| 6 | `normalizer` | Phase B: noise reduction and canonical form |
| 7 | `differ` | Role A vs Role B structural diff and classification |
| 8 | `dedup` | Deterministic signatures, evidence and occurrence counting |
| 9 | `exporter` | Budgeted Markdown and JSON reports |
| 10 | `cli` | Command surface; the only module that wires the others together |

Core logic has no CLI dependency, so other front ends (a read-only query tool,
HAR producers, a ranker) can reuse it unchanged.

## 3. Pipeline

```
import:  HAR ─▶ importer (scope filter) ─▶ redactor (Phase A) ─▶ storage + inventory
diff:    storage ─▶ normalizer (Phase B) ─▶ differ ─▶ dedup ─▶ storage (anomalies)
export:  storage ─▶ exporter ─▶ report file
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

### 3.3 Endpoint inventory
Endpoints are grouped by method, host, path template, sorted query keys and
content type. Numeric, UUID and hex (16 or more characters) path segments
collapse to `{id}`, so `/api/users/42` becomes `/api/users/{id}`.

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
| `sensitive_json_keys_pii` | Values under keys matching `password`, `secret`, `token`, `api_key`, `refresh_token`, `session` or `access_token` become `[REDACTED]`. This applies in JSON at any depth, in query strings and in `key=value` text. Emails become `[EMAIL]` and phone numbers become `[PHONE]`, including percent-encoded ones. |
| `jwt` | Three-part base64url tokens whose header segment starts with `eyJ` become `[JWT]` |

Only leaf values are replaced. Keys, nesting, array lengths and nulls are kept,
so redacted payloads can still be diffed.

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

**Classification and confidence**

| Change | Classification | Confidence |
|---|---|---|
| Array rules (a), (b), (c) | structural_anomaly | high |
| Non-array key present in one role only; type mismatch | structural_anomaly | medium |
| Status code, header presence, value change, body format, endpoint seen by one role only | informational_observation | low |

A status code difference never makes a finding a `structural_anomaly` on its own.
Diff summaries list paths and types, never values.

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

| Table | Key columns |
|---|---|
| `projects` | `name UNIQUE`, `config_path`, `created_at` |
| `endpoints` | `project_id`, `method`, `host`, `path_template`, `query_keys`, `content_type`, `hit_count`; unique on all six |
| `captures` | `project_id`, `endpoint_id`, `role_label`, `source_file`, request and response fields (Phase A redacted) |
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

## 9. CLI

```text
trafficdiff init <project_name>
trafficdiff import har <file.har> --project <name> --label <role_label>
trafficdiff inventory --project <name>
trafficdiff diff --project <name> --a <label_a> --b <label_b> [--endpoint <template>]
trafficdiff export --project <name> --format md|json --budget 8000 [--include-reviewed] [-o <file>]
trafficdiff mark-reviewed <signature_id> --project <name>
trafficdiff list --project <name> [--unreviewed]
```

Global options are `--config/-c` (also `TRAFFICDIFF_CONFIG`; default
`./config.yaml`), `--verbose` and `--version`. The database path from config is
resolved from the working directory.

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operational error: unknown or duplicate project, unreadable HAR, no captures for a label, unknown signature |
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
- **Budget overflow drops whole records.** Protected metadata is never cut. The
  number of dropped records is reported instead.

## 11. Testing

- Tests are offline and behaviour-driven with `pytest`. Each module has
  happy-path, edge-case and security-critical tests.
- An end-to-end test scans the SQLite dump and both report formats to confirm
  that no secret survives.
- Fixtures in `tests/fixtures/` are synthetic only: `har_valid.har`,
  `har_base64_valid.har`, `har_missing_content_text.har`,
  `har_corrupted_base64.har`, `scope_target_com.har`, `scope_evil_suffix.har`,
  `json_array_visibility.json`, `json_array_pagination.json`,
  `json_schema_diff.json`, `redaction_leak_check.json` and
  `budget_truncation.json`.
