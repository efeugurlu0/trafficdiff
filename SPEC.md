# TrafficDiff CLI — Milestone 1 Engineering Specification

You are building **TrafficDiff CLI**, a local-first, strictly passive HTTP traffic analyzer and JSON structural diffing tool in Python 3.12+.

CRITICAL EXECUTION RULE: Do NOT write any code or create any files yet. Read this entire specification, then execute **Step 1 ONLY** (architecture blueprint). STOP immediately after Step 1 and wait for my explicit approval. Violating this rule (writing files early) is a failure.

---

## 0. WORKSPACE ISOLATION & CONTEXT HYGIENE RULES

To prevent token waste and instruction conflicts from any previously installed repositories, global prompts, skills, or MCP servers:

- **Single-Directory Boundary:** Operate strictly inside the current working directory (`./`). Do NOT read, scan, import, reference, or modify any external repositories, parent folders, or unrelated files on disk.
- **Never Delete External Data:** Do NOT delete, move, or alter any external repositories or global configuration files outside this project directory.
- **Override Conflicting Instructions:** Ignore any unrelated global security/scanning workflows, external repo playbooks, or non-essential MCP tool definitions during development. Treat this `SPEC.md` and this repository's local `CLAUDE.md` as the sole source of truth.
- **No Unnecessary Context Loading:** Do not inspect unrelated files or call external MCP tools while building TrafficDiff CLI.

---

## 1. PROJECT GOAL

Eliminate unnecessary LLM token consumption during API and access-boundary review by moving deterministic HTTP parsing, response normalization, JSON structural comparison, deduplication, and secret redaction into a fast local CLI tool.

The tool does **NOT** call any LLM API. It processes locally captured standard **HAR (`.har`)** files (e.g., from browser DevTools or Playwright `record_har` exports) and writes compact, redacted, token-budgeted JSON/Markdown anomaly summaries to disk for on-demand inspection in Claude Code.

---

## 2. STRICT MILESTONE 1 SCOPE

### In Scope
- CLI-only, 100% offline/passive Python 3.12+ package (`src/trafficdiff/` layout, `pyproject.toml`, full type hints).
- Stack: `typer` (CLI), `pydantic` v2 + `PyYAML` (config & schemas), stdlib `sqlite3` (clean repository layer, no heavy ORM), `pytest` (offline behavior-driven tests).
- Strict host allowlist filtering, HAR (`.har`) import, SQLite storage, normalized endpoint inventory, collision-safe redaction, deterministic normalization, Role A vs. Role B passive structural JSON diffing, deduplication with review state, and budget-safe export.

### Explicitly Out of Scope (DO NOT BUILD)
- NO Burp Suite XML parser (HAR-only input for Milestone 1).
- NO active HTTP client, live request replay, async network scanning, fuzzing, or automated probing.
- NO Playwright crawler or browser automation yet (reserved for Phase 2).
- NO exploit/payload generation, evasion logic, or active vulnerability scanning.
- NO Web Dashboard, frontend, or Anthropic API SDK integration. Keep core logic cleanly decoupled from CLI so Phase 2 modules (read-only local query wrapper, HAR producers, ranker) can plug in without refactoring Milestone 1.

---

## 3. CORE ENGINEERING SPECIFICATIONS

### 3.1 Scope & Domain Allowlist (`config.yaml`)
Enforce strict host allowlisting during import; immediately drop out-of-scope entries.

```yaml
scope:
  allowed_hosts:
    - "target.com"          # Exact host match ONLY
    - "*.target.com"        # Subdomains ONLY (must NOT match apex target.com)
  allow_port_variation: true
  # Suffix attacks (target.com.evil.com, eviltarget.com) are rejected naturally by anchored regexes
```

Rules:
- Parse hostnames strictly (lowercase, strip port only when `allow_port_variation: true`, validate full label boundaries). NEVER use loose substring matching.
- For `*.target.com`, match strictly `^([a-z0-9-]+\.)+target\.com$` and NEVER match `target.com`, `target.com.evil.com`, or `eviltarget.com`.
- Do NOT implement a separate `deny_suffix_attacks` boolean or code branch. Suffix-attack rejection MUST be a natural consequence of the anchored hostname matching above.

### 3.2 HTTP Traffic Importer (HAR Only)
- **HAR (`.har`):** Parse `log.entries[].request` and `log.entries[].response`.
- Handle missing `content.text`, empty bodies, and `content.encoding == "base64"` vs. plain text cleanly.
- If an entry has corrupted/invalid base64, log a warning and skip that entry without crashing the import.
- Preserve HTTP method, URL, status code, headers, response MIME type, and decoded body text cleanly in the parsed capture model.
- Test exclusively with synthetic fixture files under `tests/fixtures/` (no real captures).

### 3.3 Endpoint Inventory
Group normalized requests by: HTTP method, host, parameterized path template (e.g., `/api/users/{id}` collapsing numeric IDs, UUIDs, hex IDs), sorted query parameter keys, and response content-type.

### 3.4 Collision-Safe Redaction & Normalization Pipeline
Define `redaction.placeholder_order` explicitly in `config.yaml` split into `phase_a_redactor` (steps 1–4) and `phase_b_normalizer` (steps 5–9) so config structure matches module boundaries (#5 -> #6) and prevents regex collisions (especially JWT vs. HEX_ID):

```yaml
redaction:
  placeholder_order:
    # Phase A (steps 1-4) — security-critical, runs before diff
    phase_a_redactor:
      - sensitive_headers
      - set_cookie
      - sensitive_json_keys_pii
      - jwt
    # Phase B (steps 5-9) — noise reduction, runs on redacted payloads
    phase_b_normalizer:
      - volatile_headers
      - uuid
      - iso_timestamp
      - unix_timestamp
      - hex_id
```

**Phase A — `redactor` (steps 1–4, runs BEFORE diff/export):**
1. `sensitive_headers`: Replace values of `Authorization`, `Cookie`, `X-API-Key`, `Proxy-Authorization` with `[REDACTED]`.
2. `set_cookie`: Do NOT delete the `Set-Cookie` header; replace its value with `[COOKIE]` so cookie presence/absence remains visible as evidence.
3. `sensitive_json_keys_pii`: Redact values of JSON keys matching `password`, `secret`, `token`, `api_key`, `refresh_token`, `session`, `access_token`, plus email and phone patterns.
4. `jwt`: 3-part base64url pattern `[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` -> `[JWT]`.

**Phase B — `normalizer` (steps 5–9, runs on redacted payloads):**
5. `volatile_headers`: Strip `Date`, `ETag`, `Age`, `Expires`, `X-Request-Id`, `X-Correlation-Id`, `CF-Ray`, `Server-Timing`.
6. `uuid`: Standard UUID v1–v5 -> `[UUID]`.
7. `iso_timestamp`: ISO-8601 timestamp -> `[ISO_TIMESTAMP]`.
8. `unix_timestamp`: 10-digit or 13-digit numeric boundaries -> `[UNIX_TS]`.
9. `hex_id`: Minimum 16 hex characters `\b[a-fA-F0-9]{16,}\b` -> `[HEX_ID]`.

### 3.5 Passive Structural JSON Diffing (Account A vs. Account B)
Compare matching normalized endpoints across two labeled local capture sets (`--a` vs. `--b`).
- Never flag an anomaly based solely on HTTP status codes.
- **Array Rules (anti-pagination noise):** Array length difference alone is NOT an anomaly. Classify as `structural_anomaly` ONLY when:
  - `(a)` A key exists as an array in one role and is completely absent in the other.
  - `(b)` Array element key/type schema differs between roles (e.g., Role A has `{id, name, email}`, Role B has `{id}`).
  - `(c)` One role returns `[]` while the other returns a populated non-empty array.

### 3.6 Deduplication & Persistent Review State (SQLite)
- Deterministic signature:
  `signature_id = sha256(f"{method}:{endpoint_template}:{','.join(sorted(diff_paths))}:{','.join(sorted(anomaly_types))}").hexdigest()[:16]`
- In SQLite: `signature_id TEXT NOT NULL` and composite `UNIQUE(project_id, signature_id)` (NOT a bare global `UNIQUE` — different projects must be able to share the same signature).
- On duplicate `signature_id` within the same project: increment `occurrence_count`, update `last_seen_at` via upsert. Do NOT insert a new row.
- Store `reviewed INTEGER NOT NULL DEFAULT 0` and `reviewed_at TEXT`. Reviewed items are skipped by default in exports and `--unreviewed` listings.

### 3.7 Classification, Evidence & Priority-Based Budget Truncation
- Every exported record is classified strictly as `informational_observation` or `structural_anomaly`. NEVER `"confirmed vulnerability"`.
- Required fields: `signature_id`, `endpoint`, `classification`, `confidence` (`low`|`medium`|`high`), `occurrence_count`, `diff_summary`, `redacted_evidence`, `limitations`.
- **Valid JSON Always (no mid-string slicing):** When an item exceeds per-item budget (default 1,500 chars) or total report exceeds `--budget`:
  1. Truncate `redacted_evidence` cleanly, append `... [truncated N chars]`.
  2. Then truncate `diff_summary`.
  3. Then truncate `limitations`.
  4. NEVER truncate `signature_id`, `endpoint`, `classification`, `confidence`, or `occurrence_count`.

---

## 4. REQUIRED CLI COMMAND SURFACE

```text
trafficdiff init <project_name>
trafficdiff import har <file.har> --project <name> --label <role_label>
trafficdiff inventory --project <name>
trafficdiff diff --project <name> --a <label_a> --b <label_b> [--endpoint <template>]
trafficdiff export --project <name> --format md|json --budget 8000 [--include-reviewed]
trafficdiff mark-reviewed <signature_id> --project <name>
trafficdiff list --project <name> --unreviewed
```

---

## 5. STRICT MODULE IMPLEMENTATION ORDER

Build modules strictly in this dependency order (do NOT reorder):
1. `config` — YAML schema, Pydantic validation, strict host allowlist matcher
2. `importer` — HAR (`.har`) parser with synthetic fixtures (plain text, base64, missing content, corrupted base64)
3. `storage` — SQLite DDL, init/migrations, repository layer
4. `inventory` — path parameterization & endpoint grouping
5. `redactor` — ordered secret/PII/JWT redaction + `Set-Cookie` `[COOKIE]` preservation (Phase A: steps 1–4)
6. `normalizer` — volatile header stripping & ordered placeholder normalization (Phase B: steps 5–9)
7. `differ` — Role A vs. Role B structural JSON diff + array rules
8. `dedup` — deterministic `signature_id` hashing & upsert logic
9. `exporter` — priority-based budget truncation + MD/JSON writers
10. `cli` — `typer` CLI wiring all modules

---

## 6. REQUIRED SYNTHETIC FIXTURES (`tests/fixtures/`)

You MUST include these 11 fixtures by name in your Step 1 blueprint:
- `har_valid.har` — happy path (plain text JSON response)
- `har_base64_valid.har` — valid `content.encoding == "base64"` response decoding
- `har_missing_content_text.har` — missing `content.text` / empty body
- `har_corrupted_base64.har` — invalid base64 must log warning and skip entry, not crash
- `scope_target_com.har` — allowed hosts happy path (exact host, subdomain, port variation)
- `scope_evil_suffix.har` — `target.com.evil.com` + `eviltarget.com` must be rejected
- `json_array_visibility.json` — A: `[]`, B: 50 items (must flag `structural_anomaly`)
- `json_array_pagination.json` — A: 10 items, B: 25 items with identical schema (must NOT flag `structural_anomaly`)
- `json_schema_diff.json` — A: `{id, name, email}`, B: `{id}`
- `redaction_leak_check.json` — JWT + cookie + email + hex ID in same payload
- `budget_truncation.json` — evidence greater than 1,500 chars, must truncate cleanly with valid JSON

---

## 7. TESTING, GIT & TOKEN-DISCIPLINE RULES

- **Behavior-driven tests (NOT 100% line coverage).** Each module ships with offline `pytest` tests covering:
  - Happy path
  - At least 1 edge case (corrupted base64, missing `content.text`, empty arrays, pagination length differences)
  - At least 1 security-critical case (`target.com.evil.com` & `eviltarget.com` rejection, JWT/cookie redaction leak, truncation keeping valid JSON + required metadata)
- **Git commit gate:** After finishing a module and verifying `pytest` passes cleanly:
  `git add -A && git commit -m "feat(<module>): <concise summary>"`
  Never commit with failing tests.
- **Token discipline:**
  - Keep output compact; avoid verbose prose or redundant recaps.
  - Only read or create the specific fixture files required for the current module.
  - At the start of each Step 2 turn, run `git log --oneline -n 5` to identify the last completed module instead of scanning unrelated source files.

---

## 8. EXECUTION WORKFLOW

### Step 1 — Architecture & Blueprint Only (EXECUTE NOW, THEN STOP)
Present ONLY the design blueprint:
1. Exact directory structure (`src/trafficdiff/...`, `tests/fixtures/...`, `CLAUDE.md`, `pyproject.toml`, keeping existing `SPEC.md` untouched)
2. Complete `config.yaml` example (explicitly showing `scope.allowed_hosts` and `redaction.placeholder_order` split into `phase_a_redactor` (steps 1–4) and `phase_b_normalizer` (steps 5–9) with the Phase A/B comments)
3. Complete SQLite DDL schema — MUST include:
   - `projects`, `captures`, `endpoints`, `anomalies` tables
   - `anomalies.signature_id TEXT NOT NULL`
   - `UNIQUE(project_id, signature_id)` composite constraint
   - `occurrence_count INTEGER NOT NULL DEFAULT 1`
   - `reviewed INTEGER NOT NULL DEFAULT 0`
   - `reviewed_at TEXT`
4. Draft of a concise (~20–25 lines) `CLAUDE.md` capturing: workspace isolation (ignore external repos/skills/MCPs, never delete external files), test command, passive-only HAR rule, 10-module order (`redactor` #5 -> `normalizer` #6), commit gate, `git log --oneline -n 5` check, and "only read fixtures needed for the active module".
5. Confirmation of the 10-module build order and all 11 synthetic fixture filenames.

STOP immediately after Step 1. Wait for my explicit approval before creating any files or running commands.

### Step 2 — Incremental Build (AFTER APPROVAL ONLY)
Once I approve Step 1:
- First scaffold `pyproject.toml`, `CLAUDE.md`, and empty package/test layout (do NOT overwrite `SPEC.md`), then commit `chore: project scaffold`.
- Then implement ONE module per turn in the exact 1-to-10 order:
  1. State single responsibility and inputs/outputs (max 4 bullets).
  2. Implement the module cleanly with type hints.
  3. Write offline behavior-driven tests in `tests/`.
  4. Run `pytest` and verify all tests pass.
  5. Commit with `git add -A && git commit -m "feat(<module>): ..."`.
  6. STOP and wait for my go-ahead before starting the next module.