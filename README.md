# TrafficDiff

A local CLI that turns browser HAR captures or Burp Suite XML exports from several
accounts (Role A vs Role B, or any number of auth contexts such as `admin`, `member`,
`guest`, `unauth`) into a compact, redacted list of structural differences — showing
researchers which authorization boundaries to inspect. The analysis engine is passive:
it never calls any LLM/API, and no command sends a request except the opt-in
`replay --allow-active` (v0.4), which is gated, rate-limited and meant only for
explicitly authorized, in-scope programs, and the opt-in browser `capture` (v1.1).
It never emits vulnerability verdicts.

v1.0 adds an analyst workflow built for minimal tokens and reproducible evidence:
`status` (Layer 1 dashboard), `export --profile claude` (Layer 2 briefing) and
`show <finding_id>` (Layer 3 evidence), stable evidence-based finding IDs,
lightweight endpoint tags, display-only verification templates and safe bulk
triage with `mark-reviewed`.

v1.1 adds `trafficdiff capture` (optional extra `trafficdiff[browser]`): you log in by
hand, then deterministic Playwright code explores in-scope pages behind a
network-level scope guard, records a clean HAR per role, imports it and deletes the
temporary files.

v1.2 adds two tightly scoped capabilities. `capture --click-buttons` (opt-in) clicks
safe UI controls (non-submit buttons, tabs, menu items, disclosure toggles) so SPAs
reveal hidden panels and API calls, with the scope guard still blocking every mutation.
A **passive signal engine** reads already captured traffic (zero extra requests, no
payloads) and adds `ps_` findings for SSRF / open redirect, reflection / weak CSP,
CORS / session cookie / JWT and data exposure / mass assignment candidates to the
same `status` → `export --profile claude` → `show` → `mark-reviewed` workflow, with
`--category` and `--min-confidence` filters. They are candidates for manual review,
never verdicts.

v1.3 closes the loop from capture to a submission draft, still with zero extra requests:
a **passive JS bundle miner** reads same-origin scripts in memory (during `import` and
`capture`, before redaction, never added to the HAR) and keeps only value-free facts:
API paths the UI never called, secret *pattern IDs*, unseen GraphQL operations and
feature-flag names. An **attack-surface radar** maps high-value sinks (file upload /
import / export, XML / SOAP / SVG parsers, OAuth / SAML flows, GraphQL introspection and
mutations, PDF / screenshot / webhook renderers). `trafficdiff report <finding_id>`
writes a redacted, `[DRAFT]` bug-bounty report (Markdown or JSON) for any finding.

**Runbook:** the end-to-end workflow (setup, capture, analysis, controlled replay
and manual verification, security invariants) is in [docs/WORKFLOW.md](docs/WORKFLOW.md).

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
  claims a "confirmed vulnerability",
- optionally replays captured requests as another role (v0.4, dry-run by default)
  with outbound secret scrubbing, a host/IP allowlist pinned against DNS rebinding,
  rate/count/size/time limits, and neutral response observations linked to the
  captured baseline.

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
| `storage` | SQLite schema (`PRAGMA user_version` 7, transactional, idempotent v1 → ... → v7 migrations), repository layer |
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
| `passive/*` | v1.2 passive engine (`facts`, `engine`, `rules`); v1.3 `js_miner` (in-memory script facts), `js_leads`, `surface` (attack-surface facts + sink detectors) |
| `report` / `report_text` | v1.3 redacted `[DRAFT]` bug-bounty report per finding (Markdown / JSON), fail-closed safety check |
| `replay/*` | v0.4 controlled replay: `reader`, `hostguard`, `scrub`, `transport`, `runner`, `outcome`, `persist` (decoupled from the passive core) |
| `cli` | `typer` commands wiring it all together |

Every step is deterministic: same input, same output.

## Install

Python 3.12+.

```bash
pip install -e .            # or: pip install -e ".[dev]" to run the tests
pytest -q

# optional, only for `trafficdiff capture` (v1.1):
pip install -e ".[browser]"
python -m playwright install chromium
```

Without the extra everything else works as before; `capture` exits with code 2 and
prints the two install commands.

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

### Controlled replay (v0.4)

Replay sends captured requests again **as another role** to see how the target
answers. Use it only on programs where you are explicitly authorized to test, and
only against in-scope hosts. `GET` requests can change state too.

```yaml
replay:
  allowed_hosts: ["api.target.com"]        # exact hosts; "*.target.com" = subdomains only (never the apex)
  allow_private_networks: []               # e.g. ["10.20.0.0/24"] for a designated lab only
  credentials:                             # env:VAR references only; literal secrets are rejected
    member:
      headers: {Authorization: "env:TD_MEMBER_AUTH", Cookie: "env:TD_MEMBER_COOKIE"}
      query: {access_token: "env:TD_MEMBER_QTOKEN"}   # replaces this parameter where the capture has it
      body: {csrf_token: "env:TD_MEMBER_CSRF"}        # replaces this JSON / form key where present
```

```bash
# dry-run (default): masked eligibility report; no DNS lookup, no socket, no database write
trafficdiff replay admin.har -p demo --source-role admin --as-role member
# active: sends only the eligible requests (GET only unless --allow-mutations)
export TD_MEMBER_AUTH="Bearer ..."
trafficdiff replay admin.har -p demo --source-role admin --as-role member --allow-active \
  [--max-requests 25] [--rate 1.0] [--concurrency 1] [--timeout 10] [--max-response-bytes 1048576] \
  [--max-request-bytes 65536] [--follow-redirects 0] [--ca-bundle lab-ca.pem] [--endpoint /api/x/{id}] [--json]
trafficdiff replay-results -p demo [--run 3] [--format md|json]
trafficdiff matrix -p demo --include-replay        # replayed responses join the N-role matrix
trafficdiff export -p demo --include-replay
```

Roles listed in `review.unauthenticated_roles` (`unauth`, `anonymous`, ...) are
replayed with every credential stripped. Any other role needs `replay.credentials`.

Each outcome is stored with its keyed source fingerprint, `endpoint_identity`,
method, operation, `concrete_resource_hash`, auth context, status, the baseline
status from the capture (`same_status_review`, `access_diverged`, `status_diverged`),
a JSON key-structure comparison (`same`, `diverged`, `-`), a neutral response
observation (`login_page`, `soft_404`, `spa_fallback`, `json_resource_response`,
`generic_error_page`, `other`) and a Review Priority. Replayed responses are
stored as captures of the target role (`origin = 'replay'`); every existing command
ignores them unless `--include-replay` is given, so v0.3.1 outputs are unchanged.

### Analyst workflow (v1.0)

Three layers, each a strict step up in detail and size:

```bash
trafficdiff status -p demo [--json] [--include-replay]             # Layer 1: counts + finding IDs only
trafficdiff export -p demo --profile claude [-f md|json] [--limit 20] [--priority R0,R1] \
                   [--unreviewed-only] [--include-replay] [-o brief.md]   # Layer 2: capped briefing
trafficdiff show df_84624d6c774fec8f -p demo [--json] [--include-replay]  # Layer 3: one finding
trafficdiff mark-reviewed [ID...] -p demo [--endpoint '*/admin/*'] [--priority R2,R3] \
                   [--signal-type value_changed] [--note "checked"] [--dry-run] [--include-replay]
```

- **`status`** prints roles with request counts, unique endpoints, R0-R3 counts
  (total / unreviewed), reviewed vs unreviewed, and up to 10 unreviewed R0/R1
  finding IDs. It never prints a body, evidence block or raw capture field. Without
  `--include-replay` replay data is one line ("N runs stored (hidden)").
- **`export --profile claude`** prints (stdout unless `-o`) a priority-ordered
  briefing: one compact record per finding (ID, priority, tags, endpoint, roles,
  statuses, diff kinds and up to 5 ID-scrubbed paths, resource linkage counts,
  review state and note, a display-only `curl` template). `--limit` defaults to 20;
  a footer counts what was left out and how to expand it. Reviewed findings are
  shown and marked unless `--unreviewed-only`. JSON is compact (one finding per line).
  Without `--profile` the export is exactly the v0.4 report.
- **`show`** prints one finding: baseline vs compared structure (every value
  replaced by its JSON type), status and shape differences, passive CORS / Cache /
  JWT observations for that endpoint, `concrete_resource_hash` linkage (12-char
  keyed prefixes), the review note and both a `curl` and a raw HTTP template.
  Replay findings (`rp_...`) need `--include-replay`.
- **Finding IDs** are evidence-based and never change with priority, review state,
  notes, export format or run order: diff findings are `df_<signature_id>` (the
  v0.x signature, so old IDs keep working, also as a bare 16-hex value), replay
  findings are `rp_` + a hash of method, endpoint, operation, resource hash, roles,
  statuses, comparisons and observation (run and sequence excluded).
- **Endpoint tags** (`auth`, `admin`, `billing`, `export`, `upload`, `graphql`,
  `user_profile`) come from whole-word path / GraphQL operation keyword rules.
- **Verification templates** are built from an allowlist and never copy a stored
  value: `<RESOURCE_ID>` for ID segments, `<VALUE>` for every query and body value,
  `<ROLE_B_COOKIE>` / `<ROLE_B_AUTH>` / `<ROLE_B_API_KEY>` for credentials. A final
  check replaces the template with "template unavailable" if anything looks like a
  secret or concrete ID. TrafficDiff never executes them.
- **`mark-reviewed`** combines IDs and filters with AND and needs at least one of
  them. `--dry-run` prints the exact matches and writes nothing; repeated runs are
  idempotent ("changed 0"). Notes are secret- and identifier-redacted and capped
  at 500 characters before they reach SQLite. `mark-reviewed <signature_id>`
  behaves exactly as before.

### Browser capture (v1.1)

```bash
# Role A: log in by hand, then deterministic exploration; writes the plan
trafficdiff capture -p demo --role A --start-url https://app.target.com/home \
                    --login-url https://app.target.com/login
# Role B (fresh, isolated browser): replay A's routes through B's own links
trafficdiff capture -p demo --role B --plan .trafficdiff/capture/demo/A/discovery-plan.json \
                    --login-url https://app.target.com/login
# unauthenticated role, no window
trafficdiff capture -p demo --role unauth --plan .trafficdiff/capture/demo/A/discovery-plan.json \
                    --no-login --headless
trafficdiff matrix -p demo --roles A,B,unauth
```

- **Manual login only.** A visible browser opens at `--login-url` (default: the
  start URL). Sign in (2FA / CAPTCHA are fine) and press Enter in the terminal.
  Nothing from the login phase is recorded; the scope guard is already active
  (`--login-host` adds e.g. an SSO provider for the login phase only).
- **Isolation.** Every run launches its own browser with a fresh, non-persistent
  context (no profile, no saved storage state): roles never share cookies, storage
  or cache.
- **Role A (discovery)** walks breadth-first from `--start-url`: links in sorted
  order, one concrete page per normalized route (`/orders/{id}`), never submitting
  forms (listed as blocked actions); buttons are only clicked with `--click-buttons`
  (v1.2, below). It writes
  `.trafficdiff/capture/<project>/A/discovery-plan.json` in the same pass:
  `normalized_routes`, `navigation_actions`, `route_parameters`, `blocked_actions`,
  `coverage`. The plan is value-free: templated routes and query key names only,
  never IDs, query values, link texts or bodies.
- **Role B (`--plan`)** opens only its start URL and then follows links on its own
  pages whose normalized route is in the plan, so it reaches `/orders/{id}` with its
  own IDs, never A's. A plan route B cannot reach is reported as missing
  (`no_link_found`, `inaccessible:http_403`, `inaccessible:redirected_to_login`,
  `truncated:max_pages`, ...), never substituted.
- **Limits** (defaults / hard caps): `--max-pages 50/1000`, `--max-depth 3/10`,
  `--max-requests 500/10000`, `--max-duration 600/3600` seconds (login excluded).
  Defaults can be set in the `capture:` section of `config.yaml`.
- **Scope guard** (every request, at Playwright's routing layer; service workers
  blocked so nothing bypasses it):
  - navigations: the start URL's origin only, inside `--allow-path` and outside
    `--deny-path` prefixes; XHR / fetch / other: `scope.allowed_hosts` only;
  - WebSockets and EventSource: blocked unless `--allow-websockets` (then in scope);
  - `POST` / `PUT` / `PATCH` / `DELETE`: blocked unless `--allow-mutations`;
    `--allow-graphql-reads` lets a POST through only when every GraphQL operation
    in it is a `query` (never a mutation or subscription; persisted queries
    without a document stay blocked);
  - `GET` is never assumed safe: the URL, link text, accessible name
    (`aria-label`, `aria-labelledby`), title and form / button intent are checked
    against a word denylist (`logout`, `signout`, `sign-out`, `delete`, `remove`,
    `destroy`, `cancel`, `revoke`, `deactivate`, `unsubscribe`, `reset`; whole
    words, camelCase aware; `capture.deny_words` adds more);
  - redirects are re-checked at every hop. Playwright only routes the first URL of
    a redirect chain, so the guard fetches each request itself without following
    redirects: subresource hops are checked and fetched one by one, and a
    navigation redirect is replaced by an inert page while the driver opens the
    checked target as a new, guarded navigation (max 5 hops);
  - third-party scripts, styles, fonts and images load so SPAs render, but are
    never recorded; same-origin assets are not recorded either unless
    `--record-assets`; `--strict-assets` blocks third-party assets entirely.
- **HAR handling.** The HAR is written only to `.trafficdiff/tmp/capture-*/`
  (a `*` `.gitignore` is created in `.trafficdiff/`), imported through the normal
  `import` pipeline (scope filter, noise rules, Phase A redaction before SQLite)
  and then deleted in a `finally` block, also when the walk, the import or the
  browser fails, or on Ctrl+C. This is ordinary file deletion and directory
  cleanup, not a secure erase: on SSDs and journaling / copy-on-write filesystems
  deleted data may stay physically recoverable, so use full-disk encryption if
  that matters. Raw HAR content is never printed.
- **Coverage report.** Printed as a summary (or `--json`) and saved as
  `.trafficdiff/capture/<project>/<role>/coverage.json`: visited routes with
  outcome, failed navigations, discovered-but-not-visited routes with the reason,
  blocked actions (kind, route, matched deny word and field), blocked requests
  (reason, resource type, route or host), link and network counts, the limits that
  cut the walk, the import state (`imported`, `partial` with records written of
  total, `failed`, `skipped_empty`), the temp-file cleanup result, and for `--plan`
  runs the A/B comparison (`shared`, `a_only` with reasons, `b_only`).
- **Exit codes.** 0 done (also when a limit cut the walk; see the report), 1 import
  failed or partial, temp cleanup failed, or the browser failed, 2 usage error or
  missing `browser` extra, 130 interrupted (temp files are still deleted).

### Safe button clicking (v1.2)

```bash
trafficdiff capture -p demo --role A --start-url https://app.target.com/home --click-buttons
trafficdiff capture -p demo --role B --plan .trafficdiff/capture/demo/A/discovery-plan.json \
                    --click-buttons --max-clicks-per-page 10
```

- **Off by default** (`capture.click_buttons: false`); `--max-clicks-per-page`
  defaults to 10, hard cap 25 (`capture.max_clicks_per_page`).
- **Allowed targets:** visible, enabled `button` / `role=button` controls outside any
  form, `role=tab`, `role=menuitem` and `aria-expanded="false"` toggles. Links
  (`a[href]`) stay navigation and are never clicked.
- **Never clicked:** `type=submit` / `reset` / `image`, anything inside a `<form>`,
  editable elements, other roles, and any control whose text, `aria-label` /
  `aria-labelledby`, or `title` matches the denylist plus click-only words
  (`submit`, `confirm`, `save`, `send`, `pay`, `purchase`, `buy`, `checkout`,
  `order`, `approve`, `accept`, `publish`, `transfer`, `invite`, `archive`,
  `upload`, `import`). Forms are never filled or submitted. The element is
  re-checked in the page right before the click.
- **Guard stays on:** a `POST` / `PUT` / `PATCH` / `DELETE` or out-of-scope call a
  click triggers is blocked at the network layer and counted as a
  `guard_blocked_request` click action. `--allow-mutations` never extends to clicks
  (only GraphQL queries with `--allow-graphql-reads`).
- **Deterministic:** controls are sorted and deduplicated by a structural
  signature (tag + `nth-of-type` path, no ids, classes or text), clicked only on
  the first visit of a route; after each click the page settles (XHR / fetch /
  DOM), revealed links are followed like page links, and a click that moves the
  page (navigation or `pushState`) is recorded and the page reopened.
- **A/B plans:** the plan becomes `plan_version: 2` with `click_actions`
  (route, signature, structural selector, kind). Role B clicks only the signatures
  A recorded for that route; missing ones are reported. v1 plans still load.
- **Coverage:** `coverage.json` → `summary.clicks`: `clicked`, `blocked`,
  `skipped_cap`, `failed`, `routes_from_clicks`, `api_calls_from_clicks`
  (`METHOD /route` only). Button texts are used in memory and never written.

### Passive signal engine (v1.2)

```bash
trafficdiff status -p demo                                   # adds categories + top high-confidence ps_ IDs
trafficdiff export -p demo --profile claude --unreviewed-only --category ssrf,xss
trafficdiff export -p demo --profile claude --min-confidence low   # include low-confidence candidates
trafficdiff show ps_4768026747e3a65f -p demo
trafficdiff mark-reviewed -p demo --category exposure --note "debug endpoint, reported"
```

| Type | Category | Signal (all from captured traffic) |
|---|---|---|
| `open_redirect_candidate` | ssrf | redirect-ish parameter (`next`, `redirect_uri`, `return_to`, `continue`, ...) carrying a URL / path; high when a 3xx `Location` echoes it to another site |
| `ssrf_candidate` | ssrf | fetch-ish parameter (`url`, `webhook_url`, `callback_url`, `image_url`, `endpoint`, `host`, ...) carrying a URL / host / IP; high in write bodies or for private / metadata IPs |
| `xss_reflection` | xss | a request value reflected unescaped in an HTML / JS response, with context (text, attribute, script) and CSP state |
| `weak_csp` | xss | a CSP that is present but permissive (`unsafe-inline` without nonce / hash, `unsafe-eval`, `*`, `data:`) |
| `cors_misconfig` | cors | cross-site Origin reflected, `null` or `*` with credentials (`passive.trusted_origins` suppresses) |
| `session_cookie_weak` | cors | session-like `Set-Cookie` without `HttpOnly` / `Secure` / `SameSite` |
| `jwt_weakness` | cors | `alg: none`, HMAC with `jku` / `x5u` / `jwk` / `x5c`, path / URL `kid`, missing `exp`, lifetime over `passive.jwt_max_lifetime` |
| `data_exposure` | exposure | stack traces, framework debug pages, SQL errors, private / metadata IPs, server paths, sensitive response keys with a value |
| `mass_assignment_hint` | exposure | privilege / ownership field sent in a captured write body, or returned in a family that accepts writes |

- **Value-free facts.** Phase A redaction runs before storage, so the facts these
  detectors need are taken in memory at import time, before redaction, and only
  their structure is stored (`captures.passive_facts`, schema v6): parameter /
  cookie / key names, value kinds, host relations, contexts and pattern IDs.
  Never a value, host, snippet, cookie or token.
- **Noise control.** A suspicious name alone never fires (the value or the
  response must agree); content-type gating; short, numeric, boolean, locale and
  common values are never treated as reflections; escaped reflections, CSRF
  cookies, deletion cookies, masked values and expected tokens are skipped;
  confidence tiers with `low` hidden by default; deduplication on
  (type, endpoint, parameter / header name), so 50 requests make one finding;
  at most `passive.max_per_type` findings per type.
- **Ordering.** Passive findings are at most `R2` (high confidence) or `R3`, so
  authorization findings (`R0` / `R1`) stay first, and they take at most 40% of
  the Claude briefing slots while authorization findings are waiting.
- **IDs.** `ps_` + 16 hex over (type, method, endpoint, name): stable across
  re-imports and runs; review state and notes work as for `df_` / `rp_`.
- **Filters.** `--category authz|ssrf|xss|cors|exposure|surface|js|all` (comma list) on
  `status`, `export --profile claude` and `mark-reviewed`; `--category authz` is
  exactly the v1.1 view. `--min-confidence low|medium|high` (default `medium`)
  applies to passive findings only. `passive.enabled: false` turns the engine off.
- **Older databases.** Opening a v1.1 database adds the two columns (one
  transaction, no row rewritten). CORS, CSP, `alg: none` and mass-assignment
  signals work on old captures; the others need a re-import, and `status` says
  how many captures that concerns.

### JS bundle miner and attack-surface radar (v1.3)

```bash
trafficdiff import capture.har -p demo -l member             # "...; 3 scripts mined"
trafficdiff status -p demo --category js,surface
trafficdiff export -p demo --profile claude --category js --min-confidence low
trafficdiff show ps_0abae377fa3cab33 -p demo
```

| Type | Category | Signal |
|---|---|---|
| `js_hidden_endpoint` | js | an API-shaped path (`/api/...`, `/v1/...`, `/admin...`, `/internal/...`, `/graphql`, ...) referenced in a same-origin script but never seen in captured traffic on any in-scope host; high for admin / internal / debug / export / config-like paths |
| `js_secret_pattern` | exposure | a secret *pattern* in a script: AWS access key ID, Stripe live key, GitHub / Slack / SendGrid token, Slack webhook, PEM private key, hard-coded Bearer-scheme / Basic-auth / JWT literals, Google API key (low). Only the pattern ID and a count are stored |
| `js_graphql_operation` | js | a GraphQL operation named in a script (document, compiled AST or `operationName`) that was never observed; high for privileged-sounding mutations |
| `js_feature_flag` | js | a feature-flag name read through a known SDK call shape; medium for admin / internal / beta / debug / bypass-like names, otherwise low |
| `upload_or_import_sink` | surface | multipart file upload (high for SVG / XML / HTML / archive / office types), file / path parameters (high when the request already carries `../`), import / export routes |
| `xml_xxe_surface` | surface | XML / SOAP / SVG request bodies (high on writes or with a DOCTYPE), SVG / XML uploads, exposed WSDL |
| `oauth_sso_surface` | surface | authorization request without `state` (high), `redirect_uri` over http (high), implicit / hybrid flow, SAML endpoints, code flow without PKCE (low) |
| `graphql_surface` | surface | introspection answered (high), field suggestions in errors, a mutation answered 2xx without errors for an unauthenticated role (high) |
| `ssrf_renderer_sink` | surface | PDF / render / screenshot / preview / webhook / import routes taking a URL (high on writes) or HTML (SSTI) parameter; URL parameters already reported as `ssrf_candidate` are not repeated |

- **What is stored.** Script facts live in their own table (`script_facts`, schema v7),
  keyed by role, host and templated script route (`main.3f9a...e1.js` → `main.{hash}.js`):
  templated paths (`{id}` for numeric / UUID / hex / e-mail-like / opaque segments,
  `${...}` and `:param`), pattern IDs with counts, operation and flag names. A string
  that still looks like a value is dropped. Scripts never become capture rows or
  inventory endpoints. Surface facts reuse `captures.passive_facts` (facts version 2):
  file extensions from an allowlist, content-type buckets, booleans, parameter names.
- **False-positive control.** String literals only; an API-prefix allowlist
  (`passive.js_api_prefixes` adds more); static files, regex / glob syntax and bare
  prefixes (`/api/v1`) are rejected; placeholder, test and publishable keys
  (`AKIA...EXAMPLE`, `sk_test_`, `pk_live_`, `your_token`) are ignored; PEM headers
  count only with a key body behind them; "hidden" compares the path on every in-scope
  host; `passive.js_ignore_paths` silences known paths.
- **Caps.** Scripts over `passive.js_max_bytes` (default 2 MiB) are skipped and
  counted; at most 20,000 candidate literals per script and a cap per fact list. The
  scan is deterministic and linear. `capture` prints and writes the counts
  (`coverage.json` → `js`).
- **Provider secrets are masked at rest.** Since v1.3, Phase A also replaces well-known
  provider secrets (the shapes above) anywhere in stored text with `[SECRET]` and fails
  closed if one is left, so an imported script or HTML page never keeps them.
- **Older databases.** Opening a v1.2 database adds the `script_facts` table (one
  transaction, no row rewritten). OAuth query keys and GraphQL introspection /
  suggestion text work on old captures; JS leads and the other surface facts need a
  re-import.

### Bounty report drafts (v1.3)

```bash
trafficdiff report df_3f9a8b7c6d5e4f21 -p demo                 # Markdown to stdout
trafficdiff report ps_0abae377fa3cab33 -p demo --out reports/hidden-admin.md
trafficdiff report rp_1a2b3c4d5e6f7a8b -p demo --include-replay --json
```

Every report is a **draft**: `[DRAFT]` title, a banner saying the lead must be reproduced
by hand on an authorized program, `Severity: <SET AFTER VERIFICATION>` plus a typical
range for the class (TrafficDiff never asserts a severity), the class and CWE, Review
Priority, review state, affected endpoint, redacted evidence (role comparison with
statuses, differing JSON paths and response shapes, or the passive signal with its
value-free evidence), numbered payload-free verification steps with the display-only
request template (`<ROLE_B_AUTH>`, `<ROLE_B_COOKIE>`, `<RESOURCE_ID>`, `<VALUE>`
placeholders), remediation, and the analyst note. The rendered report goes through the
same fail-closed check as the templates; if anything value-like is left, nothing is
printed or written (exit 1).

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
Exit codes: `0` ok, `1` operational error (unknown project, unreadable HAR, unknown
finding, …), `2` usage error or invalid config. Active `replay` (v1.0): `0` when the
run completes or reaches `--max-requests`, `3` when a scope or fail-closed safety
check stopped it (rejected destination, failed redirect check, cross-origin
redirect with credentials, runtime pre-send refusal), `4` on an unexpected or
repeated transport failure, `5` when the target pushed back (429, or 503 with
`Retry-After`). Precedence 3 > 4 > 5; dry-run always exits `0`.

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

- **Passive by default.** Input is local `.har` / Burp `.xml` files; no fuzzing,
  payloads or LLM/API calls. The only commands that can send traffic are
  `replay --allow-active` (see below) and the opt-in browser `capture` (a guarded,
  read-only-by-default walk you start after logging in yourself); every other
  command, and replay's default dry-run, opens no socket and resolves no name.
- **Redaction before persistence.** Phase A runs between import and SQLite, so raw
  secrets never reach the database or reports (verified by end-to-end tests that
  scan the DB dump and both report formats, for HAR and Burp imports).
- **Fail-closed redaction.** Phase A checks its own output (no JWT left, every
  sensitive header replaced). Any error while handling raw data aborts the whole
  file before anything is written, with a fixed error message that carries no
  captured data or chained traceback.
- **v1.0 outputs.** `status`, the Claude briefing (md/json), `show` (text/json) and
  every `curl` / raw HTTP template are canary-tested for secrets and concrete IDs;
  review notes are redacted before storage.
- **v1.3 outputs.** JS mining, surface facts and `report` (Markdown / JSON / `--out`)
  are canary-tested with keys, tokens, e-mails, user IDs, file names, XML bodies,
  OAuth / SAML values and renderer URLs: none reaches SQLite facts or any output, and
  provider secrets never reach SQLite at all.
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
- **Controlled replay (v0.4), tested guarantees:**
  - *Dry-run default*: without `--allow-active` nothing is resolved, connected, read
    from the credential environment or written to the database.
  - *Auth isolation*: request headers are rebuilt from an allowlist, so the source
    role's `Cookie`, `Authorization`, API-key, CSRF, `Origin` and `Referer` never
    leave; only the target role's `env:` credentials are added (none for unauth).
    Secret-looking query, form and JSON keys must be replaced by an operator value
    or the request is refused. A final gate refuses any request still carrying a
    source credential value (raw, URL-encoded, base64) or a JWT/Bearer token.
  - *Payloads*: multipart, binary, unknown or malformed bodies, bodies on `GET`,
    JSON deeper than 32 levels and bodies over `--max-request-bytes` are refused
    before sending. Nothing is written to temp files.
  - *Destination*: hosts are normalized (case, IDNA, trailing dot) and must match
    `replay.allowed_hosts` exactly (`*.x` for subdomains); `userinfo@`, odd numeric
    hosts (`127.1`, `0x7f000001`), non-default ports and plain HTTP are refused.
    The name is resolved once; if **any** answer is loopback, private, link-local,
    CGNAT, ULA, multicast, reserved or an IPv4-mapped/NAT64/6to4 form of one, the
    run stops. The socket connects to the validated IP and checks the peer
    address; TLS (always verified) and `Host` use the original hostname.
  - *Limits*: no proxies (stdlib `http.client`, no environment proxies), mandatory
    per-request deadline, response bytes counted while streaming and reading
    stopped at `--max-response-bytes` (metadata only kept), `Accept-Encoding:
    identity` with capped decompression, concurrency 1 and 1 req/s by default,
    `--max-requests` (redirect hops count), no retries.
  - *Stops*: HTTP 429, 503 with `Retry-After`, three transport errors in a row,
    a rejected destination or a failed redirect check stop the run.
    Redirects are off by default; with `--follow-redirects N` each hop is
    re-validated and a cross-origin hop drops the injected credentials.
  - *Storage*: replayed responses pass known-secret masking, Phase A redaction and
    a final canary check before storage, or only the outcome row is kept.
    The canary suite scans SQLite (+ WAL/SHM), exports, CLI output, logs and temp files.
  - *Tests never touch the network*: an autouse guard makes every DNS lookup and
    socket connect raise during the whole test suite.
- **Replay limitations.** Responses are judged from one request each; the
  observations are heuristics (a JSON error body can look like a resource). HTTP/1.1
  only. Requests whose secrets cannot be mapped to operator values are refused
  rather than adapted, as are source credential values reused elsewhere in a
  request. A request that reaches its time limit after sending may still have
  been processed by the target. Replay rows add no identifier sightings, so
  `signals` stays capture-only. IDNA uses Python's IDNA 2003 codec.
- **Browser capture (v1.1), tested guarantees:** scope checks for navigations,
  XHR / fetch, WebSockets and every redirect hop; mutation and denylist blocking
  (URL, link text, accessible name, form / button intent); all four limits; a
  value-free discovery plan; Role B never opening a URL built from Role A's IDs;
  login traffic never recorded; HAR cleanup after success, import failure,
  browser failure and Ctrl+C, with partial imports reported as such. All of it runs
  offline against fakes under the same no-network guard; a real-Chromium smoke
  test (`TRAFFICDIFF_BROWSER_TESTS=1`, in-process fake server, third-party assets
  blocked) is available locally and is not part of CI.
- **Capture limitations.** Without `--click-buttons`, links only: content behind
  buttons or client-side actions without an `href` is not explored. With it, only
  the allowed control types are clicked, and only on a route's first visit, so
  multi-step UI flows (wizards, nested menus) may stay partly unexplored; the
  click deny words can skip a harmless control (e.g. an "Orders" tab). Forms are
  never explored. Third-party
  static assets are passed to the browser as-is (they are never recorded, and
  `--strict-assets` blocks them). Requests go out through Playwright's request
  client, not the browser's network stack, so TLS / HTTP-2 fingerprints differ
  from a normal page load. Route templating can still keep a non-ID-looking path
  segment (e.g. a short slug).
- **v1.2, tested guarantees:** every detector has true-positive and
  false-positive tests; canary secrets, JWTs, cookies, emails and button texts
  are searched for in `passive_facts`, the SQLite file, the discovery plan,
  `coverage.json`, `status`, the Claude briefing, `show` and triage output: zero
  hits. Clicks run offline against fakes (submit / form / denylist blocking,
  mutation and out-of-scope blocking during clicks, caps, determinism, A/B
  signature replay) plus a real-Chromium smoke test.
- **Passive engine limitations.** Heuristics over one capture: a reflection can be
  harmless in context, a URL parameter may never be fetched server-side, and a
  cookie name may not hold the session. Facts are only extracted at import time
  (re-import older captures). Request values are not stored, so `show` points to
  the evidence by name and kind; open the original capture locally to see values.
- **Budget-safe export.** Evidence, then summary, then limitations are truncated
  with `... [truncated N chars]`; `signature_id`, `endpoint`, `classification`,
  `confidence` and `occurrence_count` are never cut, and JSON output always parses.

## License

MIT — see [LICENSE](LICENSE).
