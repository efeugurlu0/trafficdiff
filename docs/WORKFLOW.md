# TrafficDiff workflow runbook

This runbook covers the end-to-end TrafficDiff v1.3 workflow, from browser capture to manual verification and a report draft. Use it only on programs and hosts you are explicitly authorized to test.

TrafficDiff never issues vulnerability verdicts. Every output is a pointer for manual review.

| Phase | Commands | Sends traffic? |
|---|---|---|
| 0. Setup | `pip install`, `init`, `config.yaml` | no |
| 1. Capture | `capture` (Role A, then Role B with `--plan`) | yes: a guarded, read-only-by-default browser walk |
| 2. Analysis | `status` → `export --profile claude` → `show` → `mark-reviewed` | no |
| 3. Replay and verification | `replay` (dry-run) → `replay --allow-active` → manual check | only with `--allow-active` |
| 4. Report draft | `report <finding_id>` after manual verification | no |

## 0. Setup

Requires Python 3.12+. On Windows, use `python -m pip` (or `py -m pip`) so the packages go into the interpreter that runs `trafficdiff`.

```bash
python -m pip install -e ".[browser]"        # core + Playwright (the browser extra)
python -m playwright install chromium        # browser binary used by `capture`
python -m pip install -e ".[dev]"            # optional: test suite
python -m pytest -q
```

Without the `browser` extra every command except `capture` works; `capture` exits with code 2 and prints these two install commands.

Create a project and set its scope in `config.yaml`, run from the working folder or passed with `--config`:

```yaml
scope:
  allowed_hosts: ["target.com", "*.target.com"]   # exact apex; "*." = subdomains only
capture:                                          # optional defaults for `capture`
  max_pages: 50
  max_depth: 3
  max_requests: 500
  max_duration: 600
  login_hosts: []                                 # e.g. ["login.idp.example"] for SSO
```

```bash
trafficdiff init demo
```

All local state lives in `.trafficdiff/`: the SQLite database, temp captures, plans and coverage reports. `capture` writes a `.gitignore` containing `*` into that folder, so its contents are never committed.

## 1. Capture

### Role A: discovery

```bash
trafficdiff capture -p demo --role A \
  --start-url https://app.target.com/home \
  --login-url https://app.target.com/login \
  [--login-host login.idp.example] [--allow-graphql-reads] [--click-buttons [--max-clicks-per-page 10]] \
  [--max-pages 50] [--max-depth 3] [--max-requests 500] [--max-duration 600]
```

1. A visible browser opens at `--login-url`. Sign in by hand (2FA and CAPTCHA are fine), then press Enter in the terminal.
   - Nothing from the login phase is recorded.
   - The scope guard is already active during login. `--login-host` adds an SSO or identity-provider host for this phase only.
2. Exploration then runs deterministically:
   - breadth-first, links only, in sorted order;
   - one concrete page per normalized route (`/orders/{id}`);
   - forms are never filled or submitted (listed as blocked actions);
   - buttons are only clicked with `--click-buttons` (v1.2, opt-in): non-submit buttons outside forms, tabs, menu items and `aria-expanded="false"` toggles, sorted by a structural signature, at most `--max-clicks-per-page` (default 10, cap 25) on a route's first visit. Submit / reset controls, anything inside a form and denylisted controls (plus `submit`, `confirm`, `save`, `send`, `pay`, `approve`, `publish`, `upload`, `transfer`, ...) are never clicked. A mutation or out-of-scope call caused by a click is blocked by the guard, even with `--allow-mutations`.
3. Outputs, in `.trafficdiff/capture/demo/A/`:
   - `discovery-plan.json`: `normalized_routes`, `navigation_actions`, `route_parameters`, `blocked_actions`, `coverage`, and with clicks `click_actions` (`plan_version: 2`: route, structural signature and selector, kind). It is value-free: route templates, query key names and structural selectors only, never button or link texts.
   - `coverage.json`: visited routes and their outcome, failed navigations, blocked actions and requests, limits that cut the walk, import state, temp-file cleanup, and with clicks `summary.clicks` (clicked, blocked, over the cap, routes and API calls revealed by clicks).
4. The recorded HAR is imported as role `A` through the normal import pipeline and then deleted.

### Role B: plan replay (A/B isolation)

```bash
trafficdiff capture -p demo --role B \
  --plan .trafficdiff/capture/demo/A/discovery-plan.json \
  --login-url https://app.target.com/login

# an unauthenticated context, no window:
trafficdiff capture -p demo --role unauth \
  --plan .trafficdiff/capture/demo/A/discovery-plan.json --no-login --headless
```

- **Isolation.** Every run uses its own browser process with a fresh, non-persistent context, so roles share no cookies, storage or cache.
- **How Role B moves.** Role B opens only its start URL; by default that is the plan's start route. After that it follows links on its own pages whose normalized route is in the plan, so it reaches `/orders/{id}` with its own IDs and never Role A's.
- **Unreachable routes.** A plan route that Role B cannot reach is reported, never substituted. The reasons are `no_link_found`, `inaccessible:http_403`, `inaccessible:redirected_to_login` and `truncated:<limit>`.
- **Clicks.** With `--click-buttons`, Role B clicks only the control signatures Role A recorded for each route; signatures it cannot find are listed under `summary.clicks.missing_from_plan`.
- **A/B comparison.** `coverage.json` has a `comparison` section with `shared`, `a_only` (with reasons) and `b_only`.

### Guard options and limits

| Option | Default | Effect |
|---|---|---|
| `--max-pages` | 50 (cap 1000) | pages opened |
| `--max-depth` | 3 (cap 10) | link depth from the start URL |
| `--max-requests` | 500 (cap 10000) | requests let through while exploring |
| `--max-duration` | 600 s (cap 3600) | exploration time, login excluded |
| `--allow-path` / `--deny-path` | none | navigation path prefixes |
| `--click-buttons` | off | click safe UI controls (v1.2); `--max-clicks-per-page` 10 (cap 25) |
| `--allow-graphql-reads` | off | allow a POST only if every GraphQL operation in it is a `query` |
| `--allow-mutations` | off | allow POST / PUT / PATCH / DELETE. Needs explicit approval for the target. |
| `--allow-websockets` | off | allow in-scope WebSocket / EventSource |
| `--record-assets` | off | also record same-origin static assets |
| `--strict-assets` | off | block third-party scripts, styles, fonts and images |

A limit that cuts the walk is not an error: the run exits 0 and the report names the limit.

| Exit code | Meaning |
|---|---|
| 1 | import failed or was partial, temp cleanup failed, or the browser failed |
| 2 | usage error or missing extra |
| 130 | interrupted (temp files are still deleted) |

## 2. Analysis

Run Phase 2 after at least two roles are imported. Every command in this phase is offline.

```bash
trafficdiff matrix -p demo --roles A,B,unauth            # Authorization Boundary Matrix (optional overview)
trafficdiff status -p demo                               # Layer 1: counts and finding IDs only
trafficdiff export -p demo --profile claude --unreviewed-only [--priority R0,R1] [--limit 20] [-o brief.md] \
  [--category authz|ssrf|xss|cors|exposure|surface|js|all] [--min-confidence low|medium|high]
trafficdiff show df_<id> -p demo                         # Layer 3: one finding, structure and templates
trafficdiff show ps_<id> -p demo                         # v1.2 passive candidate: type, name, value-free evidence
trafficdiff mark-reviewed df_<id> -p demo --note "checked: same tenant" [--dry-run]
trafficdiff mark-reviewed -p demo --category exposure --note "debug page, reported" [--dry-run]
```

Work the loop until `status` shows no unreviewed R0 or R1 findings:

1. `status` shows counts per role and priority, plus the unreviewed R0/R1 IDs.
2. `export --profile claude --unreviewed-only` gives a capped, priority-ordered briefing of what still needs review.
3. `show <finding_id>` gives the structural evidence for one finding: types instead of values, statuses, resource-hash linkage and display-only `curl` / raw HTTP templates.
4. `mark-reviewed` records the outcome:
   - Notes are redacted before storage.
   - Filters (`--endpoint`, `--priority`, `--signal-type`) allow bulk triage.
   - `--dry-run` shows the matches without writing.

Review Priority (R0–R3) orders attention. It is not a severity rating.

### Passive signals (v1.2)

Alongside the authorization findings (`df_`, `rp_`, category `authz`), the passive engine adds `ps_` candidates computed from the traffic you already captured. It sends no request and no payload.

| Category | Types |
|---|---|
| `ssrf` | `open_redirect_candidate`, `ssrf_candidate` |
| `xss` | `xss_reflection` (with context and CSP state), `weak_csp` |
| `cors` | `cors_misconfig`, `session_cookie_weak`, `jwt_weakness` |
| `exposure` | `data_exposure`, `mass_assignment_hint` |

- Each candidate has a confidence (`high`, `medium`, `low`). `low` is hidden unless `--min-confidence low`.
- Passive candidates are at most R2 and take at most 40% of the briefing slots while authorization findings are waiting, so the A/B work stays on top.
- One finding per (type, endpoint, parameter or header name), however many requests showed it.
- Verify by hand: `show ps_<id>` names the parameter, header, cookie or key and what was seen (value kind, context, pattern), never the value. Open your own capture to see the value, and use an approved manual request (or `replay`) to confirm.
- `passive:` in `config.yaml`: `trusted_origins` (expected CORS origins), `ignore_params`, `jwt_max_lifetime`, `privilege_fields`, `max_per_type`, `enabled`.
- Captures imported before v1.2 only get the CORS, CSP, `alg: none` and mass-assignment signals; re-import them for the rest (`status` says how many).

### JS leads and attack surface (v1.3)

`import` and `capture` also mine same-origin scripts in memory (JS responses, inline script blocks, and in `capture` the scripts the guard fetches for the browser; they are never added to the HAR). Only value-free facts are kept.

| Category | Types |
|---|---|
| `js` | `js_hidden_endpoint` (API path in a script, never seen in traffic), `js_graphql_operation` (operation named in a script, never observed), `js_feature_flag` |
| `exposure` | `js_secret_pattern` (pattern ID only: AWS / Stripe / GitHub / Slack / SendGrid keys, PEM keys, hard-coded tokens) |
| `surface` | `upload_or_import_sink`, `xml_xxe_surface`, `oauth_sso_surface`, `graphql_surface`, `ssrf_renderer_sink` |

```bash
trafficdiff status -p demo --category js,surface
trafficdiff export -p demo --profile claude --category js,surface --unreviewed-only
trafficdiff show ps_<id> -p demo        # names the script route, path / operation / flag, never a value
```

- Hidden endpoints are the best place to start an authorization check: request them by hand with each role, read-only methods first.
- For a secret pattern, open the script locally, identify the provider and report the key type and permissions, never the key.
- Surface findings say where to look (file parsing, XML parsers, the login flow, GraphQL resolvers, server-side renderers). The checks are manual and payload-free, within the program rules.
- `passive:` adds `js_mining`, `js_max_bytes` (default 2 MiB, larger scripts are skipped and counted), `js_api_prefixes` and `js_ignore_paths`. `capture` prints the mined counts and writes them to `coverage.json` (`js`).

## 3. Controlled replay and verification

`capture` deletes its HAR after import, by design. `replay` reads a capture file you provide, for example a Burp or browser export of the specific requests to re-test.

```bash
# 1. dry-run (default): masked eligibility report; no DNS, no socket, no DB write
trafficdiff replay role-a.har -p demo --source-role A --as-role B

# 2. only after explicit approval for this target and scope:
export TD_B_AUTH="Bearer ..."            # credentials come only from env:VAR references in config.yaml
trafficdiff replay role-a.har -p demo --source-role A --as-role B --allow-active \
  [--endpoint /api/orders/{id}] [--max-requests 25] [--rate 1.0]

trafficdiff replay-results -p demo
trafficdiff status -p demo --include-replay
```

Rules:

- **Dry-run first, always.** Read the eligibility report before sending anything.
- **`--allow-active` requires explicit approval** for the program, the hosts (`replay.allowed_hosts`) and the request volume. GET requests can change state too.
- **`--allow-mutations` is a separate approval.** In `replay` it allows replaying write methods. In `capture` it lets the page's own write requests through. Never use it on production data you do not own.
- **Exit codes.** 3 safety stop, 4 transport failure, 5 target pushback (429, or 503 with Retry-After). Investigate before re-running.
- **Verification is manual.** Reproduce the behaviour yourself with the display-only templates from `show`, confirm impact within the program rules, then record the outcome with `mark-reviewed --note`. TrafficDiff output alone is never a finding.

## 4. Report draft (v1.3)

After you have reproduced a lead by hand, generate the draft and finish it yourself:

```bash
trafficdiff report df_<id> -p demo --out reports/idor-orders.md
trafficdiff report ps_<id> -p demo --json
trafficdiff report rp_<id> -p demo --include-replay
```

- Every report is marked `[DRAFT]` and says `Severity: <SET AFTER VERIFICATION>` with a typical range for the class. Set the severity from what you confirmed, not from the draft.
- Sections: summary, severity / impact, affected endpoint, redacted evidence (role comparison or passive signal), numbered manual verification steps with the display-only request template, remediation, CWE references and your review note.
- Placeholders (`<ROLE_B_AUTH>`, `<ROLE_B_COOKIE>`, `<RESOURCE_ID>`, `<VALUE>`) stay placeholders: add your own redacted proof before submitting.
- If the rendered report fails the secret / concrete-ID check, nothing is printed or written (exit 1).

## Security and privacy invariants

- **No raw HAR exposure.** Capture HARs exist only in `.trafficdiff/tmp/capture-*/` during a run. They are imported through Phase A redaction before SQLite and deleted in a `finally` block, also on import failure, browser failure and Ctrl+C. Raw HAR content is never printed. This is ordinary file deletion, not a secure erase; use full-disk encryption if that matters.
- **Per-hop redirect guard.** Playwright routes only the first URL of a redirect chain, so the capture guard fetches each request itself without following redirects.
  - Subresource hops are checked and fetched one at a time.
  - A navigation redirect becomes an inert page, and the checked target is opened as a new, guarded navigation (max 5 hops).
  - `replay --follow-redirects N` re-validates every hop the same way.
- **Network scope.**
  - Navigations stay on the start origin.
  - API calls must match `scope.allowed_hosts`.
  - WebSockets and mutations are blocked by default.
  - GET is never assumed safe: URLs, link texts, accessible names and form or button intent are checked against the denylist (`logout`, `delete`, `revoke`, `reset`, …).
  - Service workers are blocked, so nothing bypasses the guard.
- **Zero-PII discovery plan.** `discovery-plan.json` and `coverage.json` hold route templates, query key names, structural click selectors, matched deny words and counts only. They contain no IDs, query values, link or button texts, headers, cookies or bodies.
- **Value-free passive facts.** The v1.2 / v1.3 detectors read facts taken in memory before redaction; SQLite keeps only names, kinds, buckets and pattern IDs (`captures.passive_facts`, `script_facts`), never values, cookies, tokens, file names or script bodies taken by `capture`.
- **Provider secrets masked.** Phase A replaces well-known provider secrets (AWS, Stripe, GitHub, Slack, SendGrid, Google keys, PEM private keys) in any stored text with `[SECRET]` and fails closed if one is left.
- **Report drafts are checked.** `report` output passes the same fail-closed value check as the templates before anything is printed or written.
- **Redaction at rest.**
  - Secrets, emails, phones and JWTs are redacted before SQLite.
  - Concrete IDs are stored as `{id}` plus a per-project keyed hash.
  - Request bodies are never stored.
- **Local state stays local.** `.trafficdiff/` is gitignored. Do not commit databases, plans, coverage reports or exported briefings.
