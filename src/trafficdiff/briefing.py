"""3-layer adaptive export (v1.0): `status` (Layer 1), `export --profile claude` (Layer 2), `show` (Layer 3).

- Layer 1, `status`: a tiny dashboard. Counts and finding ID references only;
  never a body, evidence block or raw capture field.
- Layer 2, Claude briefing: priority-ordered (R0 -> R3), capped by `limit`, one
  compact record per finding (ID, priority, tags, endpoint, roles, statuses,
  diff kinds + a few ID-scrubbed paths, resource linkage counts, review state,
  display-only `curl` template). A footer counts what was left out.
- Layer 3, `show`: one finding's evidence: baseline vs compared structural views
  (every value replaced by its JSON type), status / shape differences, passive
  CORS / Cache / JWT observations for that endpoint, concrete-resource-hash
  linkage (12-char keyed prefixes), review note, `curl` + raw HTTP templates.

Passive findings (`ps_`, v1.2) get their own compact record and `show` view: type,
category, confidence, parameter / header name, value-free evidence and a manual
verification hint.

Everything is read from already redacted storage and passes a last JWT / email
guard. Nothing here is a vulnerability verdict.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from trafficdiff.finding_ids import FINDING_ID_RE
from trafficdiff.findings import Finding
from trafficdiff.identity import RESOURCE_REF_LEN, _is_id
from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import endpoint_key
from trafficdiff.observations import passive_observations
from trafficdiff.passive.engine import NOTE as PASSIVE_NOTE
from trafficdiff.passive.engine import PassiveResult
from trafficdiff.passive.rules import CATEGORIES
from trafficdiff.priority import PRIORITIES, PRIORITY_NOTE, is_unauthenticated
from trafficdiff.redactor import EMAIL, EMAIL_RE, JWT, JWT_RE, Redactor
from trafficdiff.replay.outcome import NOTE as REPLAY_NOTE
from trafficdiff.storage import CaptureRow, Repository
from trafficdiff.tags import path_of
from trafficdiff.templates import TEMPLATE_NOTE, TemplateInput, Templates, build_templates

VERDICT_NOTE = "Pointers for manual review on authorized programs, not vulnerability verdicts."
STATUS_SCHEMA = "trafficdiff.status/v1"
BRIEFING_SCHEMA = "trafficdiff.claude-briefing/v1"
SHOW_SCHEMA = "trafficdiff.finding/v1"
DEFAULT_LIMIT = 20
TOP_REFS = 10
EXPORT_PATHS = 5
EXPORT_NOTE_LEN = 120
SHAPE_NODES = 250
SHAPE_DEPTH = 6
SHAPE_KEYS = 30
PASSIVE_SHARE = 0.4   # max share of claude-briefing slots for passive findings while authz findings wait
PASSIVE_LIMITATIONS = (
    "Passive signal from captured traffic only: no request was sent to confirm it. Facts are value-free "
    "(names, kinds, pattern IDs); open the original capture locally to see the values."
)


@dataclass(frozen=True)
class PassiveView:
    """What the passive engine produced and how it was filtered (for `status`)."""

    result: PassiveResult
    categories: tuple[str, ...] | None
    min_confidence: str
    hidden: int = 0          # passive findings hidden by --min-confidence
    explicit: bool = False   # a passive category was asked for explicitly

    def visible(self, findings: Sequence[Finding]) -> bool:
        return self.explicit or bool(self.result.findings)


def guard(text: str) -> str:
    """Last line of defence on every rendered output (stored data is already redacted)."""
    return JWT_RE.sub(JWT, EMAIL_RE.sub(EMAIL, text))


_PATH_TOKEN = re.compile(r"[^.\[\]$]+")
_PATH_EMAIL = re.compile(r"[^.\[\]$@]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*")


def safe_json_path(path: str) -> str:
    """`$.users.4711.email` -> `$.users.{id}.email` (object keys that are IDs or emails are never shown)."""
    def sub(m: re.Match[str]) -> str:
        tok = m.group(0)
        if _is_id(tok) or EMAIL_RE.fullmatch(tok) or len(tok) > 64:
            return "{id}"
        return tok
    return _PATH_TOKEN.sub(sub, _PATH_EMAIL.sub("{id}", path))


def _ref(h: str | None) -> str | None:
    return h[:RESOURCE_REF_LEN] if h else None


@dataclass
class Context:
    repo: Repository
    project_id: int
    project: str
    redactor: Redactor
    unauth_roles: Sequence[str]
    credential_headers: frozenset[str]
    include_replay: bool = False
    forbidden: tuple[str, ...] = field(default=())
    # replay.credentials header NAMES per target role (values are env:VAR refs and never read here)
    replay_credential_headers: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    # -- captures ---------------------------------------------------------------------------
    def endpoint_captures(self, f: Finding) -> dict[str, list[CaptureRow]]:
        """Stored (non-replay) captures of the finding's endpoint, by role."""
        out: dict[str, list[CaptureRow]] = {}
        for row in self.repo.list_captures(self.project_id):
            k = endpoint_key(row)
            if k.method != f.method:
                continue
            if f.kind == "diff" and f"{k.host}{k.path_template}" != f.endpoint:
                continue
            if f.kind == "replay" and (row.endpoint_identity or "") != f.endpoint:
                continue
            out.setdefault(row.role_label, []).append(row)
        return out

    def template_for(self, f: Finding, captures: Mapping[str, Sequence[CaptureRow]] | None = None) -> Templates:
        row: CaptureRow | None = None
        role_label = f.compared_role
        if f.kind == "passive":
            captures = {}
            ids = f.source.capture_ids
            row = self.repo.get_capture(self.project_id, ids[0]) if ids else None
            role_label = row.role_label if row is not None else f.baseline_role.split(",")[0]
        captures = captures if captures is not None else self.endpoint_captures(f)
        if f.kind == "replay" and isinstance(f.source, dict) and f.source.get("baseline_capture_id"):
            row = self.repo.get_capture(self.project_id, int(f.source["baseline_capture_id"]))
        if row is None:
            for role in (f.compared_role, f.baseline_role):
                if captures.get(role):
                    row = captures[role][0]
                    break
        unauth = is_unauthenticated(role_label, self.unauth_roles)
        if row is None:
            # diff endpoints and v1.3 JS leads (no capture behind them) carry `host/path`
            js_lead = f.kind == "passive" and not f.source.capture_ids and "/" in f.endpoint
            host = f.endpoint.split("/", 1)[0] if f.kind == "diff" or js_lead else ""
            inp = TemplateInput(method=f.method, url=f"https://{host}" if host else "",
                                path_template=path_of(f.endpoint.partition("::")[0]) or "/",
                                graphql_operation=f.operation, role=role_label, unauthenticated=unauth,
                                forbidden=self.forbidden)
        else:
            creds = tuple(n for n, _ in row.request_headers if n.lower() in self.credential_headers)
            if f.kind == "replay" and self.replay_credential_headers.get(f.compared_role):
                creds = self.replay_credential_headers[f.compared_role]  # what replay actually injects
            ctype = next((v for n, v in row.request_headers if n.lower() == "content-type"), "")
            inp = TemplateInput(method=row.method, url=row.url, path_template=row.path, query_keys=row.query_keys,
                                request_key_paths=row.request_key_paths, content_type=ctype,
                                graphql_operation=row.graphql_operation, credential_headers=creds,
                                role=role_label, unauthenticated=unauth, forbidden=self.forbidden)
        return build_templates(inp, self.redactor)

    def linkage(self, f: Finding, captures: Mapping[str, Sequence[CaptureRow]] | None = None) -> dict[str, Any]:
        """Concrete-resource-hash linkage across the finding's two auth contexts (keyed prefixes only)."""
        if f.kind == "replay":
            src = f.source if isinstance(f.source, dict) else {}
            return {"resource_ref": _ref(f.resource_hash),
                    "baseline_capture_linked": bool(src.get("baseline_capture_id")),
                    "replay_capture_stored": bool(src.get("capture_id"))}
        captures = captures if captures is not None else self.endpoint_captures(f)
        sets = {r: sorted({c.concrete_resource_hash for c in captures.get(r, ()) if c.concrete_resource_hash})
                for r in (f.baseline_role, f.compared_role)}
        a, b = (set(sets[f.baseline_role]), set(sets[f.compared_role]))
        shared = sorted(a & b)
        return {
            "per_role": {r: {"distinct": len(v), "refs": [_ref(h) for h in v[:3]]} for r, v in sets.items()},
            "shared_count": len(shared),
            "shared_refs": [_ref(h) for h in shared[:3]],
        }


# --- Layer 1: status -------------------------------------------------------------------------

V13_CATEGORIES = ("surface", "js")


def status_data(ctx: Context, findings: Sequence[Finding], passive: PassiveView | None = None) -> dict[str, Any]:
    """`passive` adds the v1.2 `by_category` / `passive` keys (only when there is something to say,
    so v1.1 outputs stay byte-identical for projects without passive findings)."""
    repo, pid = ctx.repo, ctx.project_id
    roles = repo.role_counts(pid)
    by_priority: dict[str, dict[str, int]] = {p: {"total": 0, "unreviewed": 0} for p in PRIORITIES}
    for f in findings:
        bucket = by_priority.setdefault(f.review_priority, {"total": 0, "unreviewed": 0})
        bucket["total"] += 1
        bucket["unreviewed"] += 0 if f.reviewed else 1
    unreviewed = sum(1 for f in findings if not f.reviewed)
    top = [{"finding_id": f.finding_id, "review_priority": f.review_priority}
           for f in findings if not f.reviewed and f.review_priority in ("R0", "R1")][:TOP_REFS]
    runs = repo.list_replay_runs(pid)
    replay: dict[str, Any]
    if not ctx.include_replay:
        replay = {"hidden": True, "runs": len(runs)}
    else:
        last = runs[-1] if runs else None
        replay = {
            "hidden": False, "runs": len(runs), "sent": sum(int(r["sent"]) for r in runs),
            "findings": sum(1 for f in findings if f.kind == "replay"),
            "last_run": None if last is None else {
                "id": last["id"], "source_role": last["source_role"], "target_role": last["target_role"],
                "sent": last["sent"], "refused": last["refused"], "errors": last["errors"],
                "stop_reason": last["stop_reason"]},
        }
    data: dict[str, Any] = {
        "schema": STATUS_SCHEMA, "project": ctx.project,
        "roles": roles, "requests": sum(roles.values()), "endpoints": len(repo.list_endpoints(pid)),
        "findings": {"total": len(findings), "unreviewed": unreviewed, "reviewed": len(findings) - unreviewed,
                     "by_priority": by_priority},
        "top_unreviewed": top, "replay": replay, "note": PRIORITY_NOTE,
    }
    if passive is not None and passive.visible(findings):
        # v1.3 categories (surface, js) are listed only when they have findings or were asked for, so
        # v1.2 outputs stay byte-identical for projects without them
        asked = set(passive.categories or ())
        by_cat: dict[str, dict[str, int]] = {c: {"total": 0, "unreviewed": 0} for c in CATEGORIES
                                             if c not in V13_CATEGORIES or c in asked}
        for f in findings:
            b = by_cat.setdefault(f.category, {"total": 0, "unreviewed": 0})
            b["total"] += 1
            b["unreviewed"] += 0 if f.reviewed else 1
        top_passive = [{"finding_id": f.finding_id, "review_priority": f.review_priority,
                        "finding_type": f.classification}
                       for f in findings if f.kind == "passive" and not f.reviewed and f.confidence == "high"]
        data["by_category"] = by_cat
        data["passive"] = {
            "categories": list(passive.categories) if passive.categories else ["all"],
            "min_confidence": passive.min_confidence,
            "hidden_below_min_confidence": passive.hidden,
            "omitted_by_type_cap": passive.result.omitted_by_type,
            "captures_without_facts": passive.result.captures_without_facts,
            "top_unreviewed_high": top_passive[:TOP_REFS],
            "note": PASSIVE_NOTE,
        }
    return data


def render_status_text(d: Mapping[str, Any]) -> str:
    roles = d["roles"]
    fnd = d["findings"]
    lines = [
        f"project {d['project']}: {len(roles)} roles, {d['requests']} requests, {d['endpoints']} endpoints",
        "roles: " + (", ".join(f"{r} {n}" for r, n in roles.items()) or "none"),
        f"findings: {fnd['total']} ({fnd['unreviewed']} unreviewed, {fnd['reviewed']} reviewed)",
        "priority (total/unreviewed): " + "  ".join(
            f"{p} {v['total']}/{v['unreviewed']}" for p, v in fnd["by_priority"].items()),
        "top unreviewed R0/R1: " + (" ".join(f"{t['finding_id']}({t['review_priority']})"
                                             for t in d["top_unreviewed"]) or "none"),
    ]
    if "passive" in d:
        ps = d["passive"]
        lines.append("categories (total/unreviewed): " + "  ".join(
            f"{c} {v['total']}/{v['unreviewed']}" for c, v in d["by_category"].items()))
        hidden = f"; {ps['hidden_below_min_confidence']} below {ps['min_confidence']} confidence hidden" \
            if ps["hidden_below_min_confidence"] else ""
        lines.append("top unreviewed passive (high confidence): " + (" ".join(
            f"{t['finding_id']}({t['finding_type']})" for t in ps["top_unreviewed_high"]) or "none") + hidden)
        if ps["captures_without_facts"]:
            lines.append(f"passive: {ps['captures_without_facts']} captures were imported before v1.2; re-import "
                         "them for parameter, reflection, cookie, JWT and exposure signals")
    rp = d["replay"]
    if rp["hidden"]:
        if rp["runs"]:
            lines.append(f"replay: {rp['runs']} runs stored (hidden; add --include-replay)")
    else:
        last = rp["last_run"]
        tail = ""
        if last is not None:
            tail = (f"; last run {last['id']} {last['source_role']} -> {last['target_role']}: sent {last['sent']}, "
                    f"refused {last['refused']}, errors {last['errors']}"
                    + (f", stopped: {last['stop_reason']}" if last["stop_reason"] else ""))
        lines.append(f"replay: {rp['runs']} runs, {rp['sent']} sent, {rp['findings']} replay findings{tail}")
    lines.append(f"next: trafficdiff export -p {d['project']} --profile claude | trafficdiff show <finding_id> "
                 f"-p {d['project']}")
    lines.append(d["note"])
    return guard("\n".join(lines))


def render_status_json(d: Mapping[str, Any]) -> str:
    """Compact (single line): Layer 1 is meant to cost as few tokens as possible."""
    return guard(json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


# --- Layer 2: Claude briefing ------------------------------------------------------------------

def _signals_only(f: Finding) -> list[str]:
    return [s for s in f.signal_types if s not in ("structural_anomaly", "informational_observation")]


def passive_record(f: Finding) -> dict[str, Any]:
    p = f.source
    note = f.note if f.note is None or len(f.note) <= EXPORT_NOTE_LEN else f.note[:EXPORT_NOTE_LEN] + "..."
    return {
        "finding_id": f.finding_id, "review_priority": f.review_priority, "kind": "passive",
        "category": p.category, "finding_type": p.finding_type, "confidence": p.confidence,
        "method": f.method, "endpoint": f.endpoint, "name": p.name, "detail": p.detail,
        "roles": list(p.roles), "occurrences": f.occurrence_count, "reviewed": f.reviewed, "note": note,
        "verify": p.verify_hint,
    }


def briefing_record(ctx: Context, f: Finding) -> dict[str, Any]:
    if f.kind == "passive":
        return passive_record(f)
    captures = ctx.endpoint_captures(f)
    paths = [safe_json_path(p) for p in f.diff_paths]
    link = ctx.linkage(f, captures)
    if f.kind == "diff":
        resources: dict[str, Any] = {r: v["distinct"] for r, v in link["per_role"].items()}
        resources["shared"] = link["shared_count"]
    else:
        resources = {"resource_ref": link["resource_ref"], "baseline_linked": link["baseline_capture_linked"]}
    note = f.note if f.note is None or len(f.note) <= EXPORT_NOTE_LEN else f.note[:EXPORT_NOTE_LEN] + "..."
    return {
        "finding_id": f.finding_id, "review_priority": f.review_priority, "kind": f.kind,
        "method": f.method, "endpoint": f.endpoint, "tags": list(f.tags),
        "roles": {"baseline": f.baseline_role, "compared": f.compared_role},
        "status": {"baseline": f.baseline_status, "compared": f.compared_status},
        "classification": f.classification, "confidence": f.confidence,
        "signal_types": _signals_only(f),
        "evidence_paths": paths[:EXPORT_PATHS], "more_paths": max(0, len(paths) - EXPORT_PATHS),
        "occurrences": f.occurrence_count, "reviewed": f.reviewed, "note": note,
        "resources": resources, "verify_curl": ctx.template_for(f, captures).curl,
    }


def pick(selected: Sequence[Finding], limit: int) -> tuple[list[Finding], list[Finding]]:
    """Priority order, but passive findings take at most PASSIVE_SHARE of the slots while authorization
    findings are waiting (they may fill slots authorization findings cannot use)."""
    n_authz = sum(1 for f in selected if f.kind != "passive")
    passive_cap = max(int(limit * PASSIVE_SHARE), limit - n_authz)
    shown: list[Finding] = []
    rest: list[Finding] = []
    n_passive = 0
    for f in selected:
        if len(shown) >= limit or (f.kind == "passive" and n_passive >= passive_cap):
            rest.append(f)
            continue
        n_passive += f.kind == "passive"
        shown.append(f)
    return shown, rest


def briefing_data(ctx: Context, all_findings: Sequence[Finding], selected: Sequence[Finding], limit: int,
                  filters: Mapping[str, Any]) -> dict[str, Any]:
    shown, rest = pick(selected, limit)
    remaining = {p: sum(1 for f in rest if f.review_priority == p) for p in PRIORITIES}
    return {
        "schema": BRIEFING_SCHEMA, "project": ctx.project, "note": f"{PRIORITY_NOTE} {VERDICT_NOTE}",
        "template_note": TEMPLATE_NOTE, "filters": dict(filters),
        "totals": {"findings": len(all_findings), "matched": len(selected), "shown": len(shown),
                   "unreviewed": sum(1 for f in all_findings if not f.reviewed)},
        "findings": [briefing_record(ctx, f) for f in shown],
        "truncated": None if not rest else {
            "remaining": len(rest), "by_priority": remaining,
            "hint": f"expand with --limit {len(selected)}, or narrow with --priority R0,R1 / --unreviewed-only",
        },
    }


def _status_pair(rec: Mapping[str, Any]) -> str:
    s = rec["status"]
    b = "-" if s["baseline"] is None else s["baseline"]
    c = "-" if s["compared"] is None else s["compared"]
    return f"{rec['roles']['baseline']} {b} vs {rec['roles']['compared']} {c}"


def render_briefing_md(d: Mapping[str, Any]) -> str:
    t = d["totals"]
    filt = ", ".join(f"{k} {v}" for k, v in d["filters"].items() if v) or "none"
    out = [f"# TrafficDiff briefing: {d['project']}", "", d["note"], "",
           f"Showing {t['shown']} of {t['matched']} matching findings ({t['findings']} total, "
           f"{t['unreviewed']} unreviewed). Filters: {filt}. Details: `trafficdiff show <finding_id> "
           f"-p {d['project']}`.", ""]
    if not d["findings"]:
        out.append("No findings match.")
    for i, r in enumerate(d["findings"], 1):
        if r["kind"] == "passive":
            review = "reviewed" if r["reviewed"] else "open"
            out.append(f"## {i}. {r['finding_id']} {r['review_priority']} {r['method']} {r['endpoint']}")
            out.append(f"- {r['finding_type']} ({r['category']}, {r['confidence']}); `{r['name']}`; "
                       f"roles {','.join(r['roles'])}; x{r['occurrences']}; {review}")
            out.append(f"- {r['detail']}")
            if r["note"]:
                out.append(f"- note: {r['note']}")
            out += [f"- verify: {r['verify']}", ""]
            continue
        tags = ",".join(r["tags"]) or "-"
        review = "reviewed" if r["reviewed"] else "open"
        out.append(f"## {i}. {r['finding_id']} {r['review_priority']} {r['method']} {r['endpoint']}")
        conf = f"/{r['confidence']}" if r["confidence"] != "-" else ""
        out.append(f"- tags {tags}; {_status_pair(r)}; {r['classification']}{conf}; x{r['occurrences']}; {review}")
        paths = ", ".join(r["evidence_paths"]) or "-"
        more = f" (+{r['more_paths']} more)" if r["more_paths"] else ""
        out.append(f"- signals {', '.join(r['signal_types']) or '-'}; paths {paths}{more}")
        res = r["resources"]
        out.append("- resources " + ", ".join(f"{k} {v}" for k, v in res.items()))
        if r["note"]:
            out.append(f"- note: {r['note']}")
        out += ["```sh", r["verify_curl"], "```", ""]
    if d["truncated"]:
        tr = d["truncated"]
        counts = ", ".join(f"{p} {n}" for p, n in tr["by_priority"].items() if n)
        out.append(f"... {tr['remaining']} more findings not shown ({counts}); {tr['hint']}.")
    out.append(d["template_note"])
    return guard("\n".join(out).rstrip() + "\n")


def render_briefing_json(d: Mapping[str, Any]) -> str:
    """Compact JSON (token-efficient); one finding per line for readability in diffs."""
    head = {k: v for k, v in d.items() if k != "findings"}
    rows = ",\n".join(json.dumps(f, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for f in d["findings"])
    text = json.dumps(head, sort_keys=True, separators=(",", ":"), ensure_ascii=False)[:-1]
    text += ',"findings":[\n' + rows + "\n]}" if rows else ',"findings":[]}'
    return guard(text) + "\n"


# --- Layer 3: show ---------------------------------------------------------------------------

def shape(value: Any) -> Any:
    """Structure only: every leaf value becomes its JSON type name; ID / email keys become `<KEY>`."""
    budget = [SHAPE_NODES]

    def key(k: str) -> str:
        return "<KEY>" if (_is_id(k) or EMAIL_RE.fullmatch(k) or len(k) > 64) else k

    def walk(v: Any, depth: int) -> Any:
        budget[0] -= 1
        if budget[0] < 0 or depth > SHAPE_DEPTH:
            return "..."
        if isinstance(v, dict):
            items = sorted(v.items(), key=lambda kv: str(kv[0]))
            out = {key(str(k)): walk(x, depth + 1) for k, x in items[:SHAPE_KEYS]}
            if len(items) > SHAPE_KEYS:
                out["..."] = f"+{len(items) - SHAPE_KEYS} keys"
            return out
        if isinstance(v, list):
            return [walk(v[0], depth + 1)] if v else []
        if isinstance(v, bool):
            return "boolean"
        if isinstance(v, int | float):
            return "number"
        if v is None:
            return "null"
        return "string"

    return walk(value, 0)


def _side_view(side: Any) -> dict[str, Any] | None:
    if not isinstance(side, dict):
        return None
    body = side.get("body")
    if isinstance(body, dict | list):
        structure: Any = shape(body)
    elif body in (None, ""):
        structure = None
    else:
        structure = f"non-JSON body ({len(str(body))} chars)"
    return {"status": side.get("status"), "header_names": side.get("headers") or [], "structure": structure}


def _capture_view(row: CaptureRow | None) -> dict[str, Any] | None:
    if row is None:
        return None
    try:
        body: Any = json.loads(row.response_body) if row.response_body else None
    except ValueError:
        body = row.response_body
    return _side_view({"status": row.status_code, "headers": sorted({n.lower() for n, _ in row.response_headers}),
                       "body": body})


def exchange_of(row: CaptureRow) -> CapturedExchange:
    return CapturedExchange(
        method=row.method, url=row.url, host=row.host, path=row.path, query_keys=row.query_keys,
        status_code=row.status_code, request_headers=row.request_headers,
        response_headers=row.response_headers, response_mime=row.response_mime,
        response_body=row.response_body, graphql_operation=row.graphql_operation,
        request_key_paths=row.request_key_paths, concrete_resource_hash=row.concrete_resource_hash,
        jwt_metadata=row.jwt_metadata,
    )


_SUMMARY_PATH = re.compile(r"( at )(\S+)")


def _differences(f: Finding) -> list[str]:
    if f.kind == "replay":
        src = f.source if isinstance(f.source, dict) else {}
        return [f"baseline comparison: {src.get('baseline_comparison') or '-'}",
                f"structure comparison: {src.get('structure_comparison') or '-'}",
                f"response observation: {src.get('response_observation') or '-'}",
                f"response bytes: {src.get('response_bytes', 0)}"
                + (" (truncated)" if src.get("truncated") else "")
                + (f", redirect hops: {src['redirect_hops']}" if src.get("redirect_hops") else "")]
    summary = f.source.diff_summary if f.source is not None else ""
    items = [s for s in summary.split("; ") if s]
    return [_SUMMARY_PATH.sub(lambda m: m.group(1) + safe_json_path(m.group(2)), s) for s in items[:40]] + (
        [f"... +{len(items) - 40} more"] if len(items) > 40 else [])


def _observations(ctx: Context, f: Finding, captures: Mapping[str, Sequence[CaptureRow]]) -> list[dict[str, Any]]:
    contexts = {role: [exchange_of(r) for r in rows] for role, rows in captures.items()}
    if f.kind == "replay" and isinstance(f.source, dict) and f.source.get("capture_id"):
        row = ctx.repo.get_capture(ctx.project_id, int(f.source["capture_id"]))
        if row is not None:
            contexts.setdefault(f"{f.compared_role} (replay)", []).append(exchange_of(row))
    if not contexts:
        return []
    obs = passive_observations(contexts, ctx.unauth_roles, ctx.credential_headers)
    return [o.to_dict() for o in obs]


def show_passive_data(ctx: Context, f: Finding) -> dict[str, Any]:
    p = f.source
    sample = ctx.repo.get_capture(ctx.project_id, p.capture_ids[0]) if p.capture_ids else None
    obs: list[dict[str, Any]] = []
    if p.method != "*":
        obs = _observations(ctx, f, ctx.endpoint_captures(f))
    return {
        "schema": SHOW_SCHEMA, "project": ctx.project, "finding_id": f.finding_id, "kind": "passive",
        "review_priority": f.review_priority, "category": p.category, "finding_type": p.finding_type,
        "confidence": p.confidence, "method": f.method, "endpoint": f.endpoint, "name": p.name,
        "detail": p.detail, "evidence": p.evidence, "roles": list(p.roles), "occurrences": f.occurrence_count,
        "sample_capture_ids": list(p.capture_ids),
        "sample_response": _capture_view(sample),
        "passive_observations": obs,
        "review": {"reviewed": f.reviewed, "reviewed_at": f.reviewed_at, "note": f.note},
        "verify": p.verify_hint,
        "verification_template": ctx.template_for(f).to_dict(),
        "limitations": PASSIVE_LIMITATIONS, "note": f"{PRIORITY_NOTE} {VERDICT_NOTE}",
    }


def render_show_passive_text(d: Mapping[str, Any]) -> str:
    rev = d["review"]
    lines = [
        f"finding {d['finding_id']} (passive) {d['review_priority']} {d['method']} {d['endpoint']}",
        f"type: {d['finding_type']} ({d['category']}); confidence: {d['confidence']}; name: {d['name']}",
        f"roles: {', '.join(d['roles']) or '-'}; seen x{d['occurrences']}; sample captures: "
        + (" ".join(f"#{i}" for i in d["sample_capture_ids"]) or "-"),
        "review: " + (f"reviewed at {rev['reviewed_at']}" if rev["reviewed"] else "open")
        + (f"; note: {rev['note']}" if rev["note"] else ""),
        "", f"signal: {d['detail']}", "evidence (value-free):",
        *(f"  {k}: {', '.join(v)}" for k, v in d["evidence"].items()),
    ]
    v = d["sample_response"]
    if v is not None:
        lines += ["", "sample response (values replaced by JSON types):",
                  f"  status {v['status']}, headers {', '.join(v['header_names']) or '-'}",
                  f"  {_json_compact(v['structure'])}"]
    if d["passive_observations"]:
        lines += ["", "passive observations:"]
        lines += [f"  - [{o['review_priority']}] {o['check']} {o['endpoint']} ({', '.join(o['auth_contexts'])})"
                  + (f": {o['detail']}" if o["detail"] else "") for o in d["passive_observations"]]
    tpl = d["verification_template"]
    lines += ["", f"verify: {d['verify']}", "", "verification template (curl):", tpl["curl"], "",
              tpl["note"], d["limitations"], d["note"]]
    return guard("\n".join(lines) + "\n")


def show_data(ctx: Context, f: Finding) -> dict[str, Any]:
    if f.kind == "passive":
        return show_passive_data(ctx, f)
    captures = ctx.endpoint_captures(f)
    if f.kind == "diff":
        try:
            ev = json.loads(f.source.redacted_evidence) if f.source.redacted_evidence else {}
        except ValueError:
            ev = {}
        views = {"baseline": _side_view(ev.get("a")) if isinstance(ev, dict) else None,
                 "compared": _side_view(ev.get("b")) if isinstance(ev, dict) else None}
        limitations = f.source.limitations
        runs: list[dict[str, Any]] = []
    else:
        src = f.source
        base = ctx.repo.get_capture(ctx.project_id, int(src["baseline_capture_id"])) \
            if src.get("baseline_capture_id") else None
        rep = ctx.repo.get_capture(ctx.project_id, int(src["capture_id"])) if src.get("capture_id") else None
        views = {"baseline": _capture_view(base), "compared": _capture_view(rep)}
        limitations = REPLAY_NOTE
        runs = [{"run": r["run_id"], "seq": r["seq"]} for r in ctx.repo.list_replay_findings(ctx.project_id)
                if r["finding_id"] == f.finding_id][:10]
    tpl = ctx.template_for(f, captures)
    data: dict[str, Any] = {
        "schema": SHOW_SCHEMA, "project": ctx.project, "finding_id": f.finding_id, "kind": f.kind,
        "review_priority": f.review_priority, "method": f.method, "endpoint": f.endpoint,
        "operation": f.operation, "tags": list(f.tags),
        "roles": {"baseline": f.baseline_role, "compared": f.compared_role},
        "status": {"baseline": f.baseline_status, "compared": f.compared_status},
        "classification": f.classification, "confidence": f.confidence,
        "signal_types": list(f.signal_types), "diff_paths": [safe_json_path(p) for p in f.diff_paths],
        "differences": _differences(f), "structure": views,
        "passive_observations": _observations(ctx, f, captures),
        "resource_linkage": ctx.linkage(f, captures),
        "occurrences": f.occurrence_count,
        "review": {"reviewed": f.reviewed, "reviewed_at": f.reviewed_at, "note": f.note},
        "verification_template": tpl.to_dict(),
        "limitations": limitations, "note": f"{PRIORITY_NOTE} {VERDICT_NOTE}",
    }
    if f.kind == "diff":
        data["first_seen_at"], data["last_seen_at"] = f.source.first_seen_at, f.source.last_seen_at
    else:
        data["replay_runs"] = runs
    return data


def render_show_json(d: Mapping[str, Any]) -> str:
    return guard(json.dumps(d, indent=2, sort_keys=True, ensure_ascii=False)) + "\n"


def _json_compact(v: Any) -> str:
    return json.dumps(v, sort_keys=True, ensure_ascii=False)


def render_show_text(d: Mapping[str, Any]) -> str:
    if d["kind"] == "passive":
        return render_show_passive_text(d)
    s, r = d["status"], d["roles"]
    rev = d["review"]
    lines = [
        f"finding {d['finding_id']} ({d['kind']}) {d['review_priority']} {d['method']} {d['endpoint']}",
        f"tags: {', '.join(d['tags']) or '-'}",
        f"roles: baseline {r['baseline']} ({s['baseline'] if s['baseline'] is not None else '-'}) vs compared "
        f"{r['compared']} ({s['compared'] if s['compared'] is not None else '-'})",
        f"classification: {d['classification']}" + (f" / {d['confidence']}" if d["confidence"] != "-" else "")
        + f"; signals: {', '.join(d['signal_types']) or '-'}; seen x{d['occurrences']}",
        "review: " + (f"reviewed at {rev['reviewed_at']}" if rev["reviewed"] else "open")
        + (f"; note: {rev['note']}" if rev["note"] else ""),
        "", "differences:", *(f"  - {x}" for x in d["differences"] or ["none recorded"]),
        "", "structure (values replaced by JSON types):",
    ]
    for side in ("baseline", "compared"):
        v = d["structure"][side]
        if v is None:
            lines.append(f"  {side}: not available")
            continue
        lines.append(f"  {side}: status {v['status']}, headers {', '.join(v['header_names']) or '-'}")
        lines.append(f"    {_json_compact(v['structure'])}")
    link = d["resource_linkage"]
    lines += ["", "resource linkage (keyed hash prefixes):"]
    if "per_role" in link:
        for role, info in link["per_role"].items():
            lines.append(f"  {role}: {info['distinct']} distinct {' '.join(info['refs'])}".rstrip())
        lines.append(f"  shared across roles: {link['shared_count']} {' '.join(link['shared_refs'])}".rstrip())
    else:
        lines.append(f"  resource {link['resource_ref'] or '-'}; baseline capture linked: "
                     f"{'yes' if link['baseline_capture_linked'] else 'no'}")
    lines += ["", "passive observations:"]
    lines += [f"  - [{o['review_priority']}] {o['check']} {o['endpoint']} ({', '.join(o['auth_contexts'])})"
              + (f": {o['detail']}" if o["detail"] else "") for o in d["passive_observations"]] or ["  none"]
    tpl = d["verification_template"]
    lines += ["", "verification template (curl):", tpl["curl"], "", "verification template (raw HTTP):",
              tpl["http"].rstrip("\n"), "", tpl["note"], d["limitations"], d["note"]]
    return guard("\n".join(lines) + "\n")


def find_one(findings: Iterable[Finding], finding_id: str) -> Finding | None:
    if not FINDING_ID_RE.match(finding_id):
        return None
    return next((f for f in findings if f.finding_id == finding_id), None)
