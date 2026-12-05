"""Passive review signals: neutral pointers for manual review, never findings or verdicts.

Two signals, both computed from already captured traffic (zero requests sent):

Cross-role identifier overlap
  At import, before Phase A redaction, identifier values are extracted from each
  response body in memory: UUIDs, email addresses, configured literal markers and
  high-entropy tokens (values under sensitive keys and JWTs are skipped). Only a
  keyed hash, HMAC-SHA256(per-project random key, kind:value), and a value-free
  JSON path are stored; the raw value is never written to SQLite or a report.
  The signal lists every identifier seen in a Role A 2xx response that also
  appears in a Role B 2xx response body, referenced by a short hash prefix.

Mass assignment surface indicator
  Endpoints are grouped into resource families (host + path template with
  trailing `{id}` segments dropped: `GET /api/users/{id}`, `PATCH /api/users/{id}`
  and `POST /api/users` are one family). For each family with at least one
  captured POST/PUT/PATCH, sensitive-looking fields (`role`, `isAdmin`, `plan`,
  `tenantId`, ...) returned by 2xx GET responses are listed together with whether
  any captured write body already sends that key. Request bodies are never
  stored; only their key paths, derived after Phase A redaction, are.

Both signals are context for a human reviewer. They are not stored as findings,
never change structural classification, and never claim exploitability.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl

from trafficdiff.config import DEFAULT_MASS_ASSIGNMENT_FIELDS
from trafficdiff.inventory import GRAPHQL_SEPARATOR, ID_PLACEHOLDER, ExchangeLike, endpoint_key
from trafficdiff.normalizer import HEX_RE, UUID_RE
from trafficdiff.observations import NOTE as OBSERVATION_NOTE
from trafficdiff.observations import PassiveObservation
from trafficdiff.priority import PRIORITY_NOTE, R0, R1, R2, ReviewPriority, rank
from trafficdiff.redactor import BOUNDARY_RE, EMAIL_RE, JWT_RE, PART_NAME_RE

IdentifierKind = Literal["marker", "email", "uuid", "token"]
KIND_ORDER: tuple[IdentifierKind, ...] = ("marker", "email", "uuid", "token")
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})
MAX_IDENTIFIERS = 500       # per response body
MAX_KEY_PATHS = 200         # per request body
MAX_PATH_LEN = 200
MAX_DEPTH = 64
HASH_LEN = 32               # stored hex chars (128 bits)
REF_LEN = 12                # hex chars shown in reports

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
NOTE = (
    "Passive review signals only: pointers for manual review, not findings, and say nothing "
    "about exploitability. Identifier values are never shown; `ref` is a keyed hash prefix."
)
OVERLAP_NOTE = (
    "Identifier seen in a Role A 2xx response also appears in a Role B 2xx response body. "
    "Shared or public identifiers (same tenant, public profiles) also match; review whether "
    "Role B is expected to see it."
)
MASS_NOTE = (
    "Sensitive-looking field returned by GET in a resource family that accepts writes. "
    "Candidate for manual write-access review only."
)


# --- identifier extraction (in memory, pre-redaction) -------------------------------------

@dataclass(frozen=True, slots=True, order=True)
class Identifier:
    kind: IdentifierKind
    value: str  # raw value: in memory only, never persisted or rendered
    path: str


def _entropy(text: str) -> float:
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_high_entropy_token(text: str) -> bool:
    """16-128 chars of [A-Za-z0-9_-], letters and digits mixed, >= 3 bits/char."""
    return bool(
        _TOKEN_RE.match(text)
        and any(c.isdigit() for c in text)
        and any(c.isalpha() for c in text)
        and not text.startswith("eyJ")
        and _entropy(text) >= 3.0
    )


def safe_key(key: str, markers: Sequence[str] = ()) -> str:
    """A key name fit for storage in a path: identifiers in keys become placeholders."""
    for m in markers:
        key = key.replace(m, "[MARKER]")
    key = JWT_RE.sub("[JWT]", key)
    key = EMAIL_RE.sub("[EMAIL]", key)
    key = UUID_RE.sub("[UUID]", key)
    key = HEX_RE.sub("[HEX_ID]", key)
    if is_high_entropy_token(key):
        key = "[TOKEN]"
    return key.replace("\n", " ")[:MAX_PATH_LEN]


def _child(path: str, key: str, markers: Sequence[str]) -> str:
    return f"{path}.{safe_key(key, markers)}"[:MAX_PATH_LEN]


def extract_identifiers(
    body: str | None,
    markers: Sequence[str] = (),
    is_sensitive_key: Callable[[str], bool] = lambda _k: False,
) -> list[Identifier]:
    """Identifier values in a raw response body, with value-free JSON paths."""
    if not body:
        return []
    found: set[Identifier] = set()

    def scan(text: str, path: str, whole_value: bool) -> None:
        hit = False
        for marker in markers:
            if marker in text:
                found.add(Identifier("marker", marker, path))
                hit = True
        text_wo_jwt = JWT_RE.sub(" ", text)
        for m in EMAIL_RE.finditer(text_wo_jwt):
            found.add(Identifier("email", m.group(0).lower(), path))
            hit = True
        for m in UUID_RE.finditer(text_wo_jwt):
            found.add(Identifier("uuid", m.group(0).lower(), path))
            hit = True
        if whole_value and not hit and is_high_entropy_token(text):
            found.add(Identifier("token", text, path))

    def walk(value: Any, path: str, depth: int) -> None:
        if depth > MAX_DEPTH or len(found) >= MAX_IDENTIFIERS:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                if is_sensitive_key(k):
                    continue
                scan(k, path, whole_value=False)
                walk(v, _child(path, k, markers), depth + 1)
        elif isinstance(value, list):
            for v in value:
                walk(v, f"{path}[]"[:MAX_PATH_LEN], depth + 1)
        elif isinstance(value, str):
            scan(value, path, whole_value=True)

    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, dict | list):
        try:
            walk(data, "$", 0)
        except RecursionError:
            pass
    else:
        scan(body, "$", whole_value=False)
    return sorted(found)[:MAX_IDENTIFIERS]


def hash_identifier(key: bytes, kind: str, value: str) -> str:
    return hmac.new(key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:HASH_LEN]


def hashed_sightings(key: bytes, identifiers: Iterable[Identifier]) -> list[tuple[str, str, str]]:
    """(kind, id_hash, json_path) triples ready for storage."""
    return sorted({(i.kind, hash_identifier(key, i.kind, i.value), i.path) for i in identifiers})


# --- key paths (structure only) ----------------------------------------------------------------

def json_key_paths(data: Any, markers: Sequence[str] = ()) -> tuple[str, ...]:
    """Every object key path, arrays as `[]`: {"a": {"b": 1}, "c": [{"d": 2}]} -> $.a $.a.b $.c $.c[].d"""
    out: set[str] = set()

    def walk(value: Any, path: str, depth: int) -> None:
        if depth > MAX_DEPTH or len(out) >= MAX_KEY_PATHS:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                child = _child(path, k, markers)
                out.add(child)
                walk(v, child, depth + 1)
        elif isinstance(value, list):
            for v in value:
                walk(v, f"{path}[]"[:MAX_PATH_LEN], depth + 1)

    try:
        walk(data, "$", 0)
    except RecursionError:
        pass
    return tuple(sorted(out)[:MAX_KEY_PATHS])


def body_key_paths(body: str | None, mime: str = "") -> tuple[str, ...]:
    """Key paths of an (already redacted) request body: JSON, form or multipart. Never values."""
    if not body:
        return ()
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, dict | list):
        return json_key_paths(data)
    if "multipart/" in mime.lower() and BOUNDARY_RE.search(mime):
        names = {m.group(1) for m in PART_NAME_RE.finditer(body)}
    elif "=" in body:
        names = {k for k, _ in parse_qsl(body.strip(), keep_blank_values=True)}
    else:
        return ()
    return tuple(sorted(_child("$", n, ()) for n in names if n)[:MAX_KEY_PATHS])


def leaf_name(path: str) -> str:
    """Normalized last key of a path: `$.user[role]` -> `role`, `$.data.isAdmin` -> `isadmin`."""
    parts = [p for p in re.split(r"[.\[\]]+", path) if p and p != "$"]
    return re.sub(r"[^a-z0-9]", "", parts[-1].lower()) if parts else ""


# --- signal records --------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Sighting:
    role: str
    status_code: int
    endpoint: str
    kind: str
    id_hash: str
    json_path: str


@dataclass(frozen=True, slots=True)
class IdentifierOverlap:
    ref: str
    kind: str
    a_endpoints: tuple[str, ...]
    b_endpoints: tuple[str, ...]
    b_paths: tuple[str, ...]

    review_priority: ReviewPriority = R0  # 2xx identifier overlap across auth contexts

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": "cross_role_identifier_overlap",
            "review_priority": self.review_priority,
            "ref": self.ref,
            "kind": self.kind,
            "role_a_endpoints": list(self.a_endpoints),
            "role_b_endpoints": list(self.b_endpoints),
            "role_b_paths": list(self.b_paths),
        }


@dataclass(frozen=True, slots=True)
class MassAssignmentCandidate:
    family: str
    field_path: str
    read_endpoints: tuple[str, ...]
    write_endpoints: tuple[str, ...]
    sent_in_write: bool

    @property
    def review_priority(self) -> ReviewPriority:
        """R1: write surface not yet exercised for this field; R2: already sent in a write body."""
        return R2 if self.sent_in_write else R1

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": "mass_assignment_surface",
            "review_priority": self.review_priority,
            "family": self.family,
            "field": self.field_path,
            "read_endpoints": list(self.read_endpoints),
            "write_endpoints": list(self.write_endpoints),
            "observed_in_write_body": self.sent_in_write,
        }


@dataclass(frozen=True, slots=True)
class ReviewSignals:
    role_a: str
    role_b: str
    overlaps: tuple[IdentifierOverlap, ...] = ()
    mass_assignment: tuple[MassAssignmentCandidate, ...] = ()
    omitted: int = 0  # items dropped to fit an export budget
    observations: tuple[PassiveObservation, ...] = ()

    def __len__(self) -> int:
        return len(self.overlaps) + len(self.mass_assignment) + len(self.observations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "role_a": self.role_a,
            "role_b": self.role_b,
            "note": NOTE,
            "review_priority_note": PRIORITY_NOTE,
            "cross_role_identifier_overlap": [o.to_dict() for o in self.overlaps],
            "mass_assignment_surface": [c.to_dict() for c in self.mass_assignment],
            "passive_security_observations": [o.to_dict() for o in self.observations],
            "omitted": self.omitted,
        }


def endpoint_label(ex: ExchangeLike) -> str:
    k = endpoint_key(ex)
    q = f"?{','.join(k.query_keys)}" if k.query_keys else ""
    return f"{k.method} {k.host}{k.path_template}{q}"


def _ok(status: int) -> bool:
    return 200 <= status < 300


def identifier_overlap(
    sightings: Iterable[Sighting], role_a: str, role_b: str, ignored: frozenset[str] = frozenset()
) -> list[IdentifierOverlap]:
    """Identifiers in a Role A 2xx that also appear in a Role B 2xx; `ignored` = suppressed hashes."""
    a_eps: dict[tuple[str, str], set[str]] = defaultdict(set)
    b_eps: dict[tuple[str, str], set[str]] = defaultdict(set)
    b_paths: dict[tuple[str, str], set[str]] = defaultdict(set)
    for s in sightings:
        if not _ok(s.status_code) or s.id_hash in ignored:
            continue
        key = (s.kind, s.id_hash)
        if s.role == role_a:
            a_eps[key].add(s.endpoint)
        elif s.role == role_b:
            b_eps[key].add(s.endpoint)
            b_paths[key].add(s.json_path)
    out = [
        IdentifierOverlap(h[:REF_LEN], kind, tuple(sorted(a_eps[(kind, h)])),
                          tuple(sorted(b_eps[(kind, h)])), tuple(sorted(b_paths[(kind, h)])))
        for kind, h in a_eps.keys() & b_eps.keys()
    ]
    rank: dict[str, int] = {k: i for i, k in enumerate(KIND_ORDER)}
    return sorted(out, key=lambda o: (rank.get(o.kind, len(rank)), -len(o.b_endpoints), o.ref))


def resource_family(ex: ExchangeLike) -> str | None:
    """host + path template without trailing `{id}` segments; None for GraphQL operations."""
    k = endpoint_key(ex)
    if GRAPHQL_SEPARATOR in k.path_template:
        return None
    segments = [s for s in k.path_template.split("/") if s]
    while segments and segments[-1] == ID_PLACEHOLDER:
        segments.pop()
    return f"{k.host}/{'/'.join(segments)}"


def _normalized_fields(fields: Iterable[str]) -> frozenset[str]:
    return frozenset(re.sub(r"[^a-z0-9]", "", f.lower()) for f in fields)


def mass_assignment_candidates(
    exchanges: Iterable[Any],
    fields: Iterable[str] = DEFAULT_MASS_ASSIGNMENT_FIELDS,
) -> list[MassAssignmentCandidate]:
    """Sensitive GET response fields per resource family that also has captured writes."""
    wanted = _normalized_fields(fields)
    reads: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    write_eps: dict[str, set[str]] = defaultdict(set)
    write_leaves: dict[str, set[str]] = defaultdict(set)
    for ex in exchanges:
        family = resource_family(ex)
        if family is None:
            continue
        method = ex.method.upper()
        if method in WRITE_METHODS:
            write_eps[family].add(endpoint_label(ex))
            write_leaves[family].update(leaf_name(p) for p in getattr(ex, "request_key_paths", ()))
        elif method == "GET" and _ok(ex.status_code) and ex.response_body:
            try:
                data = json.loads(ex.response_body)
            except (ValueError, RecursionError):
                continue
            for path in json_key_paths(data):
                if leaf_name(path) in wanted:
                    reads[family][path].add(endpoint_label(ex))
    out = [
        MassAssignmentCandidate(
            family, path, tuple(sorted(eps)), tuple(sorted(write_eps[family])),
            leaf_name(path) in write_leaves[family],
        )
        for family, paths in reads.items() if family in write_eps
        for path, eps in paths.items()
    ]
    return sorted(out, key=lambda c: (rank(c.review_priority), c.family, c.field_path))


def build_signals(
    role_a: str,
    role_b: str,
    sightings: Iterable[Sighting],
    exchanges: Iterable[Any],
    fields: Iterable[str] = DEFAULT_MASS_ASSIGNMENT_FIELDS,
    ignored_hashes: frozenset[str] = frozenset(),
    observations: Iterable[PassiveObservation] = (),
) -> ReviewSignals:
    return ReviewSignals(
        role_a, role_b,
        tuple(identifier_overlap(sightings, role_a, role_b, ignored_hashes)),
        tuple(mass_assignment_candidates(exchanges, fields)),
        observations=tuple(sorted(observations, key=lambda o: rank(o.review_priority))),
    )


def keep_signals(signals: ReviewSignals, n: int) -> ReviewSignals:
    """Keep the n highest Review Priority items (R0 -> R3; ties: overlaps, mass assignment,
    passive observations, then list order). Lists keep their own order."""
    total = len(signals)
    if n >= total:
        return signals
    groups: tuple[Sequence[Any], ...] = (signals.overlaps, signals.mass_assignment, signals.observations)
    ranked = sorted((rank(item.review_priority), g, i) for g, items in enumerate(groups) for i, item in enumerate(items))
    keep = {(g, i) for _, g, i in ranked[:max(0, n)]}
    kept = [tuple(item for i, item in enumerate(items) if (g, i) in keep) for g, items in enumerate(groups)]
    return ReviewSignals(signals.role_a, signals.role_b, kept[0], kept[1],
                         signals.omitted + total - len(keep), observations=kept[2])


# --- rendering -------------------------------------------------------------------------------

def _cell(value: object) -> str:
    text = "-" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _list(items: Sequence[str], limit: int = 3) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def render_signals_md(signals: ReviewSignals, heading: str = "#") -> str:
    lines = [
        f"{heading} Review signals",
        "",
        f"Role A = `{_cell(signals.role_a)}`, Role B = `{_cell(signals.role_b)}`. {NOTE}",
        "",
        PRIORITY_NOTE,
        "",
        f"{heading}# Cross-role identifier overlap",
        "",
        OVERLAP_NOTE,
        "",
    ]
    if signals.overlaps:
        lines += ["| Priority | Ref | Kind | Role A endpoints | Role B endpoints | Role B paths |",
                  "|---|---|---|---|---|---|"]
        for o in signals.overlaps:
            lines.append("| " + " | ".join(_cell(v) for v in (
                o.review_priority, o.ref, o.kind, _list(o.a_endpoints), _list(o.b_endpoints), _list(o.b_paths))) + " |")
    else:
        lines.append("None observed.")
    lines += ["", f"{heading}# Mass assignment surface", "", MASS_NOTE, ""]
    if signals.mass_assignment:
        lines += ["| Priority | Family | Field | Read by | Writes | Seen in write body |", "|---|---|---|---|---|---|"]
        for c in signals.mass_assignment:
            lines.append("| " + " | ".join(_cell(v) for v in (
                c.review_priority, c.family, c.field_path, _list(c.read_endpoints), _list(c.write_endpoints),
                "yes" if c.sent_in_write else "no")) + " |")
    else:
        lines.append("None observed.")
    lines += ["", f"{heading}# Passive security observations", "", OBSERVATION_NOTE, ""]
    if signals.observations:
        lines += ["| Priority | Check | Endpoint / location | Auth contexts | Detail |", "|---|---|---|---|---|"]
        for p in signals.observations:
            lines.append("| " + " | ".join(_cell(v) for v in (
                p.review_priority, p.check, p.endpoint, _list(p.contexts, 6), p.detail)) + " |")
    else:
        lines.append("None observed.")
    if signals.omitted:
        lines += ["", f"{signals.omitted} signals omitted (budget)."]
    return "\n".join(lines) + "\n"


def render_signals_json(signals: ReviewSignals) -> str:
    return json.dumps(signals.to_dict(), ensure_ascii=False, indent=1) + "\n"


def summarize_signals(signals: ReviewSignals) -> str:
    parts = []
    if signals.overlaps:
        parts.append(f"{len(signals.overlaps)} identifier overlap")
    if signals.mass_assignment:
        parts.append(f"{len(signals.mass_assignment)} mass-assignment candidates")
    if signals.observations:
        parts.append(f"{len(signals.observations)} passive security observations")
    return ", ".join(parts)
