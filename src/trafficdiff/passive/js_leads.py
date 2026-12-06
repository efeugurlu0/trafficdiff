"""JS lead detectors (v1.3): read-time findings over `script_facts` (schema v7).

- `js_hidden_endpoint`: an API path a same-origin script references that no captured
  exchange of the project ever hit. "Seen" is path-only across every in-scope host
  (both sides templated the same way), so an API served from `api.` while the bundle
  lives on `static.` is not called hidden.
- `js_secret_pattern`: a secret *pattern* (never the value) in a script (category `exposure`).
- `js_graphql_operation`: a GraphQL operation named in a script but never observed.
- `js_feature_flag`: a feature-flag name read through a known SDK call shape.

Every finding is host-level (`method *`); evidence names the script routes (templated).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from trafficdiff.capture.routes import template
from trafficdiff.inventory import endpoint_key
from trafficdiff.passive import rules as R
from trafficdiff.passive.js_miner import SECRET_CONFIDENCE, SECRET_LABELS, ignored
from trafficdiff.passive.surface import words

HOST_LEVEL = "*"


def observed(rows: Sequence[Any]) -> tuple[set[str], set[str], dict[str, str]]:
    """(templated paths, GraphQL operation names, host -> GraphQL endpoint) seen in captured traffic."""
    paths: set[str] = set()
    ops: set[str] = set()
    gql_ep: dict[str, str] = {}
    for row in rows:
        if getattr(row, "origin", "capture") != "capture":
            continue
        k = endpoint_key(row)
        paths.add(template(k.path_template.partition("::")[0]).rstrip("/") or "/")
        if row.graphql_operation:
            ops.add(row.graphql_operation)
            gql_ep.setdefault(k.host, f"{k.host}{k.path_template.partition('::')[0]}")
    return paths, ops, gql_ep


def _sensitive(path_or_name: str, vocab: frozenset[str]) -> bool:
    return bool(words(path_or_name) & vocab)


def hits(rows: Sequence[Any], scripts: Sequence[Any], s: Any, Hit: Any) -> Iterable[Any]:
    if not scripts:
        return
    seen_paths, seen_ops, gql_ep = observed(rows)
    ignore = tuple(getattr(s, "js_ignore_paths", ()))
    flags: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for sc in scripts:
        f = sc.facts
        where = (("script", sc.script_route),)
        for e in f.get("endpoints", []):
            path = e["path"]
            if path in seen_paths or template(path) in seen_paths or ignored(path, ignore):
                continue
            host = e.get("host") or sc.host
            conf = "high" if _sensitive(path, R.JS_SENSITIVE_PATH_WORDS) else "medium"
            detail = "API path referenced in a same-origin script but never seen in captured traffic"
            yield Hit(R.JS_HIDDEN_ENDPOINT, HOST_LEVEL, f"{host}{path}", path, conf, detail, sc.role_label, None,
                      where)
        for sec in f.get("secrets", []):
            pid = sec["pattern"]
            conf = SECRET_CONFIDENCE.get(pid, "medium")
            detail = f"script contains a {SECRET_LABELS.get(pid, pid)} pattern (value never stored)"
            yield Hit(R.JS_SECRET, HOST_LEVEL, f"{sc.host}{sc.script_route}", f"secret:{pid}", conf, detail,
                      sc.role_label, None, (*where, ("pattern", pid)))
        for g in f.get("graphql", []):
            name, kind = g["name"], g["type"]
            if name in seen_ops:
                continue
            if kind == "mutation":
                conf = "high" if _sensitive(name, R.JS_SENSITIVE_OP_WORDS) else "medium"
            else:
                conf = "low"
            ep = gql_ep.get(sc.host, sc.host)
            detail = f"GraphQL {kind} `{name}` named in a script but never observed"
            yield Hit(R.JS_GRAPHQL_OPERATION, HOST_LEVEL, ep, f"{kind}:{name}", conf, detail, sc.role_label, None,
                      (*where, ("operation_type", kind)))
        for flag in f.get("flags", []):
            flags[(sc.host, flag)].append(sc)
    for (host, flag), scs in sorted(flags.items()):
        conf = "medium" if _sensitive(flag, R.JS_SENSITIVE_FLAG_WORDS) else "low"
        for sc in scs:
            yield Hit(R.JS_FEATURE_FLAG, HOST_LEVEL, host, f"flag:{flag}", conf,
                      f"feature flag `{flag}` read by a same-origin script", sc.role_label, None,
                      (("script", sc.script_route),))
