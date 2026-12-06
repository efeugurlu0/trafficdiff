"""Stable, evidence-based finding IDs (v1.0).

A `finding_id` names the *evidence* of a finding, never its mutable attributes:
Review Priority, review state, notes, export format, run id, sequence number and
timestamps are all excluded, so the same evidence always gets the same ID across
restarts, repeated exports, priority changes and `mark-reviewed` updates.

- Diff findings: `df_<signature_id>`. The signature (SPEC 3.6) already hashes only
  method, endpoint template, sorted diff paths and sorted anomaly types, so the
  v0.1-v0.4 IDs carry over unchanged; the role pair is deliberately not part of
  the ID (one dedup row = one structural finding, as before).
- Replay findings: `rp_` + 16 hex of SHA-256 over a versioned, canonical JSON list of
  the replay evidence (method, endpoint identity, GraphQL operation, keyed concrete
  resource hash, source / target role, replay and baseline status, baseline and
  structure comparison, neutral observation). Only results that received a
  response are findings; refused or unsent requests are not.
- Passive findings (v1.2): `ps_` + 16 hex of SHA-256 over (version, finding type,
  method, endpoint, parameter / header name); see `passive/engine.py`.

Standard library only, so storage can use it during migrations.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

DIFF_PREFIX = "df_"
REPLAY_PREFIX = "rp_"
ID_HEX_LEN = 16
PASSIVE_PREFIX = "ps_"
FINDING_ID_RE = re.compile(r"^(df|rp|ps)_[0-9a-f]{16}$")
SIGNATURE_RE = re.compile(r"^[0-9a-f]{16}$")
_REPLAY_MATERIAL_VERSION = "trafficdiff/replay-finding/v1"


def diff_finding_id(signature_id: str) -> str:
    return f"{DIFF_PREFIX}{signature_id}"


def replay_finding_id(
    *,
    http_method: str,
    endpoint_identity: str,
    operation_identity: str | None,
    concrete_resource_hash: str | None,
    source_role: str,
    auth_context: str,
    status_code: int | None,
    baseline_status: int | None,
    baseline_comparison: str,
    structure_comparison: str,
    response_observation: str | None,
) -> str:
    material = json.dumps(
        [_REPLAY_MATERIAL_VERSION, http_method.upper(), endpoint_identity, operation_identity,
         concrete_resource_hash, source_role, auth_context, status_code, baseline_status,
         baseline_comparison, structure_comparison, response_observation],
        separators=(",", ":"), ensure_ascii=False,
    )
    return REPLAY_PREFIX + hashlib.sha256(material.encode("utf-8")).hexdigest()[:ID_HEX_LEN]


def is_replay_finding(row: Mapping[str, Any]) -> bool:
    """A replay result is a finding only when a response was received and prioritized."""
    return row.get("status_code") is not None and row.get("review_priority") is not None


def replay_finding_id_of(row: Mapping[str, Any]) -> str | None:
    if not is_replay_finding(row):
        return None
    return replay_finding_id(
        http_method=str(row["http_method"]), endpoint_identity=str(row["endpoint_identity"]),
        operation_identity=row.get("operation_identity"), concrete_resource_hash=row.get("concrete_resource_hash"),
        source_role=str(row["source_role"]), auth_context=str(row["auth_context"]),
        status_code=row.get("status_code"), baseline_status=row.get("baseline_status"),
        baseline_comparison=str(row.get("baseline_comparison") or "-"),
        structure_comparison=str(row.get("structure_comparison") or "-"),
        response_observation=row.get("response_observation"),
    )


def normalize_finding_ref(ref: str) -> str | None:
    """Accept a full finding ID, or a bare v0.x 16-hex signature_id (-> `df_`). None when malformed."""
    ref = ref.strip().lower()
    if FINDING_ID_RE.match(ref):
        return ref
    if SIGNATURE_RE.match(ref):
        return diff_finding_id(ref)
    return None
