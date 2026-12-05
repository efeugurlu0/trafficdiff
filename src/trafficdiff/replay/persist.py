"""Replay persistence: fail-closed Phase A redaction, then secret-free SQLite rows.

For each sent request the response is stored as a capture (`origin = 'replay'`,
role label = target role) after:

1. every known secret value (injected credentials and source credentials, in
   raw / URL-encoded / base64 forms) is replaced by `[REDACTED]`,
2. Phase A redaction (`Redactor.redact_exchange`, fail closed),
3. a final check that no known secret form remains anywhere in the row.

If any step fails, only the outcome row is kept (`redaction_failed`) and the
response content is dropped. Truncated responses keep metadata only. Outcome
rows (`replay_results`) carry identity fields, statuses and neutral labels; never
a URL, header value or body.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from trafficdiff.annotate import annotate
from trafficdiff.identity import concrete_resource_hash, template_path
from trafficdiff.importer import CapturedExchange
from trafficdiff.redactor import REDACTED, RedactionError, Redactor
from trafficdiff.replay.outcome import classify, compare_status, compare_structure, review_priority
from trafficdiff.replay.runner import ReplayResult, RunReport
from trafficdiff.replay.scrub import secret_parts, secret_forms
from trafficdiff.storage import CaptureIn, ReplayResultIn, Repository

FINGERPRINT_LEN = 32
_BINARY_PREFIXES = ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf",
                    "application/zip", "application/gzip", "application/x-protobuf", "application/grpc")


@dataclass(frozen=True, slots=True)
class Linkage:
    fingerprint: str
    endpoint_identity: str
    operation: str | None
    resource_hash: str | None


def link_source(ex: CapturedExchange, redactor: Redactor, id_key: bytes) -> Linkage:
    """Deterministic, value-free linkage of a source request (same hash as `import` computes)."""
    endpoint = template_path(ex.path)
    try:
        red = annotate(redactor.redact_exchange(ex), id_key)
    except RedactionError:
        digest = hmac.new(id_key, f"replay-source-unredactable:{ex.method.upper()}:{endpoint}".encode(),
                          hashlib.sha256).hexdigest()[:FINGERPRINT_LEN]
        return Linkage(digest, endpoint, None, None)
    body_digest = hashlib.sha256((red.request_body or "").encode()).hexdigest()
    material = json.dumps([red.method.upper(), red.url.split("#", 1)[0], body_digest], separators=(",", ":"))
    digest = hmac.new(id_key, f"replay-source:{material}".encode(), hashlib.sha256).hexdigest()[:FINGERPRINT_LEN]
    return Linkage(digest, endpoint, red.graphql_operation, red.concrete_resource_hash)


def _content_type(headers: Iterable[tuple[str, str]]) -> str:
    return next((v for n, v in headers if n.lower() == "content-type"), "")


def decode_body(body: bytes | None, content_type: str) -> str | None:
    if body is None:
        return None
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime.startswith(_BINARY_PREFIXES):
        return None
    charset = "utf-8"
    for param in content_type.split(";")[1:]:
        k, _, v = param.partition("=")
        if k.strip().lower() == "charset" and v.strip():
            charset = v.strip().strip('"')
    try:
        return body.decode(charset, "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def _mask_known(text: str, forms: Sequence[str]) -> str:
    for form in forms:
        text = text.replace(form, REDACTED)
    return text


def _known_forms(values: Iterable[str]) -> list[str]:
    """Every value plus its parts (token after an auth scheme, cookie values, Basic user/pass) and encodings."""
    out: set[str] = set()
    for value in values:
        if len(value) >= 4:
            out |= secret_forms(value) | {value}
        for part in {*secret_parts("cookie", value), *secret_parts("authorization", value)}:
            if len(part) >= 6:
                out |= secret_forms(part) | {part}
    return sorted(out, key=len, reverse=True)


def _row_texts(ex: CapturedExchange) -> str:
    parts = [ex.url, ex.path, ex.response_body or ""]
    parts += [f"{n}: {v}" for n, v in (*ex.request_headers, *ex.response_headers)]
    return "\n".join(parts)


def safe_replay_capture(res: ReplayResult, body_text: str | None, redactor: Redactor) -> CapturedExchange | None:
    """Phase A-redacted capture for a sent request, or None when it cannot be stored safely."""
    req, resp = res.final_request, res.response
    if req is None or resp is None:
        return None
    original = res.planned.outbound.injected_values if res.planned.outbound is not None else ()
    forms = _known_forms([*req.injected_values, *original, *res.planned.secrets])
    try:
        ex = CapturedExchange(
            method=req.method,
            url=_mask_known(req.masked_url(), forms),
            host=req.target.host,
            path=_mask_known(req.target.path, forms),
            query_keys=tuple(sorted({p.split("=", 1)[0] for p in req.query.split("&") if p})),
            status_code=resp.status,
            request_headers=tuple((n, _mask_known(v, forms)) for n, v in req.masked_headers()),
            response_headers=tuple((n, _mask_known(v, forms)) for n, v in resp.headers),
            response_mime=_content_type(resp.headers),
            response_body=_mask_known(body_text, forms) if body_text is not None else None,
        )
        red = redactor.redact_exchange(ex)
    except Exception:  # noqa: BLE001 - fail closed (RedactionError, validation, anything)
        return None
    text = _row_texts(red)
    if any(form in text for form in forms):
        return None
    return red


def persist_run(repo: Repository, pid: int, run_id: int, report: RunReport, redactor: Redactor, id_key: bytes,
                source_role: str, target_role: str, unauth_roles: Sequence[str]) -> dict[str, int]:
    """Write captures + outcome rows for one active run; returns outcome counts."""
    counts: dict[str, int] = {}
    for res in report.results:
        src = res.planned.source
        link = link_source(src, redactor, id_key)
        baseline_id = repo.find_baseline_capture(pid, source_role, src.method.upper(), link.resource_hash)
        outcome, reason = res.outcome, res.reason
        status = observation = priority = None
        status_cmp = structure_cmp = "-"
        capture_id = None
        nbytes, truncated = 0, False
        method = src.method.upper()
        if res.response is not None:
            resp = res.response
            status, nbytes, truncated = resp.status, resp.bytes_read, resp.truncated
            body_text = decode_body(resp.body, _content_type(resp.headers))
            observation = classify(resp.status, resp.headers, body_text, src.response_mime)
            status_cmp = compare_status(src.status_code, resp.status)
            structure_cmp = compare_structure(src.response_body, body_text)
            priority = review_priority(target_role, unauth_roles, resp.status, observation, status_cmp,
                                       structure_cmp)
            stored = safe_replay_capture(res, body_text, redactor)
            if stored is None:
                outcome, reason = "redaction_failed", "response_not_stored"
            else:
                final = res.final_request
                assert final is not None
                resource = link.resource_hash if res.redirect_hops == 0 else concrete_resource_hash(
                    id_key, final.target.host, final.target.path, stored.url)
                capture_id = repo.add_capture(pid, CaptureIn(
                    role_label=target_role, source_file=f"replay:{run_id}", method=stored.method, url=stored.url,
                    host=stored.host, path=stored.path, query_keys=stored.query_keys,
                    status_code=stored.status_code, request_headers=stored.request_headers,
                    response_headers=stored.response_headers, response_mime=stored.response_mime,
                    response_body=stored.response_body, graphql_operation=link.operation,
                    concrete_resource_hash=resource, origin="replay", replay_run_id=run_id,
                ))
        repo.add_replay_result(run_id, pid, ReplayResultIn(
            seq=res.planned.seq, source_fingerprint=link.fingerprint, endpoint_identity=link.endpoint_identity,
            http_method=method, operation_identity=link.operation, concrete_resource_hash=link.resource_hash,
            auth_context=target_role, source_role=source_role, outcome=outcome, reason=reason,
            status_code=status, baseline_status=src.status_code, baseline_comparison=status_cmp,
            structure_comparison=structure_cmp, response_observation=observation, review_priority=priority,
            response_bytes=nbytes, truncated=truncated, redirect_hops=res.redirect_hops, capture_id=capture_id,
            baseline_capture_id=baseline_id,
        ))
        counts[outcome] = counts.get(outcome, 0) + 1
    return counts
