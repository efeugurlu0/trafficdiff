"""GraphQL batch decomposition (passive, in memory, before Phase A redaction).

A batched GraphQL POST carries a JSON array of operations,
`[{"operationName": "A", "query": ...}, {"query": ...}]`. It is split into one
exchange per operation, so each operation is keyed, diffed, matrixed and
exported on its own (`POST /graphql::A`, `POST /graphql::<anonymous>`).

Pairing rule: when the response body is a JSON array of the same length, item
`i` of the response is paired with operation `i`. Otherwise no response item is
guessed: every operation record keeps the status code and headers but gets no
response body. Single-object GraphQL requests pass through unchanged, and so
does anything that is not a batch (or a batch over `MAX_BATCH_OPERATIONS`).

Works the same for HAR and Burp XML, because both importers produce the same
`CapturedExchange` (with the in-memory request body).
"""

from __future__ import annotations

import json
import logging
from typing import Any

from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import _GQL_START, _gql_clean

log = logging.getLogger(__name__)

MAX_BATCH_OPERATIONS = 100
_OPERATION_KEYS = ("query", "operationName", "extensions", "id", "documentId")  # incl. persisted queries


def _looks_like_query(item: dict[str, Any]) -> bool:
    q = item.get("query")
    return isinstance(q, str) and bool(_GQL_START.match(_gql_clean(q)))


def batch_operations(ex: CapturedExchange) -> list[dict[str, Any]] | None:
    """The operations of a batched GraphQL POST, or None if `ex` is not one."""
    if ex.method.upper() != "POST" or not ex.request_body:
        return None
    try:
        data = json.loads(ex.request_body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, list) or not data or len(data) > MAX_BATCH_OPERATIONS:
        return None
    if not all(isinstance(item, dict) for item in data):
        return None
    if "/graphql" in ex.path.lower():
        ok = all(any(k in item for k in _OPERATION_KEYS) for item in data)
    else:  # outside a /graphql path every item must carry a GraphQL-shaped query
        ok = all(_looks_like_query(item) for item in data)
    return data if ok else None


def _paired_responses(ex: CapturedExchange, n: int) -> list[Any] | None:
    if not ex.response_body:
        return None
    try:
        data = json.loads(ex.response_body)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, list) and len(data) == n else None


def decompose_batch(ex: CapturedExchange) -> tuple[CapturedExchange, ...]:
    """One exchange per batched operation (request/response paired by index), else `(ex,)`."""
    ops = batch_operations(ex)
    if ops is None:
        return (ex,)
    responses = _paired_responses(ex, len(ops))
    if responses is None:
        log.warning("GraphQL batch of %d operations without a matching JSON array response; "
                    "operation records keep status and headers only", len(ops))
    out: list[CapturedExchange] = []
    for i, op in enumerate(ops):
        body = None if responses is None else json.dumps(responses[i], ensure_ascii=False)
        out.append(ex.model_copy(update={
            "request_body": json.dumps(op, ensure_ascii=False),
            "response_body": body,
        }))
    return tuple(out)


def decompose_all(exchanges: tuple[CapturedExchange, ...] | list[CapturedExchange]) -> list[CapturedExchange]:
    return [part for ex in exchanges for part in decompose_batch(ex)]
