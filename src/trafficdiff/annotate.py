"""Value-free request features derived from a Phase A-redacted exchange.

Shared by `import` and `replay`, so a replayed request links to the stored
capture of the same concrete resource through an identical keyed hash.
"""

from __future__ import annotations

from trafficdiff.identity import concrete_resource_hash, graphql_variables
from trafficdiff.importer import CapturedExchange
from trafficdiff.inventory import graphql_operation
from trafficdiff.signals import WRITE_METHODS, body_key_paths


def annotate(ex: CapturedExchange, id_key: bytes) -> CapturedExchange:
    """GraphQL operation, request key paths and concrete resource hash (input must be Phase A-redacted)."""
    keys = body_key_paths(ex.request_body, ex.request_mime) if ex.method.upper() in WRITE_METHODS else ()
    op = graphql_operation(ex.method, ex.path, ex.request_body)
    variables = graphql_variables(ex.request_body) if op else None
    return ex.model_copy(update={
        "graphql_operation": op,
        "request_key_paths": keys,
        "concrete_resource_hash": concrete_resource_hash(id_key, ex.host, ex.path, ex.url, op, variables),
    })
