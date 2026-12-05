"""Capture reader: concrete requests from HAR / Burp XML straight into RAM.

Uses the passive importer (same scope filter, same parsers) and never writes:
raw URLs, headers and bodies stay in memory for the length of the command.
Exact duplicates (method, URL, body) are replayed once, in capture order.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from trafficdiff.config import HostMatcher
from trafficdiff.identity import template_path
from trafficdiff.importer import CapturedExchange, import_capture
from trafficdiff.noise import NoiseFilter


@dataclass(frozen=True, slots=True)
class SourceSelection:
    requests: tuple[CapturedExchange, ...]
    out_of_scope: int
    invalid: int
    ignored_noise: int
    duplicates: int
    filtered: int


def read_sources(files: Sequence[str], matcher: HostMatcher, noise: NoiseFilter, fmt: str = "auto",
                 endpoint: str | None = None, methods: frozenset[str] | None = None) -> SourceSelection:
    """In-scope, de-duplicated source requests (raises `CaptureImportError` on unreadable files)."""
    out: list[CapturedExchange] = []
    seen: set[tuple[str, str, str]] = set()
    oos = invalid = ignored = dups = filtered = 0
    for file in files:
        result = import_capture(file, matcher, fmt)
        oos += result.skipped_out_of_scope
        invalid += result.skipped_invalid
        for ex in result.exchanges:
            if noise.ignores_path(ex.path):
                ignored += 1
                continue
            if endpoint is not None and template_path(ex.path) != endpoint and ex.path != endpoint:
                filtered += 1
                continue
            if methods is not None and ex.method.upper() not in methods:
                filtered += 1
                continue
            key = (ex.method.upper(), ex.url.split("#", 1)[0], ex.request_body or "")
            if key in seen:
                dups += 1
                continue
            seen.add(key)
            out.append(ex)
    return SourceSelection(tuple(out), oos, invalid, ignored, dups, filtered)
