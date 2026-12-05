"""Module 6 — normalizer: Phase B (steps 5-9) noise reduction for deterministic diffs.

Runs on Phase A-redacted exchanges. Steps follow
`redaction.placeholder_order.phase_b_normalizer`:
volatile_headers -> uuid -> iso_timestamp -> unix_timestamp -> hex_id.

JSON bodies are parsed, normalized value-by-value (so numeric unix timestamps
never yield invalid JSON) and re-emitted in canonical form: sorted object keys,
compact separators. Array order and length are kept; the differ owns array rules.
Headers are put in a canonical order (case-insensitive name, then value).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from trafficdiff.config import NormalizationConfig, PlaceholderOrder
from trafficdiff.importer import CapturedExchange, Header

UUID = "[UUID]"
ISO_TIMESTAMP = "[ISO_TIMESTAMP]"
UNIX_TS = "[UNIX_TS]"
HEX_ID = "[HEX_ID]"

# Boundaries: never start/end inside a larger identifier-like token.
_L = r"(?<![A-Za-z0-9_])"
_R = r"(?![A-Za-z0-9_])"

UUID_RE = re.compile(
    rf"{_L}[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[1-5][0-9a-fA-F]{{3}}-[89abAB][0-9a-fA-F]{{3}}-[0-9a-fA-F]{{12}}{_R}"
)
# A timestamp needs a time part; plain dates (2024-01-15) are data, not noise.
ISO_RE = re.compile(
    rf"{_L}\d{{4}}-\d{{2}}-\d{{2}}[T ]\d{{2}}:\d{{2}}(?::\d{{2}}(?:[.,]\d+)?)?(?:Z|[+-]\d{{2}}(?::?\d{{2}})?)?{_R}"
)
# 10 (seconds) or 13 (millis) digits on numeric boundaries; not part of a
# decimal number or a longer hex/alphanumeric token.
UNIX_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:\d{13}|\d{10})(?![A-Za-z0-9_]|\.\d)")
HEX_RE = re.compile(r"\b[a-fA-F0-9]{16,}\b")

_TEXT_STEPS: dict[str, tuple[re.Pattern[str], str]] = {
    "uuid": (UUID_RE, UUID),
    "iso_timestamp": (ISO_RE, ISO_TIMESTAMP),
    "unix_timestamp": (UNIX_RE, UNIX_TS),
    "hex_id": (HEX_RE, HEX_ID),
}


class Normalizer:
    """Applies Phase B steps 5-9 in configured order."""

    def __init__(self, cfg: NormalizationConfig, order: PlaceholderOrder) -> None:
        self._volatile = {h.lower() for h in cfg.volatile_headers}
        self._order = tuple(order.phase_b_normalizer)
        self._text_steps = [_TEXT_STEPS[s] for s in self._order if s in _TEXT_STEPS]
        self._strip_volatile = "volatile_headers" in self._order

    # -- scalar / text ---------------------------------------------------------

    def normalize_text(self, text: str) -> str:
        for pattern, placeholder in self._text_steps:
            text = pattern.sub(placeholder, text)
        return text

    def _normalize_int(self, value: int) -> int | str:
        """A bare 10/13-digit integer is a unix timestamp (step 8)."""
        if "unix_timestamp" in self._order and len(str(abs(value))) in (10, 13) and value >= 0:
            return UNIX_TS
        return value

    def normalize_json(self, value: Any) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in value.items():
                key = self.normalize_text(k)
                while key in out:  # e.g. maps keyed by UUID collapse to one placeholder
                    key += "#"
                out[key] = self.normalize_json(v)
            return out
        if isinstance(value, list):
            return [self.normalize_json(v) for v in value]
        if isinstance(value, str):
            return self.normalize_text(value)
        if isinstance(value, int) and not isinstance(value, bool):
            return self._normalize_int(value)
        return value

    def normalize_body(self, body: str | None) -> str | None:
        if not body:
            return body
        try:
            data = json.loads(body)
        except ValueError:
            return self.normalize_text(body)
        return canonical_json(self.normalize_json(data))

    # -- headers / url -----------------------------------------------------------

    def normalize_headers(self, headers: Iterable[Header]) -> tuple[Header, ...]:
        kept = (
            (n, self.normalize_text(v))
            for n, v in headers
            if not (self._strip_volatile and n.lower() in self._volatile)
        )
        return tuple(sorted(kept, key=lambda h: (h[0].lower(), h[1])))

    def normalize_url(self, url: str) -> str:
        parts = urlsplit(url)
        pairs: list[str] = []
        for piece in parts.query.split("&") if parts.query else []:
            key, sep, value = piece.partition("=")
            decoded = unquote_plus(value)
            cleaned = self.normalize_text(decoded)
            pairs.append(f"{key}={cleaned}" if sep and cleaned != decoded else piece)
        path = self.normalize_text(parts.path)
        return urlunsplit((parts.scheme, parts.netloc, path, "&".join(sorted(pairs)), ""))

    # -- exchange ----------------------------------------------------------------

    def normalize_exchange(self, ex: CapturedExchange) -> CapturedExchange:
        return ex.model_copy(
            update={
                "url": self.normalize_url(ex.url),
                "request_headers": self.normalize_headers(ex.request_headers),
                "response_headers": self.normalize_headers(ex.response_headers),
                "response_body": self.normalize_body(ex.response_body),
            }
        )

    def normalize_all(self, exchanges: Iterable[CapturedExchange]) -> tuple[CapturedExchange, ...]:
        return tuple(self.normalize_exchange(ex) for ex in exchanges)


def canonical_json(value: Any) -> str:
    """Deterministic JSON text: sorted keys, compact, UTF-8 preserved."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

