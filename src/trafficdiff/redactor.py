"""Module 5 — redactor: Phase A (steps 1-4) secret/PII/JWT redaction.

Runs on imported exchanges BEFORE anything is persisted (cli wires
importer -> redactor -> storage). Structure is preserved: headers keep their
names and order, `Set-Cookie` stays present as `[COOKIE]`, and JSON bodies keep
every key, nesting level and array length; only leaf values are replaced.
Phase B placeholders (UUID, timestamps, hex IDs) are NOT touched here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from trafficdiff.config import RedactionConfig
from trafficdiff.importer import CapturedExchange, Header

REDACTED = "[REDACTED]"
COOKIE = "[COOKIE]"
JWT = "[JWT]"
EMAIL = "[EMAIL]"
PHONE = "[PHONE]"

# Spec 3.4 step 4 is the 3-part base64url shape. To stay collision-safe (hosts
# like api.target.com, file names, emails are also dot-separated words) the
# header segment must be base64url JSON ("eyJ" == '{"'), and the match must not
# start or end inside a larger token. The signature may be empty (alg "none").
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])"
)
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9-])"
)
# Phones need a '+' prefix or separators so bare 10/13-digit numbers stay for
# Phase B (unix timestamps) and ISO dates (2024-01-15) never match.
PHONE_RE = re.compile(
    r"(?<![\w.+-])(?:"
    r"(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?|\d{2,4}[ .-])\d{3,4}[ .-]\d{3,4}"
    r"|\+\d{8,15}"
    r")(?![\w.-])"
)

Step = Callable[[CapturedExchange], CapturedExchange]


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


class Redactor:
    """Applies `redaction.placeholder_order.phase_a_redactor` in order."""

    def __init__(self, cfg: RedactionConfig) -> None:
        self.cfg = cfg
        self._sensitive_headers = {h.lower() for h in cfg.sensitive_headers}
        self._key_tokens = tuple(t for t in (_norm_key(k) for k in cfg.sensitive_json_keys) if t)
        alt = "|".join(re.escape(k) for k in sorted(cfg.sensitive_json_keys, key=len, reverse=True))
        # key=value pairs inside non-JSON text (form bodies, HTML, query-like strings)
        self._kv_re = re.compile(
            rf"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:{alt})[A-Za-z0-9_.-]*=)([^&\s\"'<>;]+)"
        ) if alt else None
        self._steps: dict[str, Step] = {
            "sensitive_headers": self._step_sensitive_headers,
            "set_cookie": self._step_set_cookie,
            "sensitive_json_keys_pii": self._step_sensitive_json_keys_pii,
            "jwt": self._step_jwt,
        }

    # -- public API ---------------------------------------------------------

    def redact_exchange(self, ex: CapturedExchange) -> CapturedExchange:
        for name in self.cfg.placeholder_order.phase_a_redactor:
            ex = self._steps[name](ex)
        return ex

    def redact_all(self, exchanges: Iterable[CapturedExchange]) -> tuple[CapturedExchange, ...]:
        return tuple(self.redact_exchange(ex) for ex in exchanges)

    def is_sensitive_key(self, key: str) -> bool:
        norm = _norm_key(key)
        return bool(norm) and any(tok in norm for tok in self._key_tokens)

    def is_sensitive_header(self, name: str) -> bool:
        return name.lower() in self._sensitive_headers or self.is_sensitive_key(name)

    # -- step 1: sensitive headers ------------------------------------------

    def _step_sensitive_headers(self, ex: CapturedExchange) -> CapturedExchange:
        def fix(headers: tuple[Header, ...]) -> tuple[Header, ...]:
            return tuple(
                (n, REDACTED) if n.lower() != "set-cookie" and self.is_sensitive_header(n) else (n, v)
                for n, v in headers
            )

        return ex.model_copy(
            update={
                "request_headers": fix(ex.request_headers),
                "response_headers": fix(ex.response_headers),
            }
        )

    # -- step 2: Set-Cookie presence kept, value hidden ----------------------

    def _step_set_cookie(self, ex: CapturedExchange) -> CapturedExchange:
        def fix(headers: tuple[Header, ...]) -> tuple[Header, ...]:
            return tuple((n, COOKIE) if n.lower() == "set-cookie" else (n, v) for n, v in headers)

        return ex.model_copy(
            update={
                "request_headers": fix(ex.request_headers),
                "response_headers": fix(ex.response_headers),
            }
        )

    # -- step 3: sensitive keys (JSON body + query) and email/phone PII ------

    def redact_pii_text(self, text: str) -> str:
        if self.cfg.redact_email:
            text = EMAIL_RE.sub(EMAIL, text)
        if self.cfg.redact_phone:
            text = PHONE_RE.sub(PHONE, text)
        return text

    def _redact_leaves(self, value: Any) -> Any:
        """Replace every non-null scalar under a sensitive key; keep shape."""
        if isinstance(value, dict):
            return {k: self._redact_leaves(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._redact_leaves(v) for v in value]
        return None if value is None else REDACTED

    def redact_json(self, value: Any) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in value.items():
                new_key = self.redact_pii_text(k)
                while new_key in out:  # e.g. two email-keyed entries
                    new_key += "#"
                out[new_key] = self._redact_leaves(v) if self.is_sensitive_key(k) else self.redact_json(v)
            return out
        if isinstance(value, list):
            return [self.redact_json(v) for v in value]
        if isinstance(value, str):
            return self.redact_pii_text(value)
        return value

    def redact_kv_text(self, text: str) -> str:
        if self._kv_re is not None:
            text = self._kv_re.sub(lambda m: m.group(1) + REDACTED, text)
        return self.redact_pii_text(text)

    def redact_body(self, body: str | None) -> str | None:
        if not body:
            return body
        try:
            data = json.loads(body)
        except ValueError:
            return self.redact_kv_text(body)
        return json.dumps(self.redact_json(data), ensure_ascii=False)

    def redact_url(self, url: str) -> str:
        parts = urlsplit(url)
        pairs: list[str] = []
        for piece in parts.query.split("&") if parts.query else []:
            key, sep, value = piece.partition("=")
            if sep and self.is_sensitive_key(unquote_plus(key)):
                pairs.append(f"{key}={REDACTED}")
                continue
            decoded = unquote_plus(value)
            cleaned = self.redact_pii_text(decoded)  # catches percent-encoded PII
            pairs.append(f"{key}={cleaned}" if cleaned != decoded else piece)
        query = self.redact_pii_text("&".join(pairs))
        path = self.redact_pii_text(parts.path)
        return urlunsplit((parts.scheme, parts.netloc, path, query, ""))

    def _step_sensitive_json_keys_pii(self, ex: CapturedExchange) -> CapturedExchange:
        return ex.model_copy(
            update={
                "url": self.redact_url(ex.url),
                "request_headers": tuple((n, self.redact_pii_text(v)) for n, v in ex.request_headers),
                "response_headers": tuple((n, self.redact_pii_text(v)) for n, v in ex.response_headers),
                "response_body": self.redact_body(ex.response_body),
            }
        )

    # -- step 4: JWT anywhere -------------------------------------------------

    def _step_jwt(self, ex: CapturedExchange) -> CapturedExchange:
        def sub(text: str) -> str:
            return JWT_RE.sub(JWT, text)

        return ex.model_copy(
            update={
                "url": sub(ex.url),
                "request_headers": tuple((n, sub(v)) for n, v in ex.request_headers),
                "response_headers": tuple((n, sub(v)) for n, v in ex.response_headers),
                "response_body": None if ex.response_body is None else sub(ex.response_body),
            }
        )


def redact_exchange(ex: CapturedExchange, cfg: RedactionConfig) -> CapturedExchange:
    """Convenience wrapper: one-off Phase A redaction."""
    return Redactor(cfg).redact_exchange(ex)
