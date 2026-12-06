"""Module 5 — redactor: Phase A (steps 1-4) secret/PII/JWT redaction.

Runs on imported exchanges BEFORE anything is persisted (cli wires
importer -> redactor -> storage). Structure is preserved: headers keep their
names and order, `Set-Cookie` stays present as `[COOKIE]`, and JSON bodies keep
every key, nesting level and array length; only leaf values are replaced.
Phase B placeholders (UUID, timestamps, hex IDs) are NOT touched here.

Hardened coverage (all inside the fixed four steps):
- Sensitive keys = configured `sensitive_json_keys` plus a built-in set that
  cannot be configured away: substrings (password, passwd, secret, token,
  apikey, session, sessid, csrf, xsrf, credential, privatekey) and whole key
  words (sid, sess, pwd), so `connect.sid`, `PHPSESSID`, `JSESSIONID`,
  `ASP.NET_SessionId`, `xsrf`, `id_token`, ... are all covered without
  matching words like `side` or `assessment`.
- JSON: every nesting level; string leaves that hold stringified JSON,
  query/form text or base64 are redacted recursively (bounded depth). A body
  too deep to parse or walk is replaced by `[REDACTED]` (fail closed).
- Query strings, `application/x-www-form-urlencoded` and `key=value` text:
  keys are URL-decoded before matching; values are decoded (up to 3 layers) and
  redacted recursively, e.g. a redirect URL carrying `access_token`.
- `multipart/form-data`: parts named by a sensitive key are blanked; other
  parts are redacted by their own content type.
- `Basic`/`Bearer` credentials anywhere, and base64/base64url tokens whose
  decoded text is a `user:pass` pair, holds a JWT, or holds JSON/text with
  secrets or PII.
- URL path segments get the same text redaction; `path` is kept in sync.
- v1.3: well-known provider secrets anywhere in text (AWS access key IDs, Stripe live
  keys, GitHub / Slack / SendGrid / Google API tokens, Slack webhook paths, PEM
  private-key bodies) become `[SECRET]`, and the post-check fails closed if one is left.
Request bodies (in memory only) get the same body redaction; only their key
paths and a GraphQL operation name, derived after redaction, are stored.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlsplit, urlunsplit

from trafficdiff.config import RedactionConfig
from trafficdiff.importer import CapturedExchange, Header

REDACTED = "[REDACTED]"
COOKIE = "[COOKIE]"
JWT = "[JWT]"
EMAIL = "[EMAIL]"
PHONE = "[PHONE]"
SECRET = "[SECRET]"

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

# v1.3: provider secrets by shape (prefix + length + charset), wherever they appear in text
KNOWN_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{20,99}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{60,255}"
    r"|(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,200}"
    r"|hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,40}"
    r"|(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,64}"
    r"|(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
    r"(?:\\[nr]|[\sA-Za-z0-9+/=:,-]){1,8192}?-----END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----"
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\[nr]|\s){1,4}"
    r"[A-Za-z0-9+/=]{16,}"
)

# Built-in sensitive keys, always active on top of `sensitive_json_keys`.
BUILTIN_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password", "passwd", "secret", "token", "apikey", "session", "sessid",
    "csrf", "xsrf", "credential", "privatekey",
)
BUILTIN_KEY_WORDS = frozenset({"sid", "sess", "pwd"})

AUTH_SCHEME_RE = re.compile(r"(?i)\b(Basic|Bearer)(\s+)([A-Za-z0-9._~+/=-]{6,})")
# base64 / base64url candidates; decoded content decides whether it is a secret
B64_RE = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/_=-])")
CRED_PAIR_RE = re.compile(r"[^\s:]{1,256}:(?!//)\S{1,256}")
# key=value pairs in free text (form bodies, HTML, headers, fragments, cookies)
KV_RE = re.compile(r"(?<![A-Za-z0-9%_.\[\]-])([A-Za-z0-9%_.\[\]-]+)=([^&\s\"'<>;,#]*)")
FORM_RE = re.compile(r"[^\s=&]+=[^\s&]*(?:&[^\s=&]+=[^\s&]*)*")
BOUNDARY_RE = re.compile(r'(?i)boundary="?([^";\s]+)"?')
PART_NAME_RE = re.compile(r'(?i)\bname="([^"]*)"')
PART_TYPE_RE = re.compile(r"(?im)^content-type:[ \t]*([^\r\n]+)")
PART_SPLIT_RE = re.compile(r"\A(\r?\n)?(.*?)(\r?\n\r?\n)(.*?)(\r?\n)?\Z", re.S)
MAX_DEPTH = 4  # nested decode layers (JSON-in-string, base64, URL encoding)
URL_SAFE = "[]/:@,;!*'()~"

Step = Callable[[CapturedExchange], CapturedExchange]


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _key_words(key: str) -> set[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    return {w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w}


def _url_decode(text: str, plus: bool = True) -> str:
    """Decode up to 3 percent-encoding layers (double-encoded redirects)."""
    for _ in range(3):
        if "%" not in text and not (plus and "+" in text):
            break
        decoded = unquote_plus(text) if plus else unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def _b64_decode(token: str) -> str | None:
    """Strict base64/base64url decode to printable UTF-8 text, else None."""
    raw = token.rstrip("=")
    if len(raw) % 4 == 1:
        return None
    padded = raw + "=" * (-len(raw) % 4)
    alphabet = "-_" if ("-" in raw or "_" in raw) else "+/"
    if alphabet == "-_" and ("+" in raw or "/" in raw):
        return None
    try:
        data = base64.b64decode(padded, altchars=alphabet.encode(), validate=True)
        text = data.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    if not text or not all(c.isprintable() or c in "\r\n\t" for c in text):
        return None
    return text


REDACTION_FAILED = (
    "Phase A redaction could not safely redact an exchange; the import was aborted and nothing "
    "from this file was stored"
)


class RedactionError(RuntimeError):
    """Phase A failed closed. The message is fixed and never contains captured data."""


# Standard headers whose name matches a sensitive key word but whose value is a
# plain boolean flag (kept so CORS can be observed); any other value is redacted.
BOOLEAN_FLAG_HEADERS = frozenset({"access-control-allow-credentials"})


def _boolean_flag_header(name: str, value: str) -> bool:
    return name.lower() in BOOLEAN_FLAG_HEADERS and value.strip().lower() in ("true", "false")


class Redactor:
    """Applies `redaction.placeholder_order.phase_a_redactor` in order."""

    def __init__(self, cfg: RedactionConfig) -> None:
        self.cfg = cfg
        self._sensitive_headers = {h.lower() for h in cfg.sensitive_headers}
        configured = (t for t in (_norm_key(k) for k in cfg.sensitive_json_keys) if t)
        self._key_tokens = tuple(dict.fromkeys((*configured, *BUILTIN_KEY_SUBSTRINGS)))
        self._steps: dict[str, Step] = {
            "sensitive_headers": self._step_sensitive_headers,
            "set_cookie": self._step_set_cookie,
            "sensitive_json_keys_pii": self._step_sensitive_json_keys_pii,
            "jwt": self._step_jwt,
        }

    # -- public API ---------------------------------------------------------

    def redact_exchange(self, ex: CapturedExchange) -> CapturedExchange:
        """Phase A, fail closed: any error or a failed post-check raises `RedactionError`.

        The error message is fixed text: it never carries the exchange, the
        original exception message or its traceback (which could hold raw data).
        """
        failed = False
        try:
            for name in self.cfg.placeholder_order.phase_a_redactor:
                ex = self._steps[name](ex)
            failed = not self.is_safely_redacted(ex)
        except Exception:  # noqa: BLE001 - deliberately broad: fail closed
            failed = True
        if failed:  # raised outside the except block: no chained raw-data context
            raise RedactionError(REDACTION_FAILED)
        return ex

    def is_safely_redacted(self, ex: CapturedExchange) -> bool:
        """Post-condition of Phase A: no JWT left anywhere, every sensitive header value replaced."""
        texts = [ex.url, ex.path, ex.response_body or "", ex.request_body or ""]
        for headers in (ex.request_headers, ex.response_headers):
            for n, v in headers:
                texts.append(v)
                low = n.lower()
                if low == "set-cookie":
                    if v != COOKIE:
                        return False
                elif self.is_sensitive_header(n) and v != REDACTED and not _boolean_flag_header(n, v):
                    return False
        return not any(JWT_RE.search(t) or KNOWN_SECRET_RE.search(t) for t in texts)

    def redact_all(self, exchanges: Iterable[CapturedExchange]) -> tuple[CapturedExchange, ...]:
        return tuple(self.redact_exchange(ex) for ex in exchanges)

    def is_sensitive_key(self, key: str) -> bool:
        norm = _norm_key(key)
        if not norm:
            return False
        return any(tok in norm for tok in self._key_tokens) or bool(_key_words(key) & BUILTIN_KEY_WORDS)

    def is_sensitive_header(self, name: str) -> bool:
        return name.lower() in self._sensitive_headers or self.is_sensitive_key(name)

    # -- step 1: sensitive headers ------------------------------------------

    def _step_sensitive_headers(self, ex: CapturedExchange) -> CapturedExchange:
        def fix(headers: tuple[Header, ...]) -> tuple[Header, ...]:
            return tuple(
                (n, REDACTED) if n.lower() != "set-cookie" and self.is_sensitive_header(n)
                and not _boolean_flag_header(n, v) else (n, v)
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
        text = KNOWN_SECRET_RE.sub(SECRET, text)  # always on: provider secrets are never PII-optional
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

    def redact_json(self, value: Any, depth: int = 0) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in value.items():
                new_key = self.redact_pii_text(k)
                while new_key in out:  # e.g. two email-keyed entries
                    new_key += "#"
                out[new_key] = self._redact_leaves(v) if self.is_sensitive_key(k) else self.redact_json(v, depth)
            return out
        if isinstance(value, list):
            return [self.redact_json(v, depth) for v in value]
        if isinstance(value, str):
            return self.redact_text(value, depth)
        return value

    # free text: nested JSON, key=value pairs, auth schemes, base64, PII

    def redact_text(self, text: str, depth: int = 0) -> str:
        if not text:
            return text
        if depth > MAX_DEPTH:
            return self.redact_pii_text(JWT_RE.sub(JWT, text))
        nested = self._redact_embedded_json(text, depth)
        if nested is not None:
            return nested
        text = JWT_RE.sub(JWT, text)
        text = KV_RE.sub(lambda m: self._kv(m, depth), text)
        text = AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
        text = B64_RE.sub(lambda m: REDACTED if self._b64_secret(m.group(0), depth) else m.group(0), text)
        return self.redact_pii_text(text)

    def redact_kv_text(self, text: str) -> str:  # backwards-compatible name
        return self.redact_text(text)

    def _redact_embedded_json(self, text: str, depth: int) -> str | None:
        stripped = text.strip()
        if stripped[:1] not in ("{", "["):
            return None
        try:
            data = json.loads(stripped)
        except ValueError:
            return None
        except RecursionError:
            return REDACTED
        if not isinstance(data, dict | list):
            return None
        try:
            red = self.redact_json(data, depth + 1)
        except RecursionError:
            return REDACTED
        return text if red == data else json.dumps(red, ensure_ascii=False)

    def _kv(self, m: re.Match[str], depth: int) -> str:
        key, value = m.group(1), m.group(2)
        if self.is_sensitive_key(_url_decode(key)):
            return f"{key}={REDACTED}" if value else m.group(0)
        decoded = _url_decode(value)
        if decoded == value:
            return m.group(0)
        cleaned = self.redact_text(decoded, depth + 1)
        return m.group(0) if cleaned == decoded else f"{key}={quote(cleaned, safe=URL_SAFE)}"

    def _b64_secret(self, token: str, depth: int) -> bool:
        text = _b64_decode(token)
        if text is None:
            return False
        if CRED_PAIR_RE.fullmatch(text) or JWT_RE.search(text):
            return True
        return self.redact_text(text, depth + 1) != text

    def redact_form(self, text: str, depth: int = 0) -> str:
        """`a=1&b=2` (query or x-www-form-urlencoded): decode keys and values, redact, re-encode."""
        out: list[str] = []
        for piece in text.split("&"):
            key, sep, value = piece.partition("=")
            if not sep:
                out.append(self.redact_text(piece, depth + 1))
                continue
            if self.is_sensitive_key(_url_decode(key)):
                out.append(f"{key}={REDACTED}")
                continue
            decoded = _url_decode(value)
            cleaned = self.redact_text(decoded, depth + 1)
            out.append(f"{key}={quote_plus(cleaned, safe=URL_SAFE)}" if cleaned != decoded else piece)
        return "&".join(out)

    def redact_multipart(self, body: str, boundary: str, depth: int = 0) -> str:
        delim = "--" + boundary
        pieces = body.split(delim)
        out = [self.redact_text(pieces[0], depth + 1)]  # preamble
        for piece in pieces[1:]:
            if piece.startswith("--"):  # closing delimiter + epilogue
                out.append("--" + self.redact_text(piece[2:], depth + 1))
                continue
            m = PART_SPLIT_RE.match(piece)
            if m is None:
                out.append(self.redact_text(piece, depth + 1))
                continue
            lead, head, sep, content, tail = m.groups()
            name = PART_NAME_RE.search(head)
            ctype = PART_TYPE_RE.search(head)
            if name and self.is_sensitive_key(name.group(1)):
                content = REDACTED if content else content
            else:
                content = self.redact_body(content, ctype.group(1) if ctype else "", depth + 1) or content
            out.append(f"{lead or ''}{self.redact_pii_text(head)}{sep}{content}{tail or ''}")
        return delim.join(out)

    @staticmethod
    def _boundary(mime: str, body: str) -> str | None:
        if "multipart/" in mime.lower():
            m = BOUNDARY_RE.search(mime)
            if m:
                return m.group(1)
        first = body.lstrip("\r\n").split("\n", 1)[0].rstrip("\r")
        if first.startswith("--") and len(first) > 2 and re.search(r"(?i)content-disposition:", body):
            return first[2:]
        return None

    def redact_body(self, body: str | None, mime: str = "", depth: int = 0) -> str | None:
        if not body:
            return body
        try:
            data = json.loads(body)
        except RecursionError:
            return REDACTED  # too deep to inspect safely: fail closed
        except ValueError:
            pass
        else:
            try:
                return json.dumps(self.redact_json(data, depth), ensure_ascii=False)
            except RecursionError:
                return REDACTED
        boundary = self._boundary(mime, body)
        if boundary:
            return self.redact_multipart(body, boundary, depth)
        if "x-www-form-urlencoded" in mime.lower() or FORM_RE.fullmatch(body.strip()):
            return self.redact_form(body.strip(), depth)
        return self.redact_text(body, depth)

    def redact_path(self, path: str) -> str:
        segments = []
        for seg in path.split("/"):
            decoded = _url_decode(seg, plus=False)
            cleaned = self.redact_text(decoded)
            segments.append(seg if cleaned == decoded else quote(cleaned, safe=URL_SAFE))
        return "/".join(segments)

    def redact_url(self, url: str) -> str:
        parts = urlsplit(url)
        query = self.redact_pii_text(self.redact_form(parts.query)) if parts.query else ""
        return urlunsplit((parts.scheme, parts.netloc, self.redact_path(parts.path), query, ""))

    def _step_sensitive_json_keys_pii(self, ex: CapturedExchange) -> CapturedExchange:
        return ex.model_copy(
            update={
                "url": self.redact_url(ex.url),
                "path": self.redact_path(ex.path),
                "request_headers": tuple((n, self.redact_text(v)) for n, v in ex.request_headers),
                "response_headers": tuple((n, self.redact_text(v)) for n, v in ex.response_headers),
                "response_body": self.redact_body(ex.response_body, ex.response_mime),
                "request_body": self.redact_body(ex.request_body, ex.request_mime),
            }
        )

    # -- step 4: JWT anywhere -------------------------------------------------

    def _step_jwt(self, ex: CapturedExchange) -> CapturedExchange:
        def sub(text: str) -> str:
            return JWT_RE.sub(JWT, text)

        return ex.model_copy(
            update={
                "url": sub(ex.url),
                "path": sub(ex.path),
                "request_headers": tuple((n, sub(v)) for n, v in ex.request_headers),
                "response_headers": tuple((n, sub(v)) for n, v in ex.response_headers),
                "response_body": None if ex.response_body is None else sub(ex.response_body),
                "request_body": None if ex.request_body is None else sub(ex.request_body),
            }
        )


def redact_exchange(ex: CapturedExchange, cfg: RedactionConfig) -> CapturedExchange:
    """Convenience wrapper: one-off Phase A redaction."""
    return Redactor(cfg).redact_exchange(ex)
