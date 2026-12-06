"""Module 1 — config: YAML schema, Pydantic validation, strict host allowlist matcher."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

PHASE_A_STEPS: tuple[str, ...] = ("sensitive_headers", "set_cookie", "sensitive_json_keys_pii", "jwt")
PHASE_B_STEPS: tuple[str, ...] = ("volatile_headers", "uuid", "iso_timestamp", "unix_timestamp", "hex_id")

_LABEL = r"[a-z0-9-]+"
_LABEL_RE = re.compile(rf"^{_LABEL}$")


class ConfigError(ValueError):
    """Raised when config.yaml cannot be read or fails validation."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScopeConfig(_Strict):
    allowed_hosts: list[str] = Field(min_length=1)
    allow_port_variation: bool = True

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_patterns(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            pattern = raw.strip().lower()
            base = pattern[2:] if pattern.startswith("*.") else pattern
            labels = base.split(".")
            if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
                raise ValueError(
                    f"invalid allowed_hosts entry {raw!r}: use 'host.tld' or '*.host.tld'"
                )
            out.append(pattern)
        return out


class PlaceholderOrder(_Strict):
    phase_a_redactor: list[str]
    phase_b_normalizer: list[str]

    @field_validator("phase_a_redactor")
    @classmethod
    def _phase_a(cls, value: list[str]) -> list[str]:
        if tuple(value) != PHASE_A_STEPS:
            raise ValueError(f"phase_a_redactor must be exactly {list(PHASE_A_STEPS)}")
        return value

    @field_validator("phase_b_normalizer")
    @classmethod
    def _phase_b(cls, value: list[str]) -> list[str]:
        if tuple(value) != PHASE_B_STEPS:
            raise ValueError(f"phase_b_normalizer must be exactly {list(PHASE_B_STEPS)}")
        return value


class RedactionConfig(_Strict):
    sensitive_headers: list[str] = ["Authorization", "Cookie", "X-API-Key", "Proxy-Authorization"]
    sensitive_json_keys: list[str] = [
        "password", "secret", "token", "api_key", "refresh_token", "session", "access_token",
    ]
    redact_email: bool = True
    redact_phone: bool = True
    placeholder_order: PlaceholderOrder


class NormalizationConfig(_Strict):
    volatile_headers: list[str] = [
        "Date", "ETag", "Age", "Expires", "X-Request-Id", "X-Correlation-Id", "CF-Ray", "Server-Timing",
    ]


class ExportConfig(_Strict):
    budget: int = Field(default=8000, gt=0)
    per_item_budget: int = Field(default=1500, gt=0)

    @model_validator(mode="after")
    def _item_fits_total(self) -> Self:
        if self.per_item_budget > self.budget:
            raise ValueError("per_item_budget must not exceed budget")
        return self


DEFAULT_MASS_ASSIGNMENT_FIELDS: tuple[str, ...] = (
    "role", "roles", "isAdmin", "is_admin", "permissions", "plan", "tier",
    "orgId", "tenantId", "ownerId", "verified", "balance", "credits",
)


class SignalsConfig(_Strict):
    """Passive review signals (never findings)."""

    # Literal canary strings planted in Role A data; matched case-sensitively, stored only as keyed hashes.
    identifier_markers: list[str] = []
    # Sensitive-looking response fields for the mass-assignment surface indicator
    # (matched by key name, case and separators ignored: is_admin == isAdmin).
    mass_assignment_fields: list[str] = list(DEFAULT_MASS_ASSIGNMENT_FIELDS)

    @field_validator("identifier_markers")
    @classmethod
    def _markers(cls, value: list[str]) -> list[str]:
        out = [m.strip() for m in value]
        if any(len(m) < 4 for m in out):
            raise ValueError("identifier_markers entries must be at least 4 characters")
        return list(dict.fromkeys(out))

    @field_validator("mass_assignment_fields")
    @classmethod
    def _fields(cls, value: list[str]) -> list[str]:
        if not all(re.sub(r"[^a-z0-9]", "", f.lower()) for f in value):
            raise ValueError("mass_assignment_fields entries must contain letters or digits")
        return value


class NoiseConfig(_Strict):
    """Optional noise suppression (all empty by default = nothing suppressed).

    - ignore_paths: request path patterns to exclude (glob, or regex with a `re:` prefix),
      e.g. `/static/*`, `*.png`, `re:^/api/v[0-9]+/telemetry`.
    - ignore_json_paths: JSON paths ignored by the structural diff, with descendants,
      e.g. `meta.timestamp`, `*.requestId`, `items[].etag` (leading `$.` optional).
    - ignore_identifiers: known legitimate shared IDs (shared tenant/org IDs). They stay in
      this local file only: matching uses the per-project HMAC key, so SQLite never sees them.
    """

    ignore_paths: list[str] = []
    ignore_json_paths: list[str] = []
    ignore_identifiers: list[str] = []

    @field_validator("ignore_paths")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        for pattern in value:
            if not pattern.strip():
                raise ValueError("ignore_paths entries must not be empty")
            if pattern.startswith("re:"):
                try:
                    re.compile(pattern[3:])
                except re.error as exc:
                    raise ValueError(f"invalid ignore_paths regex {pattern!r}: {exc}") from None
        return value

    @field_validator("ignore_json_paths")
    @classmethod
    def _json_paths(cls, value: list[str]) -> list[str]:
        if any(not p.strip() or p.strip() in ("$", "$.", "*") for p in value):
            raise ValueError("ignore_json_paths entries must name a key path (not empty, `$` or `*`)")
        return value

    @field_validator("ignore_identifiers")
    @classmethod
    def _identifiers(cls, value: list[str]) -> list[str]:
        out = [v.strip() for v in value]
        if any(not v for v in out):
            raise ValueError("ignore_identifiers entries must not be empty")
        return list(dict.fromkeys(out))


DEFAULT_UNAUTHENTICATED_ROLES: tuple[str, ...] = (
    "unauth", "unauthenticated", "anonymous", "anon", "public", "logged-out", "noauth", "none",
)
DEFAULT_SENSITIVE_FIELDS: tuple[str, ...] = (
    "email", "phone", "ssn", "password", "passwordHash", "address", "dob", "birthDate", "salary", "iban",
    "cardNumber", "creditCard", "apiKey", "secret", "token", "role", "roles", "isAdmin", "permissions",
    "balance", "tenantId", "ownerId",
)


class ReviewConfig(_Strict):
    """Inputs for deterministic Review Priority (R0-R3): analyst ordering, never severity."""

    # Role labels that mean "no credentials" (case-insensitive): a 2xx for one of
    # these next to a 2xx for another auth context is R0.
    unauthenticated_roles: list[str] = list(DEFAULT_UNAUTHENTICATED_ROLES)
    # Response field names (case and separators ignored) whose presence differs
    # between auth contexts on same-status 2xx responses -> R0.
    sensitive_fields: list[str] = list(DEFAULT_SENSITIVE_FIELDS)

    @field_validator("unauthenticated_roles", "sensitive_fields")
    @classmethod
    def _non_empty(cls, value: list[str]) -> list[str]:
        if not all(re.sub(r"[^a-z0-9]", "", f.lower()) for f in value):
            raise ValueError("entries must contain letters or digits")
        return value


_ENV_REF_RE = re.compile(r"^env:[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,128}$")
# Headers the replay engine always controls itself; never configurable.
RESERVED_REPLAY_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection",
    "upgrade", "te", "trailer", "expect", "accept-encoding",
})
# Header names that may carry credentials; never forwarded from a capture.
CREDENTIAL_HEADER_NAMES = frozenset({
    "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token",
    "x-xsrf-token", "x-access-token", "x-session-token", "x-amz-security-token",
})


def _env_refs(value: dict[str, str], what: str) -> dict[str, str]:
    for name, ref in value.items():
        if not isinstance(ref, str) or not _ENV_REF_RE.match(ref):
            raise ValueError(
                f"{what} {name!r}: credential values must be environment references like "
                f"'env:TD_ROLE_B_AUTH' (literal secrets are not accepted in config)")
    return value


class ReplayCredentials(_Strict):
    """Operator-supplied credentials for one target role: `env:VAR` references only."""

    headers: dict[str, str] = {}
    query: dict[str, str] = {}
    body: dict[str, str] = {}

    @field_validator("headers")
    @classmethod
    def _headers(cls, value: dict[str, str]) -> dict[str, str]:
        for name in value:
            if not _HEADER_NAME_RE.match(name) or name.lower() in RESERVED_REPLAY_HEADERS:
                raise ValueError(f"invalid credential header name {name!r}")
        return _env_refs(value, "header")

    @field_validator("query", "body")
    @classmethod
    def _params(cls, value: dict[str, str]) -> dict[str, str]:
        for name in value:
            if not _PARAM_NAME_RE.match(name):
                raise ValueError(f"invalid credential parameter name {name!r}")
        return _env_refs(value, "parameter")

    def env_vars(self) -> list[str]:
        return sorted({ref[4:] for part in (self.headers, self.query, self.body) for ref in part.values()})


def normalize_replay_host(raw: str) -> str | None:
    """Config-side host normalization for `replay.allowed_hosts` (IDNA, case, trailing dot)."""
    value = raw.strip()
    wildcard = value.startswith("*.")
    base = value[2:] if wildcard else value
    if base.endswith("."):
        base = base[:-1]
    try:
        ipaddress.ip_address(base)
        return None if wildcard else str(ipaddress.ip_address(base))
    except ValueError:
        pass
    try:
        ascii_host = base.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = ascii_host.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(label) and len(label) <= 63 for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return f"*.{ascii_host}" if wildcard else ascii_host


class ReplayConfig(_Strict):
    """Controlled replay (v0.4). Empty by default: nothing can be sent until hosts are listed."""

    # Exact hosts (or explicit `*.base` for subdomains only; never the apex). Must also be in `scope`.
    allowed_hosts: list[str] = []
    # Designated private / lab networks (CIDR) that may be contacted. Empty = all non-public blocked.
    allow_private_networks: list[str] = []
    allow_http: bool = False
    allowed_ports: list[int] = [80, 443]
    # Extra request header names copied from the capture (credential-like names are rejected).
    forward_headers: list[str] = []
    # Fixed, non-secret headers added to every replayed request (e.g. a program's research header).
    extra_headers: dict[str, str] = {}
    # Extra parameter / JSON key names treated as secrets on top of the redaction rules.
    secret_params: list[str] = []
    user_agent: str = "trafficdiff-replay/0.4"
    # Per target role: `env:VAR` references only.
    credentials: dict[str, ReplayCredentials] = {}

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            host = normalize_replay_host(raw)
            if host is None:
                raise ValueError(f"invalid replay.allowed_hosts entry {raw!r}: use 'host.tld', '*.host.tld' or an IP")
            out.append(host)
        return list(dict.fromkeys(out))

    @field_validator("allow_private_networks")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            try:
                net = ipaddress.ip_network(raw.strip(), strict=False)
            except ValueError:
                raise ValueError(f"invalid allow_private_networks entry {raw!r}: use CIDR like 10.20.0.0/24") from None
            if net.prefixlen < (8 if net.version == 4 else 32):
                raise ValueError(f"allow_private_networks entry {raw!r} is too broad (min /8 IPv4, /32 IPv6)")
            out.append(str(net))
        return out

    @field_validator("allowed_ports")
    @classmethod
    def _ports(cls, value: list[int]) -> list[int]:
        if not value or not all(0 < p < 65536 for p in value):
            raise ValueError("allowed_ports must list ports between 1 and 65535")
        return value

    @field_validator("forward_headers")
    @classmethod
    def _forward(cls, value: list[str]) -> list[str]:
        for name in value:
            low = name.lower()
            if (not _HEADER_NAME_RE.match(name) or low in RESERVED_REPLAY_HEADERS or low in CREDENTIAL_HEADER_NAMES
                    or any(t in re.sub(r"[^a-z0-9]", "", low) for t in _SECRETISH)):
                raise ValueError(f"forward_headers entry {name!r} is reserved or credential-like")
        return value

    @field_validator("extra_headers")
    @classmethod
    def _extra(cls, value: dict[str, str]) -> dict[str, str]:
        for name, v in value.items():
            low = name.lower()
            if (not _HEADER_NAME_RE.match(name) or low in RESERVED_REPLAY_HEADERS or low in CREDENTIAL_HEADER_NAMES
                    or any(t in re.sub(r"[^a-z0-9]", "", low) for t in _SECRETISH)):
                raise ValueError(f"extra_headers entry {name!r} is reserved or credential-like; use credentials")
            if not isinstance(v, str) or any(c in v for c in "\r\n\x00") or len(v) > 256:
                raise ValueError(f"extra_headers value for {name!r} must be a short single-line string")
        return value

    @field_validator("user_agent")
    @classmethod
    def _ua(cls, value: str) -> str:
        if not value.strip() or any(c in value for c in "\r\n\x00") or len(value) > 256:
            raise ValueError("user_agent must be a short single-line string")
        return value


_SECRETISH = ("auth", "token", "secret", "session", "cookie", "password", "apikey", "csrf", "xsrf", "credential")


_DENY_WORD_RE = re.compile(r"^[a-z][a-z0-9-]{2,31}$")


def _path_prefixes(value: list[str], what: str) -> list[str]:
    out: list[str] = []
    for raw in value:
        p = raw.strip()
        if not p.startswith("/") or any(c in p for c in "?#*\\ \r\n\x00") or len(p) > 512:
            raise ValueError(f"{what} entry {raw!r} must be a plain path prefix such as /app")
        out.append(p.rstrip("/") or "/")
    return out


class CaptureConfig(_Strict):
    """v1.1 browser capture defaults (`trafficdiff capture`); CLI flags override them."""

    max_pages: int = Field(default=50, ge=1, le=1000)
    max_depth: int = Field(default=3, ge=0, le=10)
    max_requests: int = Field(default=500, ge=1, le=10000)
    max_duration: int = Field(default=600, ge=10, le=3600)   # seconds, manual login excluded
    samples_per_route: int = Field(default=1, ge=1, le=5)
    navigation_timeout: int = Field(default=30, ge=5, le=120)  # seconds per page load
    deny_words: list[str] = []    # added to the built-in denylist (which cannot be shrunk)
    allow_paths: list[str] = []   # navigation path prefixes (empty = the whole start origin)
    deny_paths: list[str] = []    # never navigated, even when under allow_paths
    login_hosts: list[str] = []   # extra hosts (e.g. an SSO provider) allowed during manual login only
    # v1.2: opt-in safe button clicking (non-submit buttons, tabs, menu items, disclosure toggles)
    click_buttons: bool = False
    max_clicks_per_page: int = Field(default=10, ge=1, le=25)

    @field_validator("deny_words")
    @classmethod
    def _words(cls, value: list[str]) -> list[str]:
        out = [w.strip().lower() for w in value]
        if not all(_DENY_WORD_RE.match(w) for w in out):
            raise ValueError("deny_words entries must be 3-32 chars: letters, digits and '-'")
        return out

    @field_validator("allow_paths")
    @classmethod
    def _allow(cls, value: list[str]) -> list[str]:
        return _path_prefixes(value, "allow_paths")

    @field_validator("deny_paths")
    @classmethod
    def _deny(cls, value: list[str]) -> list[str]:
        return _path_prefixes(value, "deny_paths")

    @field_validator("login_hosts")
    @classmethod
    def _login_hosts(cls, value: list[str]) -> list[str]:
        if not value:
            return value
        return ScopeConfig(allowed_hosts=value).allowed_hosts


class PassiveConfig(_Strict):
    """v1.2 passive signal engine (read time over captured traffic; zero requests sent)."""

    enabled: bool = True
    trusted_origins: list[str] = []      # CORS: Origins whose reflection is expected, e.g. https://app.example
    ignore_params: list[str] = []        # parameter names never reported (case / separators ignored)
    jwt_max_lifetime: int = Field(default=86400, ge=60, le=10 * 365 * 86400)  # seconds (exp - iat)
    privilege_fields: list[str] = []     # added to the built-in privilege / ownership field list
    max_per_type: int = Field(default=50, ge=1, le=1000)
    # v1.3 JS bundle miner (same-origin scripts, in memory, before redaction)
    js_mining: bool = True
    js_max_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=20 * 1024 * 1024)
    js_api_prefixes: list[str] = []      # added to the built-in API prefixes, e.g. ["/svc/"]
    js_ignore_paths: list[str] = []      # hidden-endpoint paths never reported (glob, or "re:" regex)

    @field_validator("js_api_prefixes")
    @classmethod
    def _prefixes(cls, value: list[str]) -> list[str]:
        out = []
        for raw in value:
            p = raw.strip()
            if not re.match(r"^/[A-Za-z0-9_.~-]{1,64}/?$", p):
                raise ValueError(f"js_api_prefixes entry {raw!r} must look like /segment/")
            out.append(p.strip("/").lower())
        return out

    @field_validator("js_ignore_paths")
    @classmethod
    def _ignore(cls, value: list[str]) -> list[str]:
        for raw in value:
            if raw.startswith("re:"):
                try:
                    re.compile(raw[3:])
                except re.error as exc:
                    raise ValueError(f"js_ignore_paths entry {raw!r} is not a valid regex") from exc
        return value

    @field_validator("trusted_origins")
    @classmethod
    def _origins(cls, value: list[str]) -> list[str]:
        out = []
        for raw in value:
            o = raw.strip().lower().rstrip("/")
            if not re.match(r"^https?://[a-z0-9.-]+(?::\d{1,5})?$", o):
                raise ValueError(f"trusted_origins entry {raw!r} must be an origin such as https://app.example")
            out.append(o)
        return out


class StorageConfig(_Strict):
    db_path: str = ".trafficdiff/trafficdiff.db"


class AppConfig(_Strict):
    scope: ScopeConfig
    redaction: RedactionConfig
    normalization: NormalizationConfig = NormalizationConfig()
    export: ExportConfig = ExportConfig()
    storage: StorageConfig = StorageConfig()
    signals: SignalsConfig = SignalsConfig()
    noise: NoiseConfig = NoiseConfig()
    review: ReviewConfig = ReviewConfig()
    replay: ReplayConfig = ReplayConfig()
    capture: CaptureConfig = CaptureConfig()
    passive: PassiveConfig = PassiveConfig()


def load_config(path: str | Path) -> AppConfig:
    """Read and validate a config.yaml file."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"config {path} must be a YAML mapping")
    try:
        return AppConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid config {path}:\n{exc}") from exc


class HostMatcher:
    """Anchored, label-boundary host allowlist. Never substring-matches."""

    def __init__(self, scope: ScopeConfig) -> None:
        self.allow_port_variation = scope.allow_port_variation
        self._patterns: list[re.Pattern[str]] = []
        for entry in scope.allowed_hosts:
            if entry.startswith("*."):
                # Subdomains only: one or more labels before the base; never the apex.
                self._patterns.append(re.compile(rf"^({_LABEL}\.)+{re.escape(entry[2:])}$"))
            else:
                self._patterns.append(re.compile(rf"^{re.escape(entry)}$"))

    def _host_matches(self, host: str) -> bool:
        return any(p.fullmatch(host) for p in self._patterns)

    def normalize_host(self, netloc: str) -> str | None:
        """Lowercase a `host[:port]` value; return None if it cannot be in scope."""
        value = netloc.strip().lower()
        if not value or "@" in value or "/" in value or value.startswith("["):
            return None
        host, sep, port = value.partition(":")
        if sep:
            if not self.allow_port_variation or not port.isdigit() or not 0 < int(port) < 65536:
                return None
        if host.endswith("."):
            host = host[:-1]
        labels = host.split(".")
        if not all(_LABEL_RE.match(label) for label in labels):
            return None
        return host

    def is_host_allowed(self, netloc: str) -> bool:
        host = self.normalize_host(netloc)
        return host is not None and self._host_matches(host)

    def is_url_allowed(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            port = parts.port  # raises ValueError on a malformed port
        except ValueError:
            return False
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return False
        if parts.username is not None or parts.password is not None:
            return False
        netloc = parts.hostname if port is None else f"{parts.hostname}:{port}"
        return self.is_host_allowed(netloc)
