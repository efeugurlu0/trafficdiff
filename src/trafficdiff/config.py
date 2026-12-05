"""Module 1 — config: YAML schema, Pydantic validation, strict host allowlist matcher."""

from __future__ import annotations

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
