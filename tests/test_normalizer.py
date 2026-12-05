import json
from pathlib import Path
from typing import Any

import pytest

from trafficdiff.config import AppConfig, load_config
from trafficdiff.importer import CapturedExchange
from trafficdiff.normalizer import HEX_ID, ISO_TIMESTAMP, UNIX_TS, UUID, Normalizer, canonical_json
from trafficdiff.redactor import COOKIE, JWT, REDACTED, Redactor

ROOT = Path(__file__).resolve().parent.parent
U1 = "123e4567-e89b-12d3-a456-426614174000"
U4 = "9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f"


@pytest.fixture(scope="module")
def cfg() -> AppConfig:
    return load_config(ROOT / "config.yaml")


@pytest.fixture(scope="module")
def norm(cfg: AppConfig) -> Normalizer:
    return Normalizer(cfg.normalization, cfg.redaction.placeholder_order)


def _ex(body: str | None = None, url: str = "https://api.target.com/x", **kw: Any) -> CapturedExchange:
    base: dict[str, Any] = dict(
        method="GET", url=url, host="api.target.com", path="/x", query_keys=(), status_code=200,
        request_headers=(), response_headers=(), response_mime="application/json", response_body=body,
    )
    base.update(kw)
    return CapturedExchange(**base)


# --- happy path ---------------------------------------------------------------

def test_volatile_headers_stripped_case_insensitive(norm: Normalizer) -> None:
    ex = _ex(response_headers=(
        ("Content-Type", "application/json"), ("date", "Tue, 05 Dec 2026 10:00:00 GMT"),
        ("ETag", '"abc"'), ("Age", "3"), ("Expires", "0"), ("X-Request-Id", "r1"),
        ("x-correlation-id", "c1"), ("CF-Ray", "8a"), ("Server-Timing", "db;dur=3"), ("Set-Cookie", COOKIE),
    ), request_headers=(("X-Request-Id", "r2"), ("Accept", "*/*")))
    out = norm.normalize_exchange(ex)
    assert out.response_headers == (("Content-Type", "application/json"), ("Set-Cookie", COOKIE))
    assert out.request_headers == (("Accept", "*/*"),)


def test_body_placeholders_and_canonical_json(norm: Normalizer) -> None:
    body = json.dumps({
        "z_id": U4, "created": "2026-12-05T10:20:30.123Z", "ts": 1764930030, "ms": 1764930030123,
        "nonce": "a3f9c2e1b4d5f60718293a4b5c6d7e8f", "name": "alice", "count": 42,
        "nested": [{"at": "2026-12-05 10:20:30+03:00", "ref": f"order/{U1}"}],
    }, indent=2)
    out = norm.normalize_body(body) or ""
    assert out == canonical_json({
        "count": 42, "created": ISO_TIMESTAMP, "ms": UNIX_TS, "name": "alice",
        "nested": [{"at": ISO_TIMESTAMP, "ref": f"order/{UUID}"}],
        "nonce": HEX_ID, "ts": UNIX_TS, "z_id": UUID,
    })
    assert list(json.loads(out)) == sorted(json.loads(out))  # keys sorted


def test_deterministic_across_volatile_runs(norm: Normalizer) -> None:
    """Two captures differing only in volatile values normalize identically."""
    a = _ex('{"id": "%s", "at": "2026-12-05T10:00:00Z", "t": 1764928800, "trace": "deadbeefdeadbeef01"}' % U1,
            response_headers=(("Date", "x"), ("Content-Type", "application/json")))
    b = _ex('{"trace": "0123456789abcdef99", "t": 1764932400, "at": "2026-12-06T11:59:59Z", "id": "%s"}' % U4,
            response_headers=(("Content-Type", "application/json"), ("Date", "y")))
    assert norm.normalize_exchange(a) == norm.normalize_exchange(b)


def test_url_query_values_normalized_and_sorted(norm: Normalizer) -> None:
    out = norm.normalize_url(f"https://api.target.com/v1/items/{U4}?ts=1764928800&b=2&a=1&since=2026-12-05T10%3A00%3A00Z")
    assert out == f"https://api.target.com/v1/items/{UUID}?a=1&b=2&since={ISO_TIMESTAMP}&ts={UNIX_TS}"


# --- edge cases ------------------------------------------------------------------

@pytest.mark.parametrize("body", [None, ""])
def test_missing_or_empty_body(norm: Normalizer, body: str | None) -> None:
    assert norm.normalize_exchange(_ex(body)).response_body == body


def test_arrays_keep_order_and_length(norm: Normalizer) -> None:
    out = json.loads(norm.normalize_body('{"items": [3, 1, 2], "empty": []}') or "")
    assert out == {"empty": [], "items": [3, 1, 2]}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2024-01-15", "2024-01-15"),              # plain date is data, not a timestamp
        ("123456789", "123456789"),                # 9 digits
        ("12345678901", "12345678901"),            # 11 digits
        ("1764928800.5", "1764928800.5"),          # decimal, not a bare timestamp
        ("abcdef0123456", "abcdef0123456"),        # 13 chars but < 16 hex, not numeric-bounded
        ("deadbeefcafe", "deadbeefcafe"),          # 12 hex, below minimum
        ("v1764928800x", "v1764928800x"),          # digits inside a token
        ("00000000-0000-0000-0000-000000000000", "00000000-0000-0000-0000-000000000000"),  # nil UUID not v1-5
        ("1234567890123456", HEX_ID),              # 16 digits: hex_id (step 9)
    ],
)
def test_boundaries(norm: Normalizer, value: str, expected: str) -> None:
    assert norm.normalize_text(value) == expected


def test_uuid_not_split_into_hex_or_unix(norm: Normalizer) -> None:
    assert norm.normalize_text(f"id={U1}") == f"id={UUID}"


def test_non_json_body_text(norm: Normalizer) -> None:
    out = norm.normalize_body(f"<p>{U4} at 2026-12-05T10:00:00Z</p>")
    assert out == f"<p>{UUID} at {ISO_TIMESTAMP}</p>"


def test_bool_and_small_ints_untouched(norm: Normalizer) -> None:
    assert json.loads(norm.normalize_body('{"ok": true, "n": 1, "big": 99999999999999}') or "") == {
        "big": 99999999999999, "n": 1, "ok": True,
    }


def test_uuid_keyed_map_does_not_lose_entries(norm: Normalizer) -> None:
    out = json.loads(norm.normalize_body(json.dumps({U1: 1, U4: 2})) or "")
    assert len(out) == 2 and all(k.startswith(UUID) for k in out)


# --- security-critical: Phase A placeholders survive Phase B -------------------

def test_phase_a_then_b_on_leak_fixture(cfg: AppConfig, norm: Normalizer, fixtures_dir: Path) -> None:
    raw = json.loads((fixtures_dir / "redaction_leak_check.json").read_text())
    e = raw["exchange"]
    ex = _ex(e["response_body"], url=e["url"],
             request_headers=tuple(tuple(h) for h in e["request_headers"]),
             response_headers=tuple(tuple(h) for h in e["response_headers"]))
    out = norm.normalize_exchange(Redactor(cfg.redaction).redact_exchange(ex))
    blob = out.model_dump_json()
    for secret in (raw["jwt"], raw["email"], raw["hex_id"], "s3cr3tSynthetic", "hunter2-synthetic"):
        assert secret not in blob
    body = json.loads(out.response_body or "")
    assert body["object_id"] == HEX_ID and body["created_at"] == ISO_TIMESTAMP and body["updated"] == UNIX_TS
    assert body["password"] == REDACTED and body["profile"]["bio"].endswith(JWT)
    names = [n for n, _ in out.response_headers]
    assert "ETag" not in names and dict(out.response_headers)["Set-Cookie"] == COOKIE
    assert f"access_token={REDACTED}" in out.url
