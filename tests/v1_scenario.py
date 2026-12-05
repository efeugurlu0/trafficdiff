"""Shared deterministic workspace for the v1.0 tests (and the v0.4 golden-output generator).

Three auth contexts: A (HAR), B (HAR), unauth (Burp XML). Every secret and concrete
identifier is a canary that must never appear in any v1.0 analyst output.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2MS1jYW5hcnkifQ.djEtY2FuYXJ5LXNpZ25hdHVyZQ"
CANARY = {
    "a_cookie": "ZqV1CookieACanary4401",
    "b_cookie": "ZqV1CookieBCanary4402",
    "a_api_key": "ZqV1ApiKeyACanary4403",
    "b_bearer": "ZqV1BearerBCanary4404",
    "replay_bearer": "ZqV1ReplayBearerCanary4405",
    "query_token": "ZqV1QueryTokenCanary4406",
    "body_password": "ZqV1BodyPasswordCanary4407",
    "resp_secret": "ZqV1RespSecretCanary4408",
    "email": "v1.canary.alice@example.test",
    "note_secret": "ZqV1NoteSecretCanary4409xY",
}
# concrete identifiers: numeric (6+ digits), UUID, long hex
IDS = {
    "user_a": "48151623",
    "user_b": "42424242",
    "uuid": "7d444840-9dc0-41d2-8f3b-2a3b5c6d7e8f",
    "hex": "deadbeefcafebabe0123",
    "order": "99887766",
}
SECRETS = (JWT, *CANARY.values())
IDENTIFIERS = tuple(IDS.values())


def _hdr(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": n, "value": v} for n, v in pairs]


def har_entry(method: str, url: str, body: Any, status: int = 200, req_headers: list[tuple[str, str]] | None = None,
              post: tuple[str, str] | None = None, resp_headers: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    req: dict[str, Any] = {"method": method, "url": url, "headers": _hdr(req_headers or [])}
    if post:
        req["postData"] = {"mimeType": post[0], "text": post[1]}
    return {"request": req, "response": {
        "status": status,
        "headers": _hdr([("Content-Type", "application/json"), *(resp_headers or [])]),
        "content": {"mimeType": "application/json", "text": json.dumps(body)}}}


def _auth(role: str) -> list[tuple[str, str]]:
    if role == "A":
        return [("Authorization", f"Bearer {JWT}"), ("Cookie", f"sid={CANARY['a_cookie']}; theme=dark"),
                ("X-API-Key", CANARY["a_api_key"]), ("Accept", "application/json")]
    return [("Authorization", f"Bearer {CANARY['b_bearer']}"), ("Cookie", f"sid={CANARY['b_cookie']}"),
            ("Accept", "application/json")]


def _role_har(role: str) -> dict[str, Any]:
    uid = IDS["user_a"] if role == "A" else IDS["user_b"]
    h = _auth(role)
    profile_a = {"id": int(uid), "email": CANARY["email"], "isAdmin": False, "token": CANARY["resp_secret"],
                 "orders": [{"id": int(IDS["order"]), "total": 5, "owner": uid}],
                 "ref": IDS["uuid"]}
    profile_b = {"id": int(uid), "orders": [{"id": int(IDS["order"])}], "ref": IDS["uuid"]}
    entries = [
        har_entry("GET", f"https://api.target.com/api/users/{uid}?expand=orders&token={CANARY['query_token']}",
                  profile_a if role == "A" else profile_b, req_headers=h),
        har_entry("GET", f"https://api.target.com/api/v1/admin/reports/{IDS['uuid']}/export",
                  {"rows": [{"amount": 1, "account": IDS["hex"]}]} if role == "A" else {"error": "denied"},
                  status=200 if role == "A" else 403, req_headers=h),
        har_entry("GET", f"https://api.target.com/api/billing/invoices/{IDS['hex']}",
                  {"invoice": {"id": IDS["hex"], "amount": 10, "card_last4": "4242"}}
                  if role == "A" else {"invoice": {"id": IDS["hex"], "amount": "10"}}, req_headers=h),
        har_entry("PATCH", f"https://api.target.com/api/users/{uid}/settings", {"ok": True},
                  req_headers=[*h, ("Content-Type", "application/json")],
                  post=("application/json", json.dumps({"password": CANARY["body_password"],
                                                        "profile": {"displayName": "x", "email": CANARY["email"]},
                                                        "roles": ["member"]}))),
        har_entry("POST", "https://api.target.com/graphql", {"data": {"viewer": {"id": uid, "plan": "pro"}}},
                  req_headers=[*h, ("Content-Type", "application/json")],
                  post=("application/json", json.dumps({"operationName": "GetViewerProfile",
                                                        "query": "query GetViewerProfile($id: ID!) { viewer }",
                                                        "variables": {"id": uid}}))),
    ]
    if role == "A":
        entries.append(har_entry("GET", "https://api.target.com/api/items?page=1", {"items": [{"id": 1}]},
                                 req_headers=h))
    else:
        entries.append(har_entry("GET", "https://api.target.com/api/items?page=2", {"items": [{"id": 2}, {"id": 3}]},
                                 req_headers=h))
    return {"log": {"version": "1.2", "entries": entries}}


def _burp_item(url: str, method: str, path: str, status: int, body: str) -> str:
    req = f"{method} {path} HTTP/1.1\r\nHost: api.target.com\r\nAccept: application/json\r\n\r\n".encode()
    resp = (f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\r\n{body}").encode()
    enc = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return (f"<item><url><![CDATA[{url}]]></url><method>{method}</method>"
            f'<request base64="true"><![CDATA[{enc(req)}]]></request><status>{status}</status>'
            f'<response base64="true"><![CDATA[{enc(resp)}]]></response></item>')


def burp_unauth() -> bytes:
    items = [
        _burp_item(f"https://api.target.com/api/users/{IDS['user_a']}?expand=orders", "GET",
                   f"/api/users/{IDS['user_a']}?expand=orders", 401, '{"error":"login required"}'),
        _burp_item(f"https://api.target.com/api/billing/invoices/{IDS['hex']}", "GET",
                   f"/api/billing/invoices/{IDS['hex']}", 200, json.dumps({"invoice": {"id": IDS["hex"]}})),
    ]
    return ('<?xml version="1.0"?>\n<items burpVersion="t">' + "".join(items) + "</items>\n").encode("utf-8")


def build_workspace(work: Path, replay: bool = True) -> Path:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    if replay:
        cfg["replay"] = {"allowed_hosts": ["api.target.com"],
                         "credentials": {"B": {"headers": {"Authorization": "env:TD_V1_B_AUTH"}}}}
    (work / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    (work / "a.har").write_text(json.dumps(_role_har("A")), encoding="utf-8")
    (work / "b.har").write_text(json.dumps(_role_har("B")), encoding="utf-8")
    (work / "unauth.xml").write_bytes(burp_unauth())
    return work


SETUP = (
    ("init", "demo"),
    ("import", "a.har", "-p", "demo", "-l", "A"),
    ("import", "b.har", "-p", "demo", "-l", "B"),
    ("import", "unauth.xml", "-p", "demo", "-l", "unauth"),
)

# v0.1-v0.4 commands whose default output must stay byte-identical in v1.0
LEGACY = (
    ("inventory", ("inventory", "-p", "demo")),
    ("diff", ("diff", "-p", "demo", "--a", "A", "--b", "B")),
    ("diff_unauth", ("diff", "-p", "demo", "--a", "A", "--b", "unauth")),
    ("list", ("list", "-p", "demo")),
    ("matrix_md", ("matrix", "-p", "demo")),
    ("matrix_json", ("matrix", "-p", "demo", "-f", "json")),
    ("matrix_ab", ("matrix", "-p", "demo", "--a", "A", "--b", "B")),
    ("signals_md", ("signals", "-p", "demo", "--a", "A", "--b", "B")),
    ("signals_json", ("signals", "-p", "demo", "--a", "A", "--b", "B", "-f", "json")),
    ("export_md", ("export", "-p", "demo", "-o", "legacy.md")),
    ("export_json", ("export", "-p", "demo", "-f", "json", "-o", "legacy.json")),
    ("export_nomatrix", ("export", "-p", "demo", "--no-matrix", "--no-signals", "-o", "legacy2.md")),
    ("replay_dry", ("replay", "a.har", "-p", "demo", "--source-role", "A", "--as-role", "B")),
    ("replay_dry_json", ("replay", "a.har", "-p", "demo", "--source-role", "A", "--as-role", "B", "--json")),
    ("replay_results", ("replay-results", "-p", "demo")),
    ("list_unreviewed", ("list", "-p", "demo", "--unreviewed")),
)
FILES = ("legacy.md", "legacy.json", "legacy2.md")


# --- in-memory replay transport (no socket, no DNS) --------------------------------------------

PUBLIC_IP = "93.184.216.34"


class FakeTransport:
    """Answers like a careless server: echoes the credential and a server-side secret back."""

    def __init__(self, mode: str = "ok") -> None:
        self.mode = mode
        self.sent: list[Any] = []

    def send(self, req: Any, pinned_ip: str, limits: Any) -> Any:
        from trafficdiff.replay.transport import TransportError, TransportResponse

        self.sent.append(req)
        if self.mode == "boom":
            raise RuntimeError("unexpected transport bug")
        if self.mode == "timeout":
            raise TransportError("timeout")
        if self.mode == "429":
            return TransportResponse(429, (("Retry-After", "5"),), b"", 0, False)
        if self.mode == "503":
            return TransportResponse(503, (("Retry-After", "5"),), b"", 0, False)
        if self.mode == "redirect":
            return TransportResponse(302, (("Location", "https://evil.example/steal"),), b"", 0, False)
        auth = dict(req.headers).get("Authorization", "")
        path = req.target.path
        if "/admin/" in path:
            return TransportResponse(403, (("Content-Type", "application/json"),), b'{"error":"denied"}', 18, False)
        body = json.dumps({"id": IDS["user_b"], "orders": [{"id": int(IDS["order"])}], "echo": auth,
                           "session_token": CANARY["resp_secret"], "ref": IDS["uuid"]}).encode()
        return TransportResponse(200, (("Content-Type", "application/json"), ("X-Echo", auth),
                                       ("Set-Cookie", f"sid={CANARY['resp_secret']}")), body, len(body), False)


def install_fake_replay(monkeypatch: Any, transport: FakeTransport, ip: str = PUBLIC_IP) -> None:
    from trafficdiff import cli

    monkeypatch.setattr(cli, "_replay_transport", lambda ca: transport)
    monkeypatch.setattr(cli, "_replay_resolver", lambda host, port: [ip])
    monkeypatch.setattr(cli, "_replay_sleep", lambda s: None)
    monkeypatch.setenv("TD_V1_B_AUTH", f"Bearer {CANARY['replay_bearer']}")
