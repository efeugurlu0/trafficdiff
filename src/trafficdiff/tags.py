"""Lightweight rule-based endpoint tags (v1.0): analyst context, never a verdict.

Tags come from exact keyword matches on the path template's words (split on
`/`, `-`, `_`, `.`, camelCase; ID placeholders and the host are ignored) and the
GraphQL operation name. Adjacent words are also joined (`sign-in` -> `signin`).
Pure, deterministic and computed at read time, so nothing is stored and a rule
change never needs a migration.
"""

from __future__ import annotations

import re

TAGS = ("auth", "admin", "billing", "export", "upload", "graphql", "user_profile")

_RULES: dict[str, frozenset[str]] = {
    "auth": frozenset({
        "login", "logout", "signin", "signout", "signup", "register", "auth", "authn", "authz", "authenticate",
        "authorize", "oauth", "oauth2", "token", "tokens", "session", "sessions", "sso", "saml", "oidc",
        "password", "passwords", "mfa", "2fa", "otp", "totp", "jwks", "credentials",
    }),
    "admin": frozenset({
        "admin", "admins", "administrator", "internal", "manage", "management", "staff", "superuser",
        "sudo", "backoffice", "moderation", "moderator", "impersonate",
    }),
    "billing": frozenset({
        "billing", "bill", "bills", "payment", "payments", "pay", "invoice", "invoices", "subscription",
        "subscriptions", "checkout", "card", "cards", "refund", "refunds", "charge", "charges", "pricing",
        "wallet", "transaction", "transactions", "payout", "payouts", "receipt", "receipts",
    }),
    "export": frozenset({
        "export", "exports", "download", "downloads", "report", "reports", "csv", "xlsx", "pdf", "backup",
        "backups", "dump",
    }),
    "upload": frozenset({
        "upload", "uploads", "attachment", "attachments", "file", "files", "media", "import", "imports",
        "avatar", "avatars", "image", "images", "document", "documents",
    }),
    "graphql": frozenset({"graphql", "gql"}),
    "user_profile": frozenset({
        "user", "users", "me", "profile", "profiles", "account", "accounts", "settings", "preferences",
        "member", "members", "customer", "customers",
    }),
}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT = re.compile(r"[^A-Za-z0-9]+")


def _words(text: str) -> list[str]:
    out: list[str] = []
    for chunk in _SPLIT.split(text):
        if not chunk or chunk.lower() == "id":
            continue
        out.extend(w.lower() for w in _CAMEL.split(chunk) if w)
    return out


def path_of(endpoint: str) -> str:
    """`api.t.com/api/users/{id}` -> `/api/users/{id}`; a bare path is returned as is."""
    i = endpoint.find("/")
    return endpoint[i:] if i >= 0 else ""


def endpoint_tags(endpoint: str, operation: str | None = None) -> tuple[str, ...]:
    """Tags for an endpoint (host is ignored) and optional GraphQL operation, in fixed `TAGS` order."""
    endpoint, sep, embedded = endpoint.partition("::")  # GraphQL endpoint keys: `/graphql::Operation`
    operation = operation or (embedded if sep else None)
    words = _words(path_of(endpoint).replace("{id}", "/"))
    if operation and operation != "<anonymous>":
        words += _words(operation)
    vocab = set(words) | {a + b for a, b in zip(words, words[1:], strict=False)}
    found = {tag for tag, keys in _RULES.items() if vocab & keys}
    if operation:
        found.add("graphql")
    return tuple(t for t in TAGS if t in found)
