"""Strict UI / URL denylist for browser capture.

A GET is never assumed safe: link URLs, link text, accessible names (`aria-label`,
`aria-labelledby`), titles and form / button intent are all checked.

Matching is per word, not per substring: text is split on camelCase and on any
non-alphanumeric separator, then every contiguous run of words is joined and
compared with each deny word (separators removed). So `Sign out`, `sign-out`,
`SignOut` and `/signout` all match `signout`; `/password-reset` and `resetPassword`
match `reset`; `cancellation-policy` and `presets` do not. A few plain suffixes
(`s`, `d`, `ed`, `ing`) are accepted (`logouts`, `removed`, `deleting`).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

DEFAULT_DENY_WORDS: tuple[str, ...] = (
    "logout", "signout", "sign-out", "delete", "remove", "destroy", "cancel",
    "revoke", "deactivate", "unsubscribe", "reset",
)
# v1.2: extra words checked only before a button click (never for links or URLs)
CLICK_DENY_WORDS: tuple[str, ...] = (
    "submit", "confirm", "save", "send", "pay", "purchase", "buy", "checkout", "order", "approve",
    "accept", "publish", "transfer", "invite", "archive", "upload", "import",
)
_SUFFIXES = ("", "s", "d", "ed", "ing")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_SPLIT = re.compile(r"[^a-z0-9]+")
MAX_WORDS_PER_FIELD = 400


@dataclass(frozen=True)
class DenyMatch:
    word: str    # the deny word as configured, e.g. "sign-out"
    field: str   # which field matched: url, text, aria, title, intent


def _canonical(word: str) -> str:
    return _SPLIT.sub("", word.lower())


def tokenize(text: str) -> list[str]:
    spaced = _CAMEL.sub(" ", text)
    return [t for t in _SPLIT.split(spaced.lower()) if t][:MAX_WORDS_PER_FIELD]


def url_text(url: str) -> str:
    """The parts of a URL that are checked: path, query and fragment (never the host)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    return unquote(" ".join((parts.path, parts.query, parts.fragment)))


class Denylist:
    def __init__(self, extra_words: Iterable[str] = ()) -> None:
        words = list(DEFAULT_DENY_WORDS) + [w for w in extra_words if w not in DEFAULT_DENY_WORDS]
        self.words: tuple[str, ...] = tuple(words)
        self._canon: dict[str, str] = {}
        for w in words:
            self._canon.setdefault(_canonical(w), w)
        self._max_parts = max(len(tokenize(w)) for w in words)

    def match_text(self, text: str) -> str | None:
        """The deny word found in `text`, or None."""
        if not text:
            return None
        tokens = tokenize(text)
        for i in range(len(tokens)):
            joined = ""
            for j in range(i, min(i + self._max_parts, len(tokens))):
                joined += tokens[j]
                for suffix in _SUFFIXES:
                    if suffix and not joined.endswith(suffix):
                        continue
                    stem = joined[: len(joined) - len(suffix)] if suffix else joined
                    hit = self._canon.get(stem)
                    if hit is None and suffix in ("ed", "ing"):
                        hit = self._canon.get(stem + "e")  # deleting, removed -> delete, remove
                    if hit is not None:
                        return hit
        return None

    def match_url(self, url: str) -> DenyMatch | None:
        word = self.match_text(url_text(url))
        return DenyMatch(word, "url") if word else None

    def match_fields(self, fields: Mapping[str, str]) -> DenyMatch | None:
        """Check fields in a fixed order (`url` is parsed as a URL); first match wins."""
        for name in ("url", "text", "aria", "title", "intent", "name"):
            value = fields.get(name)
            if not value:
                continue
            if name == "url":
                hit = self.match_url(value)
                if hit:
                    return hit
            else:
                word = self.match_text(value)
                if word:
                    return DenyMatch(word, name)
        return None
