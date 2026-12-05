"""Config-driven noise filtering (`noise:` in config.yaml). Safe defaults: nothing is suppressed.

- `ignore_paths`: exchanges whose request path matches are skipped at import and
  left out of every analysis (so a later config change also applies to old data).
- `ignore_json_paths`: structural diff changes at a matching JSON path, or below
  it, are dropped before classification and signature hashing.
- `ignore_identifiers`: legitimately shared IDs are suppressed from cross-role
  identifier overlap. They are hashed in memory with the per-project HMAC key and
  compared to stored hashes; the raw values never reach SQLite or a report.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from fnmatch import fnmatchcase

from trafficdiff.config import NoiseConfig
from trafficdiff.signals import KIND_ORDER, hash_identifier

_ARRAY = "\x00"  # stands in for `[]` so fnmatch does not read it as a character class


def _glob_safe(text: str) -> str:
    return text.replace("[]", _ARRAY).replace("[", "[[]")


def _strip_root(path: str) -> str:
    if path.startswith("$."):
        return path[2:]
    return path[1:] if path.startswith("$") else path


def _ancestors(path: str) -> Iterable[str]:
    """`a.b[].c` -> `a`, `a.b`, `a.b[]`, `a.b[].c` (a path and every parent)."""
    for i, ch in enumerate(path):
        if ch in ".[" and i:
            yield path[:i]
    yield path


class NoiseFilter:
    def __init__(self, cfg: NoiseConfig | None = None) -> None:
        cfg = cfg or NoiseConfig()
        self._path_globs = [p for p in cfg.ignore_paths if not p.startswith("re:")]
        self._path_res = [re.compile(p[3:]) for p in cfg.ignore_paths if p.startswith("re:")]
        pats: list[str] = []
        for p in cfg.ignore_json_paths:
            p = _strip_root(p.strip())
            pats.append(_glob_safe(p))
            if p.startswith("*."):
                pats.append(_glob_safe(p[2:]))  # `*.requestId` also matches a top-level `requestId`
        self._json_globs = pats
        self._identifiers = tuple(cfg.ignore_identifiers)

    @property
    def active(self) -> bool:
        return bool(self._path_globs or self._path_res or self._json_globs or self._identifiers)

    def ignores_path(self, path: str) -> bool:
        path = path or "/"
        return any(fnmatchcase(path, g) for g in self._path_globs) or any(r.search(path) for r in self._path_res)

    def ignores_json_path(self, path: str) -> bool:
        """True for a diff path (`$.meta.timestamp`) matching a pattern, or below a matching parent."""
        if not self._json_globs or not path.startswith("$"):
            return False
        safe = [_glob_safe(a) for a in _ancestors(_strip_root(path)) if a]
        return any(fnmatchcase(a, g) for a in safe for g in self._json_globs)

    def identifier_hashes(self, key: bytes) -> frozenset[str]:
        """Keyed hashes of every configured identifier, for each identifier kind."""
        out: set[str] = set()
        for value in self._identifiers:
            for kind in KIND_ORDER:
                v = value.lower() if kind in ("email", "uuid") else value
                out.add(hash_identifier(key, kind, v))
        return frozenset(out)
