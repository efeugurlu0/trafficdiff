"""Safe, deterministic bulk triage (v1.0 `mark-reviewed`).

- Selection = AND of finding IDs and filters (`--endpoint`, `--priority`,
  `--signal-type`); at least one selector is required, so nothing is ever
  marked by accident. Unknown IDs fail the whole command before any write.
- `--dry-run` computes the exact same plan and writes nothing.
- Idempotent: an already reviewed finding with the same note is "unchanged";
  a repeated run reports 0 changes. `reviewed_at` keeps its first value.
- Notes pass through the Phase A redactor's free-text pass (key=value secrets,
  auth schemes, base64 credentials, JWTs, email / phone PII) plus a
  high-entropy token / long-hex / UUID sweep, are stripped of control
  characters and capped at `NOTE_MAX_LEN`, so a secret pasted into a note
  never reaches SQLite.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from trafficdiff.findings import Finding
from trafficdiff.redactor import JWT, JWT_RE, REDACTED, Redactor
from trafficdiff.signals import is_high_entropy_token
from trafficdiff.storage import NOTE_MAX_LEN, Repository

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=.~%]{20,}")
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_LONG_HEX = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
_FINDING_REF = re.compile(r"^(df|rp)_[0-9a-f]{16}$")
# loose `key: value` / `key = value` pairs in prose (the redactor's KV pass expects key=value)
_KEY_SEP = re.compile(r"(?i)\b([a-z][a-z0-9_\-]{1,40})(\s*[:=]\s*)([\"']?)")
_VALUE = re.compile(r"[^\s\"',;]+")
_CREDENTIAL_WORDS = frozenset({"cookie", "authorization", "auth", "bearer", "apikey", "api-key", "x-api-key"})


def redact_note(note: str, redactor: Redactor) -> str:
    text = _CONTROL.sub(" ", note).strip()
    text = redactor.redact_text(JWT_RE.sub(JWT, text))

    text = _redact_loose_pairs(text, redactor)

    def token(m: re.Match[str]) -> str:
        tok = m.group(0)
        if _FINDING_REF.match(tok):  # finding references in notes are fine
            return tok
        return REDACTED if is_high_entropy_token(tok) else tok

    text = _TOKENISH.sub(token, text)
    text = _UUID.sub(REDACTED, text)
    text = _LONG_HEX.sub(lambda m: m.group(0) if _FINDING_REF.match(m.group(0)) else REDACTED, text)
    if len(text) > NOTE_MAX_LEN:
        text = text[: NOTE_MAX_LEN - 3] + "..."
    return text


def _redact_loose_pairs(text: str, redactor: Redactor) -> str:
    out, pos = [], 0
    for m in _KEY_SEP.finditer(text):
        key = m.group(1)
        if m.start() < pos or not (redactor.is_sensitive_key(key) or redactor.is_sensitive_header(key)
                                   or key.lower() in _CREDENTIAL_WORDS):
            continue
        value = _VALUE.match(text, m.end())
        if value is None or value.group(0) == REDACTED:
            continue
        out += [text[pos:m.end()], REDACTED]
        pos = value.end()
    out.append(text[pos:])
    return "".join(out)


@dataclass(frozen=True, slots=True)
class TriagePlan:
    matched: tuple[str, ...]
    newly_reviewed: tuple[str, ...]
    note_updated: tuple[str, ...]      # already reviewed, note changes
    unchanged: tuple[str, ...]
    note: str | None

    @property
    def changed(self) -> int:
        return len(self.newly_reviewed) + len(self.note_updated)


def plan(selected: Sequence[Finding], note: str | None) -> TriagePlan:
    new, upd, same = [], [], []
    for f in selected:
        if not f.reviewed:
            new.append(f.finding_id)
        elif note is not None and note != f.note:
            upd.append(f.finding_id)
        else:
            same.append(f.finding_id)
    return TriagePlan(tuple(f.finding_id for f in selected), tuple(new), tuple(upd), tuple(same), note)


def apply(repo: Repository, project_id: int, p: TriagePlan, now: str | None = None) -> None:
    changes = [(fid, True, p.note) for fid in p.newly_reviewed] + [(fid, False, p.note) for fid in p.note_updated]
    if changes:
        repo.apply_reviews(project_id, changes, now=now)
