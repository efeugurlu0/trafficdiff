"""Temporary HAR workspace: created under `.trafficdiff/tmp/`, always removed.

This is ordinary file deletion plus directory cleanup. It is not a secure erase:
on SSDs and journaling or copy-on-write filesystems deleted data can remain
physically recoverable until it is overwritten. Use full-disk encryption if that
matters for your threat model.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

GITIGNORE_BODY = "# created by trafficdiff: local databases, temp captures and reports\n*\n"
_RETRIES = 5
_RETRY_DELAY = 0.2  # Windows can briefly hold a just-closed file open (indexers, AV)


@dataclass
class CleanupResult:
    state: str = "not_run"   # deleted | failed | not_run
    files_deleted: int = 0
    leftover: list[str] = field(default_factory=list)  # names only, relative to the temp dir

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {"state": self.state, "files_deleted": self.files_deleted}
        if self.leftover:
            out["leftover"] = self.leftover
        return out


def ensure_gitignored(folder: Path) -> None:
    """Drop a `*` .gitignore into `folder` (never overwrites an existing one)."""
    folder.mkdir(parents=True, exist_ok=True)
    gi = folder / ".gitignore"
    if not gi.exists():
        try:
            with open(gi, "x", encoding="utf-8") as fh:
                fh.write(GITIGNORE_BODY)
        except FileExistsError:
            pass


class TempWorkspace:
    def __init__(self, root: Path = Path(".trafficdiff")) -> None:
        self.root = root
        self.base = root / "tmp"
        self.path: Path | None = None
        self.cleanup_result = CleanupResult()

    def create(self) -> Path:
        ensure_gitignored(self.root)
        self.base.mkdir(parents=True, exist_ok=True)
        self.path = Path(tempfile.mkdtemp(prefix="capture-", dir=self.base))  # 0700 on POSIX
        return self.path

    def cleanup(self) -> CleanupResult:
        res = CleanupResult(state="deleted")
        path = self.path
        if path is None or not path.exists():
            self.cleanup_result = res
            return res
        for item in sorted(path.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            kind = _remove(item)
            if kind == "file":
                res.files_deleted += 1
            elif kind is None:
                res.leftover.append(str(item.relative_to(path)))
        if not _remove(path):
            res.leftover.append(".")
        if res.leftover:
            res.state = "failed"
        try:
            self.base.rmdir()  # only succeeds when no other capture is using it
        except OSError:
            pass
        self.cleanup_result = res
        return res


def _remove(item: Path) -> str | None:
    """Delete a file or empty directory with a few retries; 'file' / 'dir' on success."""
    for attempt in range(_RETRIES):
        try:
            if item.is_dir() and not item.is_symlink():
                item.rmdir()
                return "dir"
            item.unlink()
            return "file"
        except FileNotFoundError:
            return "file"
        except PermissionError:
            if os.name == "nt":
                try:
                    os.chmod(item, 0o600)
                except OSError:
                    pass
        except OSError:
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
                if not item.exists():
                    return "dir"
        if attempt < _RETRIES - 1:
            time.sleep(_RETRY_DELAY)
    return None
