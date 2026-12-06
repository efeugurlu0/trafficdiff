"""Shared import pipeline used by `import` and `capture`.

capture file -> importer (scope filter) -> noise.ignore_paths -> GraphQL batch split
-> identifier hashes + JWT structure (in memory) -> Phase A redaction (fail closed, whole
file before any write) -> storage + inventory endpoints.

Nothing raw is written to SQLite. `IngestProgress` counts records as they are written, so a
caller can report a partial import accurately if a database error interrupts the writes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from collections.abc import Callable

from trafficdiff.config import AppConfig, HostMatcher
from trafficdiff.importer import CapturedExchange, import_capture
from trafficdiff.inventory import endpoint_key
from trafficdiff.noise import NoiseFilter
from trafficdiff.passive.js_miner import JS_FACTS_VERSION, MinerSettings, ScriptRecord, merge_facts, mine_response
from trafficdiff.redactor import RedactionError, Redactor
from trafficdiff.storage import CaptureIn, Repository

Prepared = list[tuple[CapturedExchange, list[tuple[str, str, str]]]]
# (exchanges, redactor, identifier key, markers) -> Phase A-redacted records; raises RedactionError
PrepareFn = Callable[[list[CapturedExchange], Redactor, bytes, list[str]], Prepared]
ToRowFn = Callable[[CapturedExchange, str, str], CaptureIn]


@dataclass
class IngestProgress:
    """Mutable progress of one file: `written` counts records committed so far."""

    total: int = 0
    written: int = 0


@dataclass(frozen=True)
class FileImport:
    source_file: str
    kept: int
    records: int
    endpoints: int
    skipped_out_of_scope: int
    skipped_invalid: int
    ignored: int
    scripts: int = 0

    def summary(self, project: str, label: str) -> str:
        batch = f", {self.records} records after GraphQL batch split" if self.records != self.kept else ""
        noisy = f", {self.ignored} ignored by noise rules" if self.ignored else ""
        js = f"; {self.scripts} scripts mined" if self.scripts else ""
        return (
            f"imported {self.kept} exchanges{batch} into {project!r} as {label!r} "
            f"({self.endpoints} endpoints; skipped {self.skipped_out_of_scope} out of scope, "
            f"{self.skipped_invalid} invalid{noisy}){js}"
        )


@dataclass
class Ingestor:
    """Pipeline objects built once from the config and reused for every file.

    `prepare` is the in-memory Phase A step (cli._prepare_file) and `to_row` builds the
    storage row, so `import` and `capture` share one implementation.
    """

    cfg: AppConfig
    prepare: PrepareFn
    to_row: ToRowFn
    matcher: HostMatcher = field(init=False)
    redactor: Redactor = field(init=False)
    noise: NoiseFilter = field(init=False)
    miner: MinerSettings = field(init=False)

    def __post_init__(self) -> None:
        self.matcher = HostMatcher(self.cfg.scope)
        self.redactor = Redactor(self.cfg.redaction)
        self.noise = NoiseFilter(self.cfg.noise)
        self.miner = miner_settings(self.cfg, self.matcher)

    def mine_scripts(self, exchanges: list[CapturedExchange]) -> list[ScriptRecord]:
        """v1.3: value-free facts of the raw (in-memory, unredacted) script / HTML responses."""
        merged: dict[tuple[str, str], dict] = {}
        if not self.miner.enabled:
            return []
        for ex in exchanges:
            rec = mine_response(ex.url, ex.host, ex.status_code, ex.response_mime, ex.response_body, self.miner)
            if rec is not None:
                key = (rec.host, rec.route)
                merged[key] = merge_facts(merged.get(key, {}), rec.facts)
        return [ScriptRecord(h, r, f) for (h, r), f in sorted(merged.items())]

    def save_scripts(self, repo: Repository, pid: int, label: str, records: list[ScriptRecord], source: str) -> int:
        for rec in records:
            repo.upsert_script_facts(pid, label, rec.host, rec.route, source, rec.facts, JS_FACTS_VERSION,
                                     merge=merge_facts)
        return len(records)

    def ingest_file(
        self, repo: Repository, pid: int, label: str, file: str | Path, fmt: str = "auto",
        progress: IngestProgress | None = None, source_name: str | None = None, source: str = "import",
    ) -> FileImport:
        """Import one file. Raises CaptureImportError / RedactionError before any write."""
        progress = progress if progress is not None else IngestProgress()
        result = import_capture(file, self.matcher, fmt)
        if source_name is not None:
            result = result.model_copy(update={"source_file": source_name})
        kept = [ex for ex in result.exchanges if not self.noise.ignores_path(ex.path)]
        ignored = len(result.exchanges) - len(kept)
        id_key = repo.identifier_key(pid)
        scripts = self.mine_scripts(kept)  # in memory, before redaction; bodies are not kept
        # Phase A for the whole file first, in memory: if any exchange cannot be
        # redacted safely, nothing from this file is written (fail closed).
        try:
            prepared = self.prepare(kept, self.redactor, id_key, self.cfg.signals.identifier_markers)
        except RedactionError as exc:
            raise RedactionError(f"{Path(file).name}: {exc}") from None
        progress.total = len(prepared)
        endpoints: set[int] = set()
        for ex, ids in prepared:
            k = endpoint_key(ex)
            eid = repo.upsert_endpoint(pid, k.method, k.host, k.path_template, k.query_keys, k.content_type)
            endpoints.add(eid)
            cid = repo.add_capture(pid, self.to_row(ex, label, result.source_file), endpoint_id=eid)
            repo.add_sightings(pid, cid, ids)
            progress.written += 1
        self.save_scripts(repo, pid, label, scripts, source)
        return FileImport(
            source_file=result.source_file, kept=len(kept), records=len(prepared), endpoints=len(endpoints),
            skipped_out_of_scope=result.skipped_out_of_scope, skipped_invalid=result.skipped_invalid,
            ignored=ignored, scripts=sum(1 for r in scripts if not r.facts.get("skipped")),
        )


def miner_settings(cfg: AppConfig, matcher: HostMatcher) -> MinerSettings:
    p = cfg.passive
    return MinerSettings(enabled=p.enabled and p.js_mining, max_bytes=p.js_max_bytes,
                         extra_prefixes=frozenset(p.js_api_prefixes), in_scope=matcher.is_host_allowed)
