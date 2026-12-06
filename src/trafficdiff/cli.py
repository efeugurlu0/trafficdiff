"""Module 10 — cli: typer CLI wiring every module.

Pipelines:
  import:  importer (pure; HAR or Burp XML) -> noise.ignore_paths -> GraphQL batch split
           -> identifier hashes + JWT structure (in memory) -> redactor (Phase A, fail closed,
           whole file before any write) -> GraphQL operation, request key paths, resource hash
           -> storage + inventory endpoints (no raw secret is ever written to SQLite)
  diff:    storage -> normalizer (Phase B) -> differ -> dedup (evidence + upsert)
  matrix:  storage -> normalizer (Phase B) -> Authorization Boundary Matrix
           (--a/--b two-role layout, or N auth contexts with Review Priority; never findings)
  signals: storage -> normalizer (Phase B) -> passive review signals
           (identifier overlap, mass-assignment surface; never findings)
  export:  storage -> exporter (budgeted md/json + compact matrix + signals) -> file on disk
  replay:  capture file (RAM) -> replay.scrub (auth swap, pre-send gate) -> dry-run report, or
           replay.hostguard (DNS once, IP pin) -> replay.transport -> replay.outcome
           -> replay.persist (Phase A) -> storage (origin='replay'; hidden unless --include-replay)

  status:  storage -> findings (stable finding IDs) -> Layer 1 dashboard (counts and IDs only)
  export --profile claude: findings -> Layer 2 priority-ordered, capped briefing (stdout or -o)
  show:    one finding_id -> Layer 3 redacted evidence + display-only verification templates
  mark-reviewed: IDs and/or filters -> triage plan (--dry-run writes nothing) -> one transaction
  capture: (extra `browser`) manual login -> capture.guard (scope, mutations, denylist, per-hop
           redirects) -> capture.explorer (Role A discovery / Role B plan replay) -> temp HAR
           -> ingest (same pipeline as import) -> plan + coverage report -> temp cleanup

Exit codes: 0 ok, 1 operational error (unknown project, bad HAR, nothing to
diff, unknown finding / signature), 2 usage or invalid config. `replay` (active)
additionally: 3 stopped by a scope / fail-closed safety check, 4 stopped by an
unexpected or repeated transport failure, 5 stopped because the target pushed
back (429, or 503 with Retry-After). Completion and `--max-requests` exit 0.
`capture`: 0 done (limits reported, not errors), 1 failed / partial import, failed temp
cleanup or browser failure, 2 usage or missing extra, 130 interrupted.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from trafficdiff import __version__
from trafficdiff.annotate import annotate
from trafficdiff import briefing, findings as findings_mod, triage
from trafficdiff.config import AppConfig, ConfigError, HostMatcher, load_config
from trafficdiff.dedup import build_evidence, record_diffs
from trafficdiff.differ import diff_roles
from trafficdiff.exporter import ExportError, export_report, write_report
from trafficdiff.graphql import decompose_all
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.session import CaptureOutcome, ImportOutcome
from trafficdiff.ingest import IngestProgress, Ingestor, miner_settings
from trafficdiff.passive.js_miner import JS_FACTS_VERSION, ScriptCollector, merge_facts
from trafficdiff.importer import FORMATS, CapturedExchange, CaptureImportError
from trafficdiff.inventory import EndpointKey, endpoint_key
from trafficdiff.matrix import (
    BoundaryMatrix,
    RoleMatrix,
    build_matrix,
    build_role_matrix,
    render_matrix_json,
    render_matrix_md,
    render_role_matrix_json,
    render_role_matrix_md,
    summarize,
    summarize_role_matrix,
)
from trafficdiff.jwtmeta import extract_jwt_metadata
from trafficdiff.passive.facts import extract_facts
from trafficdiff.passive import rules as passive_rules
from trafficdiff.passive.engine import PassiveResult, PassiveSettings
from trafficdiff.passive.rules import FACTS_VERSION
from trafficdiff.noise import NoiseFilter
from trafficdiff.observations import CREDENTIAL_HEADERS, passive_observations
from trafficdiff.normalizer import Normalizer
from trafficdiff.priority import PRIORITY_NOTE, rank
from trafficdiff.redactor import REDACTION_FAILED, RedactionError, Redactor
from trafficdiff.signals import (
    ReviewSignals,
    Sighting,
    build_signals,
    endpoint_label,
    extract_identifiers,
    hashed_sightings,
    render_signals_json,
    render_signals_md,
    summarize_signals,
)
from trafficdiff.priority import is_unauthenticated
from trafficdiff.identity import RESOURCE_REF_LEN
from trafficdiff.replay.hostguard import Resolver, system_resolver
from trafficdiff.replay.outcome import NOTE as REPLAY_NOTE
from trafficdiff.replay.persist import persist_run
from trafficdiff.replay.reader import read_sources
from trafficdiff.replay.runner import PlannedRequest, ReplaySettings, Runner, RunReport
from trafficdiff.replay.runner import plan as replay_plan
from trafficdiff.replay.scrub import RoleCredentials, ScrubPolicy
from trafficdiff.replay.transport import PinnedTransport, Transport
from trafficdiff.storage import AnomalyRow, CaptureIn, CaptureRow, Repository, StorageError, connect

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2
EXIT_REPLAY_SAFETY, EXIT_REPLAY_TRANSPORT, EXIT_REPLAY_PUSHBACK = 3, 4, 5

app = typer.Typer(
    name="trafficdiff",
    help="Passive, offline HAR / Burp XML analyzer: structural JSON diff and authorization boundary "
         "matrix across auth contexts. Review Priority (R0-R3) orders attention; it is not a severity.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
LEGACY_FORMAT_WORDS = {"har": "har", "burp": "burp-xml", "burp-xml": "burp-xml"}


@dataclass
class State:
    config_path: Path = Path("config.yaml")


ProjectOpt = Annotated[str, typer.Option("--project", "-p", help="Project name.")]


def _fail(msg: str, code: int = EXIT_ERROR) -> NoReturn:
    typer.echo(f"error: {msg}", err=True)
    raise typer.Exit(code)


def _state(ctx: typer.Context) -> State:
    obj = ctx.find_root().obj
    return obj if isinstance(obj, State) else State()


def _config(ctx: typer.Context) -> AppConfig:
    path = _state(ctx).config_path
    try:
        return load_config(path)
    except ConfigError as exc:
        _fail(str(exc), EXIT_USAGE)


@contextmanager
def _repo(cfg: AppConfig) -> Iterator[Repository]:
    try:
        conn = connect(cfg.storage.db_path)
    except (StorageError, sqlite3.Error, OSError) as exc:
        _fail(f"cannot open database {cfg.storage.db_path}: {exc}")
    try:
        yield Repository(conn)
    except StorageError as exc:
        _fail(str(exc))
    except sqlite3.Error as exc:  # type name only: driver messages are not shown
        _fail(f"database error ({type(exc).__name__})")
    finally:
        conn.close()


def _version_cb(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit(EXIT_OK)


@app.callback()
def main(
    ctx: typer.Context,
    config: Annotated[
        Path, typer.Option("--config", "-c", envvar="TRAFFICDIFF_CONFIG", help="Path to config.yaml.")
    ] = Path("config.yaml"),
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show import warnings.")] = False,
    version: Annotated[
        bool, typer.Option("--version", help="Print version and exit.", is_eager=True, callback=_version_cb)
    ] = False,
) -> None:
    logging.basicConfig(level=logging.WARNING if verbose else logging.ERROR, format="%(levelname)s %(message)s")
    ctx.obj = State(config_path=config)


# --- init -----------------------------------------------------------------------------

@app.command()
def init(ctx: typer.Context, project_name: Annotated[str, typer.Argument(help="New project name.")]) -> None:
    """Create a project in the local database."""
    cfg = _config(ctx)
    if not project_name.strip():
        _fail("project name must not be empty", EXIT_USAGE)
    with _repo(cfg) as repo:
        repo.create_project(project_name, str(_state(ctx).config_path))
    typer.echo(f"initialized project {project_name!r} in {cfg.storage.db_path}")


# --- import ---------------------------------------------------------------------------------

@app.command("import")
def import_cmd(
    ctx: typer.Context,
    files: Annotated[list[str], typer.Argument(
        help="Local capture file(s): .har or Burp Suite XML (.xml). `import har FILE` also works.",
        show_default=False)],
    project: ProjectOpt,
    label: Annotated[str, typer.Option("--label", "-l", help="Role label, e.g. A or B.")],
    fmt: Annotated[str, typer.Option(
        "--format", "-f", help="auto (by extension, then content), har or burp-xml.")] = "auto",
) -> None:
    """Import HAR / Burp XML files: scope filter -> Phase A redaction -> SQLite."""
    cfg = _config(ctx)
    if not label.strip():
        _fail("--label must not be empty", EXIT_USAGE)
    if files and files[0] in LEGACY_FORMAT_WORDS and len(files) > 1 and not Path(files[0]).exists():
        word = files.pop(0)
        fmt = LEGACY_FORMAT_WORDS[word] if fmt == "auto" else fmt
    if fmt not in ("auto", *FORMATS):
        _fail(f"--format must be one of: auto, {', '.join(FORMATS)}", EXIT_USAGE)
    ingestor = _ingestor(cfg)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        repo.identifier_key(pid)
        for file in files:
            try:
                result = ingestor.ingest_file(repo, pid, label, file, fmt)
            except (CaptureImportError, RedactionError) as exc:
                _fail(str(exc))
            typer.echo(result.summary(project, label))


def _ingestor(cfg: AppConfig) -> Ingestor:
    """The shared import pipeline (also used by `capture`), with this module's Phase A step."""
    return Ingestor(cfg, prepare=_prepare_file, to_row=_capture_in)


Prepared = list[tuple[CapturedExchange, list[tuple[str, str, str]]]]


def _prepare_file(
    exchanges: list[CapturedExchange], redactor: Redactor, id_key: bytes, markers: list[str]
) -> Prepared:
    """Raw exchanges -> (Phase A-redacted exchange, identifier hashes), all in memory.

    Everything that touches raw data (GraphQL batch split, identifier hashing,
    JWT structure, redaction) runs here. Any unexpected error becomes a
    `RedactionError` with a fixed message, raised outside the handler, so no
    raw value can surface through an exception message or a chained traceback.
    """
    out: Prepared = []
    failed = False
    try:
        for raw in decompose_all(exchanges):  # GraphQL batches -> one record per operation
            # identifier values are hashed in memory before redaction; raw values never persist
            ids = hashed_sightings(id_key, extract_identifiers(raw.response_body, markers, redactor.is_sensitive_key))
            jwt_meta = extract_jwt_metadata(raw)  # structure only (alg, kid presence, claim key names)
            facts = extract_facts(raw, redactor.is_sensitive_key)  # names, kinds, pattern IDs; never values
            ex = _annotate(redactor.redact_exchange(raw), id_key)  # Phase A before persistence
            out.append((ex.model_copy(update={"jwt_metadata": jwt_meta, "passive_facts": facts,
                                              "facts_version": FACTS_VERSION}), ids))
    except RedactionError:
        failed = True
    except Exception:  # noqa: BLE001 - fail closed on anything unexpected
        failed = True
    if failed:
        raise RedactionError(REDACTION_FAILED)
    return out


def _annotate(ex: CapturedExchange, id_key: bytes) -> CapturedExchange:
    """Derive value-free request features from the Phase A-redacted request body."""
    return annotate(ex, id_key)


def _capture_in(ex: CapturedExchange, label: str, source: str) -> CaptureIn:
    return CaptureIn(
        role_label=label, source_file=source, method=ex.method, url=ex.url, host=ex.host,
        path=ex.path, query_keys=ex.query_keys, status_code=ex.status_code,
        request_headers=ex.request_headers, response_headers=ex.response_headers,
        response_mime=ex.response_mime, response_body=ex.response_body,
        graphql_operation=ex.graphql_operation, request_key_paths=ex.request_key_paths,
        concrete_resource_hash=ex.concrete_resource_hash, jwt_metadata=ex.jwt_metadata,
        passive_facts=ex.passive_facts, facts_version=ex.facts_version,
    )


def _exchange(row: CaptureRow) -> CapturedExchange:
    return CapturedExchange(
        method=row.method, url=row.url, host=row.host, path=row.path, query_keys=row.query_keys,
        status_code=row.status_code, request_headers=row.request_headers,
        response_headers=row.response_headers, response_mime=row.response_mime,
        response_body=row.response_body, graphql_operation=row.graphql_operation,
        request_key_paths=row.request_key_paths, concrete_resource_hash=row.concrete_resource_hash,
        jwt_metadata=row.jwt_metadata,
    )


# --- inventory -----------------------------------------------------------------------------

@app.command()
def inventory(ctx: typer.Context, project: ProjectOpt) -> None:
    """List normalized endpoints with hit counts."""
    cfg = _config(ctx)
    with _repo(cfg) as repo:
        rows = repo.list_endpoints(repo.require_project(project))
    for e in rows:
        q = f"?{','.join(e.query_keys)}" if e.query_keys else ""
        typer.echo(f"{e.hit_count:>5}  {e.method:<7} {e.host}{e.path_template}{q}  [{e.content_type or '-'}]")
    typer.echo(f"{len(rows)} endpoints")


# --- diff ------------------------------------------------------------------------------------

@app.command()
def diff(
    ctx: typer.Context,
    project: ProjectOpt,
    a: Annotated[str, typer.Option("--a", help="Role A label.")],
    b: Annotated[str, typer.Option("--b", help="Role B label.")],
    endpoint: Annotated[str | None, typer.Option("--endpoint", help="Only this path template.")] = None,
) -> None:
    """Phase B normalize, diff Role A vs Role B, dedup findings into SQLite."""
    cfg = _config(ctx)
    if a == b:
        _fail("--a and --b must be different labels", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        side_a, side_b = _sides(cfg, repo, pid, project, a, b)
        diffs = diff_roles(side_a, side_b, endpoint=endpoint, ignore=NoiseFilter(cfg.noise).ignores_json_path)
        first_a = _first_by_key(side_a)
        first_b = _first_by_key(side_b)
        evidence = {d.key: build_evidence(d, first_a.get(d.key), first_b.get(d.key)) for d in diffs}
        ids = {
            EndpointKey(e.host, e.path_template, e.method, e.query_keys, e.content_type): e.id
            for e in repo.list_endpoints(pid)
        }
        report = record_diffs(repo, pid, diffs, a, b, evidence=evidence, endpoint_ids=ids,
                              sensitive_fields=cfg.review.sensitive_fields)
        sig = _signals(cfg, repo, pid, a, b, (side_a, side_b))
    structural = sum(1 for d in diffs if d.classification == "structural_anomaly")
    for row in sorted(report.rows, key=lambda r: rank(r.review_priority or "R3")):
        typer.echo(f"{row.signature_id}  {row.review_priority or '-'}  {row.classification:<25} "
                   f"{row.confidence:<6} x{row.occurrence_count}  {row.method} {row.endpoint_template}")
    typer.echo(
        f"{len(diffs)} findings ({structural} structural, {len(diffs) - structural} informational); "
        f"{report.new} new, {report.repeated} repeated"
    )
    if report.rows:
        typer.echo(PRIORITY_NOTE)
    typer.echo(f"review signals: {summarize_signals(sig) or 'none'} (details: trafficdiff signals)")


Sides = tuple[tuple[CapturedExchange, ...], tuple[CapturedExchange, ...]]


def _load_sides(cfg: AppConfig, repo: Repository, pid: int, a: str, b: str, include_replay: bool = False) -> Sides:
    """Phase B normalized captures for both labels (stored captures are Phase A redacted)."""
    return _load_role(cfg, repo, pid, a, include_replay), _load_role(cfg, repo, pid, b, include_replay)


def _load_role(cfg: AppConfig, repo: Repository, pid: int, label: str,
               include_replay: bool = False) -> tuple[CapturedExchange, ...]:
    """Phase B normalized captures for one auth context, minus `noise.ignore_paths`.

    Replay rows (v0.4) are only read with `include_replay`; they then come first for their role.
    """
    norm = Normalizer(cfg.normalization, cfg.redaction.placeholder_order)
    noise = NoiseFilter(cfg.noise)
    rows = repo.list_captures(pid, label, include_replay=include_replay)
    return norm.normalize_all(_exchange(r) for r in rows if not noise.ignores_path(r.path))


def _sides(cfg: AppConfig, repo: Repository, pid: int, project: str, a: str, b: str,
           include_replay: bool = False) -> Sides:
    side_a, side_b = _load_sides(cfg, repo, pid, a, b, include_replay)
    for label, side in ((a, side_a), (b, side_b)):
        if not side:
            _fail(f"no captures for label {label!r} in project {project!r}")
    return side_a, side_b


def _first_by_key(items: tuple[CapturedExchange, ...]) -> dict[EndpointKey, CapturedExchange]:
    out: dict[EndpointKey, CapturedExchange] = {}
    for ex in items:
        out.setdefault(endpoint_key(ex), ex)
    return out


# --- matrix ----------------------------------------------------------------------------------

IncludeReplayOpt = Annotated[bool, typer.Option(
    "--include-replay", help="Also read stored replay responses (v0.4); they come first for their role.")]
CategoryOpt = Annotated[str | None, typer.Option(
    "--category", help="authz|ssrf|xss|cors|exposure|surface|js|all (comma list allowed; default all).")]
MinConfidenceOpt = Annotated[str | None, typer.Option(
    "--min-confidence", help="v1.2: hide passive findings below low|medium|high (default medium).")]
RolesOpt = Annotated[str | None, typer.Option(
    "--roles", help="Comma-separated auth contexts for the N-role matrix (e.g. admin,member,guest,unauth); "
                    "`all` = every role label in the project.")]


def _parse_roles(value: str) -> list[str] | None:
    """`all` -> None (auto-discover); else unique, ordered labels."""
    if value.strip().lower() == "all":
        return None
    roles = list(dict.fromkeys(r.strip() for r in value.split(",") if r.strip()))
    if len(roles) < 2:
        _fail("--roles needs at least two distinct labels (or `all`)", EXIT_USAGE)
    return roles


def _role_matrix(cfg: AppConfig, repo: Repository, pid: int, project: str,
                 roles: list[str] | None, strict: bool = True, include_replay: bool = False) -> RoleMatrix | None:
    """N-role matrix over the given (or all) auth contexts."""
    known = repo.list_roles(pid, include_replay=include_replay)
    if roles is None:
        roles = known
    elif strict:
        for label in roles:
            if label not in known:
                _fail(f"no captures for label {label!r} in project {project!r}")
    sides = {r: _load_role(cfg, repo, pid, r, include_replay) for r in roles}
    if len(roles) < 2 or not any(sides.values()):
        if strict:
            _fail(f"project {project!r} needs captures for at least two auth contexts")
        return None
    return build_role_matrix(sides, roles, cfg.review.unauthenticated_roles, NoiseFilter(cfg.noise).ignores_json_path)


@app.command()
def matrix(
    ctx: typer.Context,
    project: ProjectOpt,
    a: Annotated[str | None, typer.Option("--a", help="Role A label (two-role v0.2 layout).")] = None,
    b: Annotated[str | None, typer.Option("--b", help="Role B label (two-role v0.2 layout).")] = None,
    roles: RolesOpt = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="md or json.")] = "md",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to file instead of stdout.")] = None,
    include_replay: IncludeReplayOpt = False,
) -> None:
    """Authorization Boundary Matrix (observations only).

    --a/--b: Role A vs Role B (v0.2 layout). --roles, or no role flags: every listed
    (or discovered) auth context side by side, with Review Priority and concrete-resource counts.
    """
    cfg = _config(ctx)
    if (a is None) != (b is None) or (a is not None and a == b):
        _fail("--a and --b must be given together and differ", EXIT_USAGE)
    if a is not None and roles is not None:
        _fail("use either --a/--b or --roles, not both", EXIT_USAGE)
    if fmt not in ("md", "json"):
        _fail("--format must be 'md' or 'json'", EXIT_USAGE)
    role_list = _parse_roles(roles) if roles is not None else None
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        if a is not None and b is not None:
            side_a, side_b = _sides(cfg, repo, pid, project, a, b, include_replay)
            m2: BoundaryMatrix | None = build_matrix(side_a, side_b, a, b)
            mn: RoleMatrix | None = None
        else:
            m2, mn = None, _role_matrix(cfg, repo, pid, project, role_list, include_replay=include_replay)
    if m2 is not None:
        text = render_matrix_json(m2) if fmt == "json" else render_matrix_md(m2)
        summary = f"{len(m2.rows)} endpoints: {summarize(m2.rows) or 'none'}"
    else:
        assert mn is not None
        text = render_role_matrix_json(mn) if fmt == "json" else render_role_matrix_md(mn)
        summary = f"{len(mn.rows)} endpoints, {len(mn.roles)} auth contexts: {summarize_role_matrix(mn) or 'none'}"
    if output is None:
        typer.echo(text, nl=False)
        return
    try:
        path = write_report(text, output)
    except OSError as exc:
        _fail(f"cannot write {output}: {exc}")
    typer.echo(f"wrote {path} ({summary})")
    if mn is not None:
        typer.echo(PRIORITY_NOTE)


def _export_pair(rows: list[AnomalyRow], a: str | None, b: str | None) -> tuple[str, str] | None:
    """Explicit --a/--b, else the single role pair recorded by `diff`."""
    if a is not None and b is not None:
        return a, b
    pairs = {(r.role_a, r.role_b) for r in rows}
    return pairs.pop() if len(pairs) == 1 else None


def _export_matrix(
    cfg: AppConfig, repo: Repository, pid: int, rows: list[AnomalyRow], a: str | None, b: str | None,
    include_replay: bool = False,
) -> BoundaryMatrix | None:
    """Matrix for export: explicit --a/--b, else the single role pair recorded by `diff`."""
    pair = _export_pair(rows, a, b)
    if pair is None:
        return None
    side_a, side_b = _load_sides(cfg, repo, pid, *pair, include_replay=include_replay)
    if not side_a and not side_b:
        return None
    return build_matrix(side_a, side_b, *pair)


def _default_export_matrix(
    cfg: AppConfig, repo: Repository, pid: int, project: str, rows: list[AnomalyRow], a: str | None, b: str | None,
    include_replay: bool = False,
) -> BoundaryMatrix | RoleMatrix | None:
    """Export matrix without --roles.

    Explicit --a/--b, or a project whose only two roles are the pair recorded by
    `diff`: the two-role layout (unchanged from v0.2/v0.3). Otherwise the N-role
    matrix over every role label in the database.
    """
    if a is not None and b is not None:
        return _export_matrix(cfg, repo, pid, rows, a, b, include_replay)
    pair = _export_pair(rows, None, None)
    known = repo.list_roles(pid, include_replay=include_replay)
    if pair is not None and sorted(pair) == known:
        return _export_matrix(cfg, repo, pid, rows, None, None, include_replay)
    return _role_matrix(cfg, repo, pid, project, None, strict=False, include_replay=include_replay)


# --- signals ---------------------------------------------------------------------------------

def _signals(
    cfg: AppConfig, repo: Repository, pid: int, a: str, b: str, sides: Sides | None = None
) -> ReviewSignals:
    """Passive review signals for a role pair (identifier hashes + normalized captures)."""
    side_a, side_b = sides if sides is not None else _load_sides(cfg, repo, pid, a, b)
    noise = NoiseFilter(cfg.noise)
    labels = {
        r.id: endpoint_label(_exchange(r))
        for label in (a, b) for r in repo.list_captures(pid, label) if not noise.ignores_path(r.path)
    }
    sightings = [
        Sighting(s.role_label, s.status_code, labels[s.capture_id], s.kind, s.id_hash, s.json_path)
        for s in repo.list_sightings(pid) if s.capture_id in labels
    ]
    ignored = NoiseFilter(cfg.noise).identifier_hashes(repo.identifier_key(pid))
    observations = passive_observations(
        {a: side_a, b: side_b}, cfg.review.unauthenticated_roles,
        CREDENTIAL_HEADERS | {h.lower() for h in cfg.redaction.sensitive_headers},
    )
    return build_signals(a, b, sightings, (*side_a, *side_b), cfg.signals.mass_assignment_fields, ignored,
                         observations)


@app.command("signals")
def signals_cmd(
    ctx: typer.Context,
    project: ProjectOpt,
    a: Annotated[str, typer.Option("--a", help="Role A label.")],
    b: Annotated[str, typer.Option("--b", help="Role B label.")],
    fmt: Annotated[str, typer.Option("--format", "-f", help="md or json.")] = "md",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to file instead of stdout.")] = None,
) -> None:
    """Passive review signals: identifier overlap, mass-assignment surface, passive_security_observation."""
    cfg = _config(ctx)
    if a == b:
        _fail("--a and --b must be different labels", EXIT_USAGE)
    if fmt not in ("md", "json"):
        _fail("--format must be 'md' or 'json'", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        sides = _sides(cfg, repo, pid, project, a, b)
        sig = _signals(cfg, repo, pid, a, b, sides)
    text = render_signals_json(sig) if fmt == "json" else render_signals_md(sig)
    if output is None:
        typer.echo(text, nl=False)
        return
    try:
        path = write_report(text, output)
    except OSError as exc:
        _fail(f"cannot write {output}: {exc}")
    typer.echo(f"wrote {path} ({summarize_signals(sig) or 'no signals'})")
    if len(sig):
        typer.echo(PRIORITY_NOTE)


# --- export ----------------------------------------------------------------------------------

@app.command()
def export(
    ctx: typer.Context,
    project: ProjectOpt,
    fmt: Annotated[str, typer.Option("--format", "-f", help="md or json.")] = "md",
    budget: Annotated[int | None, typer.Option("--budget", min=1, help="Total char budget.")] = None,
    include_reviewed: Annotated[bool, typer.Option("--include-reviewed")] = False,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Output file.")] = None,
    with_matrix: Annotated[
        bool, typer.Option("--matrix/--no-matrix", help="Append the compact boundary matrix section.")
    ] = True,
    with_signals: Annotated[
        bool, typer.Option("--signals/--no-signals", help="Append the passive review signals section.")
    ] = True,
    a: Annotated[str | None, typer.Option("--a", help="Role A label for the matrix and signals.")] = None,
    b: Annotated[str | None, typer.Option("--b", help="Role B label for the matrix and signals.")] = None,
    roles: RolesOpt = None,
    include_replay: IncludeReplayOpt = False,
    profile: Annotated[str | None, typer.Option(
        "--profile", help="`claude`: priority-ordered, capped high-signal briefing (stdout unless -o).")] = None,
    limit: Annotated[int | None, typer.Option(
        "--limit", min=1, max=500, help=f"[--profile claude] Max findings shown (default {briefing.DEFAULT_LIMIT}).")]
    = None,
    priority: Annotated[str | None, typer.Option(
        "--priority", help="[--profile claude] Only these priorities, e.g. R0,R1.")] = None,
    unreviewed_only: Annotated[bool, typer.Option(
        "--unreviewed-only", help="[--profile claude] Hide reviewed findings.")] = False,
    category: CategoryOpt = None,
    min_confidence: MinConfidenceOpt = None,
) -> None:
    """Write a budgeted, redacted md/json report to disk (sorted by Review Priority, R0 first).

    With `--profile claude`: a bounded, token-efficient briefing with stable finding IDs and
    display-only verification templates.
    """
    cfg = _config(ctx)
    if fmt not in ("md", "json"):
        _fail("--format must be 'md' or 'json'", EXIT_USAGE)
    if profile is not None:
        if profile != "claude":
            _fail("--profile must be 'claude'", EXIT_USAGE)
        if budget is not None or include_reviewed or a is not None or b is not None or roles is not None:
            _fail("--budget, --include-reviewed, --a/--b and --roles apply to the legacy export only", EXIT_USAGE)
        _claude_export(cfg, project, fmt, output, limit or briefing.DEFAULT_LIMIT, priority, unreviewed_only,
                       include_replay, category, min_confidence)
        return
    if limit is not None or priority is not None or unreviewed_only or category is not None \
            or min_confidence is not None:
        _fail("--limit, --priority, --unreviewed-only, --category and --min-confidence need --profile claude",
              EXIT_USAGE)
    if (a is None) != (b is None) or (a is not None and a == b):
        _fail("--a and --b must be given together and differ", EXIT_USAGE)
    total = budget if budget is not None else cfg.export.budget
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        rows = repo.list_anomalies(pid, include_reviewed=True)
        n_endpoints = len(repo.list_endpoints(pid))
        bm: BoundaryMatrix | RoleMatrix | None = None
        if with_matrix and roles is not None:
            bm = _role_matrix(cfg, repo, pid, project, _parse_roles(roles), strict=False,
                              include_replay=include_replay)
        elif with_matrix:
            bm = _default_export_matrix(cfg, repo, pid, project, rows, a, b, include_replay)
        pair = _export_pair(rows, a, b) if with_signals else None
        sig = _signals(cfg, repo, pid, *pair) if pair is not None else None
    try:
        text = export_report(
            rows, project, fmt,  # type: ignore[arg-type]
            budget=total, per_item_budget=min(cfg.export.per_item_budget, total),
            include_reviewed=include_reviewed, endpoint_count=n_endpoints, matrix=bm, signals=sig,
        )
    except ExportError as exc:
        _fail(str(exc))
    dest = output or Path(cfg.storage.db_path).parent / "exports" / f"{project}.{fmt}"
    try:
        path = write_report(text, dest)
    except OSError as exc:
        _fail(f"cannot write {dest}: {exc}")
    typer.echo(f"wrote {path} ({len(text)} chars, budget {total})")


# --- review state ----------------------------------------------------------------------------

@app.command("mark-reviewed")
def mark_reviewed(
    ctx: typer.Context,
    project: ProjectOpt,
    finding_ids: Annotated[list[str] | None, typer.Argument(
        help="Finding IDs (df_/rp_/ps_ + 16 hex) or legacy 16-char signature ids.", show_default=False)] = None,
    endpoint: Annotated[str | None, typer.Option(
        "--endpoint", help="Endpoint template or glob, e.g. '/api/users/{id}' or '*/admin/*'.")] = None,
    priority: Annotated[str | None, typer.Option("--priority", help="Only these priorities, e.g. R2,R3.")] = None,
    signal_type: Annotated[str | None, typer.Option(
        "--signal-type", help="Comma-separated signal types (diff kinds, classifications, replay observations).")]
    = None,
    note: Annotated[str | None, typer.Option("--note", help="Review note (secret-redacted before storage).")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the exact matches; change nothing.")] = False,
    include_replay: IncludeReplayOpt = False,
    category: CategoryOpt = None,
    min_confidence: MinConfidenceOpt = None,
) -> None:
    """Mark findings reviewed by ID and/or filters (AND). Deterministic and idempotent."""
    cfg = _config(ctx)
    ids_in = finding_ids or []
    legacy = (len(ids_in) == 1 and endpoint is None and priority is None and signal_type is None
              and note is None and not dry_run and not include_replay and category is None)
    cats, min_conf = _selection_args(category, min_confidence)
    try:
        ids = findings_mod.parse_refs(ids_in)
        prios = findings_mod.parse_priorities(priority)
        signals = findings_mod.parse_signal_types(signal_type)
    except findings_mod.SelectionError as exc:
        _fail(str(exc), EXIT_USAGE)
    if not ids and endpoint is None and prios is None and signals is None and cats is None:
        _fail("give finding IDs and/or --endpoint / --priority / --signal-type / --category "
              "(nothing is marked by default)", EXIT_USAGE)
    if any(i.startswith("rp_") for i in ids) and not include_replay:
        _fail("replay finding IDs (rp_) need --include-replay", EXIT_USAGE)
    clean_note = triage.redact_note(note, Redactor(cfg.redaction)) if note is not None else None
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        every, _ = _load_all(cfg, repo, pid, include_replay)
        known = {f.finding_id for f in every}
        unknown = [i for i in ids if i not in known]
        if unknown:
            what = "signature_id" if legacy and len(ids_in[0].strip()) == 16 else "finding id"
            _fail(f"unknown {what} {(ids_in[0] if legacy else ', '.join(unknown))!r} in project {project!r}")
        # explicit IDs are honoured whatever their confidence; filters see what status / export show
        selected = findings_mod.select(every, ids=ids, endpoint=endpoint, priorities=prios, signal_types=signals,
                                       categories=cats, min_confidence=None if ids else min_conf)
        p = triage.plan(selected, clean_note)
        if not dry_run:
            triage.apply(repo, pid, p)
    if legacy:
        typer.echo(f"marked {ids_in[0]} reviewed")
        return
    verb = "would change" if dry_run else "changed"
    typer.echo(f"{'dry-run: ' if dry_run else ''}matched {len(p.matched)}; {verb} {p.changed} "
               f"({len(p.newly_reviewed)} newly reviewed, {len(p.note_updated)} note updated, "
               f"{len(p.unchanged)} unchanged)")
    for label, group in (("reviewed", p.newly_reviewed), ("note", p.note_updated), ("unchanged", p.unchanged)):
        for fid in group:
            typer.echo(f"  {label:<9} {fid}")
    if clean_note is not None and clean_note != note:
        typer.echo("note: secrets / identifiers were redacted before storage")
    if dry_run:
        typer.echo("dry-run: nothing written")


@app.command("list")
def list_cmd(
    ctx: typer.Context,
    project: ProjectOpt,
    unreviewed: Annotated[bool, typer.Option("--unreviewed", help="Hide reviewed findings.")] = False,
) -> None:
    """List stored findings."""
    cfg = _config(ctx)
    with _repo(cfg) as repo:
        rows = repo.list_anomalies(repo.require_project(project), include_reviewed=not unreviewed)
    for r in sorted(rows, key=lambda x: rank(x.review_priority or "R3")):
        flag = "reviewed" if r.reviewed else "open"
        typer.echo(f"{r.signature_id}  {flag:<8} {r.review_priority or '-'}  {r.classification:<25} "
                   f"{r.confidence:<6} x{r.occurrence_count}  {r.method} {r.endpoint_template}")
    typer.echo(f"{len(rows)} findings")
    if rows:
        typer.echo(PRIORITY_NOTE)

# --- v1.0 analyst workflow: status / show / claude briefing -------------------------------------

def _context(cfg: AppConfig, repo: Repository, pid: int, project: str, include_replay: bool) -> briefing.Context:
    return briefing.Context(
        repo=repo, project_id=pid, project=project, redactor=Redactor(cfg.redaction),
        unauth_roles=tuple(cfg.review.unauthenticated_roles),
        credential_headers=CREDENTIAL_HEADERS | {h.lower() for h in cfg.redaction.sensitive_headers},
        include_replay=include_replay,
        replay_credential_headers={role: tuple(c.headers) for role, c in cfg.replay.credentials.items()},
    )


def _passive_settings(cfg: AppConfig) -> PassiveSettings | None:
    p = cfg.passive
    if not p.enabled:
        return None
    fields = tuple(dict.fromkeys((*passive_rules.PRIVILEGE_FIELDS, *cfg.signals.mass_assignment_fields,
                                 *p.privilege_fields)))
    return PassiveSettings(
        trusted_origins=frozenset(p.trusted_origins),
        ignore_params=frozenset(passive_rules.norm_name(x) for x in p.ignore_params),
        jwt_max_lifetime=p.jwt_max_lifetime, privilege_fields=fields, max_per_type=p.max_per_type,
        unauth_roles=frozenset(passive_rules.norm_name(r) for r in cfg.review.unauthenticated_roles),
        js_ignore_paths=tuple(p.js_ignore_paths),
    )


def _selection_args(category: str | None, min_confidence: str | None) -> tuple[tuple[str, ...] | None, str]:
    try:
        return findings_mod.parse_categories(category), findings_mod.parse_confidence(min_confidence)
    except findings_mod.SelectionError as exc:
        _fail(str(exc), EXIT_USAGE)


def _load_all(cfg: AppConfig, repo: Repository, pid: int, include_replay: bool
              ) -> tuple[list[findings_mod.Finding], PassiveResult | None]:
    settings = _passive_settings(cfg)
    result = findings_mod.load_passive(repo, pid, settings) if settings is not None else None
    return findings_mod.load_findings(repo, pid, include_replay, result), result


def _passive_view(result: PassiveResult | None, every: list[findings_mod.Finding], cats: tuple[str, ...] | None,
                  min_conf: str) -> briefing.PassiveView | None:
    if result is None:
        return None
    in_cat = findings_mod.select(every, categories=cats)
    hidden = sum(1 for f in in_cat if f.kind == "passive" and not findings_mod.confidence_ok(f, min_conf))
    explicit = cats is not None and any(c != "authz" for c in cats)
    shown_result = result if cats is None or explicit else PassiveResult((), {}, result.captures_without_facts)
    return briefing.PassiveView(shown_result, cats, min_conf, hidden, explicit)


def _filters(base: dict[str, object], cats: tuple[str, ...] | None, min_conf: str) -> dict[str, object]:
    """v1.1 filter keys, plus the v1.2 ones only when they differ from the defaults."""
    out = dict(base)
    if cats is not None:
        out["category"] = ",".join(cats)
    if min_conf != "medium":
        out["min_confidence"] = min_conf
    return out


@app.command()
def status(
    ctx: typer.Context,
    project: ProjectOpt,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    include_replay: IncludeReplayOpt = False,
    category: CategoryOpt = None,
    min_confidence: MinConfidenceOpt = None,
) -> None:
    """Layer 1: compact project dashboard (counts and finding IDs only; never bodies or evidence)."""
    cfg = _config(ctx)
    cats, min_conf = _selection_args(category, min_confidence)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        c = _context(cfg, repo, pid, project, include_replay)
        every, result = _load_all(cfg, repo, pid, include_replay)
        chosen = findings_mod.select(every, categories=cats, min_confidence=min_conf)
        data = briefing.status_data(c, chosen, _passive_view(result, every, cats, min_conf))
    typer.echo(briefing.render_status_json(data) if as_json else briefing.render_status_text(data))


def _claude_export(cfg: AppConfig, project: str, fmt: str, output: Path | None, limit: int,
                   priority: str | None, unreviewed_only: bool, include_replay: bool,
                   category: str | None = None, min_confidence: str | None = None) -> None:
    try:
        prios = findings_mod.parse_priorities(priority)
    except findings_mod.SelectionError as exc:
        _fail(str(exc), EXIT_USAGE)
    cats, min_conf = _selection_args(category, min_confidence)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        c = _context(cfg, repo, pid, project, include_replay)
        every, _ = _load_all(cfg, repo, pid, include_replay)
        every = findings_mod.select(every, min_confidence=min_conf)
        chosen = findings_mod.select(every, priorities=prios, unreviewed_only=unreviewed_only, categories=cats)
        filters = _filters({"priority": ",".join(prios) if prios else None, "unreviewed_only": unreviewed_only,
                            "include_replay": include_replay, "limit": limit}, cats, min_conf)
        data = briefing.briefing_data(c, every, chosen, limit, filters)
    text = briefing.render_briefing_json(data) if fmt == "json" else briefing.render_briefing_md(data)
    if output is None:
        typer.echo(text, nl=False)
        return
    try:
        path = write_report(text, output)
    except OSError as exc:
        _fail(f"cannot write {output}: {exc}")
    typer.echo(f"wrote {path} ({len(text)} chars, {data['totals']['shown']} of {data['totals']['matched']} findings)")


@app.command()
def show(
    ctx: typer.Context,
    finding_id: Annotated[str, typer.Argument(
        help="Finding ID (df_/rp_/ps_ + 16 hex) or a 16-char signature id.")],
    project: ProjectOpt,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    include_replay: IncludeReplayOpt = False,
) -> None:
    """Layer 3: redacted, secret-free evidence for one finding, with display-only verification templates."""
    cfg = _config(ctx)
    try:
        (fid,) = findings_mod.parse_refs([finding_id])
    except findings_mod.SelectionError as exc:
        _fail(str(exc), EXIT_USAGE)
    if fid.startswith("rp_") and not include_replay:
        _fail("replay finding IDs (rp_) need --include-replay", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        found = briefing.find_one(_load_all(cfg, repo, pid, include_replay)[0], fid)
        if found is None:
            _fail(f"unknown finding id {finding_id!r} in project {project!r}")
        data = briefing.show_data(_context(cfg, repo, pid, project, include_replay), found)
    typer.echo(briefing.render_show_json(data) if as_json else briefing.render_show_text(data), nl=False)


@app.command()
def report(
    ctx: typer.Context,
    finding_id: Annotated[str, typer.Argument(
        help="Finding ID (df_/rp_/ps_ + 16 hex) or a 16-char signature id.")],
    project: ProjectOpt,
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Write the report to this file.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="JSON instead of Markdown.")] = False,
    include_replay: IncludeReplayOpt = False,
) -> None:
    """v1.3: redacted bounty-report DRAFT (Markdown or JSON) for one finding; verify by hand before submitting."""
    from trafficdiff.report import ReportSafetyError, build_report, check_safe, render_json, render_md

    cfg = _config(ctx)
    try:
        (fid,) = findings_mod.parse_refs([finding_id])
    except findings_mod.SelectionError as exc:
        _fail(str(exc), EXIT_USAGE)
    if fid.startswith("rp_") and not include_replay:
        _fail("replay finding IDs (rp_) need --include-replay", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        found = briefing.find_one(_load_all(cfg, repo, pid, include_replay)[0], fid)
        if found is None:
            _fail(f"unknown finding id {finding_id!r} in project {project!r}")
        c = _context(cfg, repo, pid, project, include_replay)
        data = build_report(c, found)
        try:
            if as_json:
                check_safe(render_md(data), c)  # same content, prose form
                text = check_safe(render_json(data), c, data)
            else:
                text = check_safe(render_md(data), c)
        except ReportSafetyError as exc:
            _fail(str(exc))
    if out is None:
        typer.echo(text, nl=False)
        return
    try:
        path = write_report(text, out)
    except OSError as exc:
        _fail(f"cannot write {out}: {exc}")
    typer.echo(f"wrote {path} ({len(text)} chars, draft report for {found.finding_id}; verify by hand before "
               "submitting)")


# --- replay (v0.4) ----------------------------------------------------------------------------
#
# Controlled replay lives in `trafficdiff.replay`; this command only wires it. Dry-run is the
# default and performs no DNS lookup, opens no socket and writes nothing to the database.

def _replay_transport(ca_bundle: str | None) -> Transport:
    return PinnedTransport(ca_bundle)


_replay_resolver: Resolver = system_resolver
_replay_clock = time.monotonic
_replay_sleep = time.sleep


def _role_credentials(cfg: AppConfig, role: str, active: bool) -> RoleCredentials:
    """Operator credentials for the target role: `env:VAR` values, read from the environment only when active."""
    conf = cfg.replay.credentials.get(role)
    has_any = conf is not None and bool(conf.headers or conf.query or conf.body)
    if is_unauthenticated(role, cfg.review.unauthenticated_roles):
        if has_any:
            _fail(f"role {role!r} is unauthenticated; remove its replay.credentials entry", EXIT_USAGE)
        return RoleCredentials(role)
    if conf is None or not has_any:
        _fail(f"no replay.credentials configured for role {role!r} (use env:VAR references), "
              "or use an unauthenticated role label", EXIT_USAGE)
    missing = [v for v in conf.env_vars() if not os.environ.get(v)]
    if active and missing:
        _fail(f"credential environment variable(s) not set: {', '.join(missing)}", EXIT_USAGE)

    def value(ref: str) -> str:
        var = ref[4:]
        return os.environ.get(var, "") if active else f"[env:{var}]"

    return RoleCredentials(
        role,
        headers={k: value(v) for k, v in conf.headers.items()},
        query={k: value(v) for k, v in conf.query.items()},
        body={k: value(v) for k, v in conf.body.items()},
    )


def _plan_line(p: PlannedRequest) -> str:
    d = p.describe()
    q = f"?{','.join(d['query_keys'])}" if d.get("query_keys") else ""  # type: ignore[arg-type]
    head = f"#{p.seq:<4} {d['decision']:<9} {d['method']:<6} {d['host']}{d['path']}{q}"
    if p.outbound is None:
        return f"{head}  ({p.refusal})"
    creds = ",".join(d["credentials"]) or "none"  # type: ignore[arg-type]
    return f"{head}  headers={len(d['header_names'])} credentials={creds}"  # type: ignore[arg-type]


@app.command()
def replay(
    ctx: typer.Context,
    files: Annotated[list[str], typer.Argument(help="Source capture file(s): .har or Burp XML.", show_default=False)],
    project: ProjectOpt,
    source_role: Annotated[str, typer.Option("--source-role", help="Role label the capture was recorded as "
                                                                 "(the baseline).")],
    as_role: Annotated[str, typer.Option("--as-role", help="Target role to replay as (credentials from "
                                                         "replay.credentials, or none for unauth roles).")],
    allow_active: Annotated[bool, typer.Option("--allow-active", help="Actually send requests (default: dry-run).")]
    = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Plan only (the default).")] = False,
    allow_mutations: Annotated[bool, typer.Option("--allow-mutations",
                                                  help="Also replay POST/PUT/PATCH/DELETE (default: GET only).")]
    = False,
    max_requests: Annotated[int, typer.Option("--max-requests", min=1, max=1000)] = 25,
    rate: Annotated[float, typer.Option("--rate", min=0.01, max=10.0, help="Requests per second.")] = 1.0,
    concurrency: Annotated[int, typer.Option("--concurrency", min=1, max=4)] = 1,
    timeout: Annotated[float, typer.Option("--timeout", min=0.1, max=120.0, help="Per-request deadline, seconds.")]
    = 10.0,
    max_response_bytes: Annotated[int, typer.Option("--max-response-bytes", min=1, max=50 * 1024 * 1024)]
    = 1024 * 1024,
    max_request_bytes: Annotated[int, typer.Option("--max-request-bytes", min=0, max=1024 * 1024)] = 64 * 1024,
    follow_redirects: Annotated[int, typer.Option("--follow-redirects", min=0, max=5)] = 0,
    ca_bundle: Annotated[Path | None, typer.Option("--ca-bundle", exists=True, dir_okay=False,
                                                   help="Extra CA bundle (lab targets); TLS checks stay on.")]
    = None,
    endpoint: Annotated[str | None, typer.Option("--endpoint", help="Only this path template.")] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="Capture format: auto, har or burp-xml.")] = "auto",
    as_json: Annotated[bool, typer.Option("--json", help="Print the masked report as JSON.")] = False,
) -> None:
    """Controlled replay of captured requests as another role (dry-run unless --allow-active).

    Only for explicitly authorized, in-scope programs. Never a vulnerability verdict.
    """
    cfg = _config(ctx)
    if allow_active and dry_run:
        _fail("--dry-run and --allow-active are mutually exclusive", EXIT_USAGE)
    if fmt not in ("auto", *FORMATS):
        _fail(f"--format must be one of: auto, {', '.join(FORMATS)}", EXIT_USAGE)
    if not source_role.strip() or not as_role.strip():
        _fail("--source-role and --as-role must not be empty", EXIT_USAGE)
    active = allow_active
    if active and not cfg.replay.allowed_hosts:
        _fail("replay.allowed_hosts is empty: list the exact hosts you are authorized to test", EXIT_USAGE)
    creds = _role_credentials(cfg, as_role, active)
    settings = ReplaySettings(
        active=active, allow_mutations=allow_mutations, max_requests=max_requests, rate=rate,
        concurrency=concurrency, timeout=timeout, max_response_bytes=max_response_bytes,
        max_request_bytes=max_request_bytes, follow_redirects=follow_redirects,
    )
    redactor = Redactor(cfg.redaction)
    policy = ScrubPolicy(cfg.replay, redactor, allow_mutations, max_request_bytes)
    try:
        selection = read_sources(files, HostMatcher(cfg.scope), NoiseFilter(cfg.noise), fmt, endpoint)
    except CaptureImportError as exc:
        _fail(str(exc))
    planned = replay_plan(selection.requests, policy, creds, max_requests)
    eligible = sum(1 for p in planned if p.eligible)
    mode = "active" if active else "dry-run"
    if not active:
        if as_json:
            typer.echo(json.dumps({"mode": mode, "target_role": as_role, "source_role": source_role,
                                   "requests": [p.describe() for p in planned]}, indent=2, sort_keys=True))
        else:
            for p in planned:
                typer.echo(_plan_line(p))
            typer.echo(f"dry-run: {eligible} eligible, {len(planned) - eligible} refused of {len(planned)} "
                       f"({selection.out_of_scope} out of scope, {selection.duplicates} duplicates); nothing sent")
        typer.echo(REPLAY_NOTE)
        return
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        id_key = repo.identifier_key(pid)
        run_id = repo.create_replay_run(pid, "active", source_role, as_role, settings.public(), __version__)
        runner = Runner(settings, policy, _replay_transport(str(ca_bundle) if ca_bundle else None),
                        _replay_resolver, cfg.replay.allow_private_networks, _replay_clock, _replay_sleep)
        report = runner.run(planned)
        counts = persist_run(repo, pid, run_id, report, redactor, id_key, source_role, as_role,
                             cfg.review.unauthenticated_roles)
        refused = counts.get("refused", 0) + counts.get("destination_rejected", 0)
        repo.finish_replay_run(run_id, len(planned), report.sent, refused, counts.get("transport_error", 0),
                               report.stop_reason)
        rows = repo.list_replay_results(pid, run_id)
    if as_json:
        typer.echo(json.dumps({"mode": mode, "run": run_id, "stop_reason": report.stop_reason,
                               "results": rows}, indent=2, sort_keys=True))
    else:
        for r in rows:
            typer.echo(_result_line(r))
        summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items()))
        stop = f"; stopped: {report.stop_reason}" if report.stop_reason else ""
        typer.echo(f"replay run {run_id}: {report.sent} requests sent ({summary}){stop}")
    typer.echo(REPLAY_NOTE)
    code = replay_exit_code(report)
    if code != EXIT_OK:
        typer.echo(f"replay stopped early ({report.stop_reason or 'safety check'}): exit {code}", err=True)
        raise typer.Exit(code)


REPLAY_SAFETY_STOPS = frozenset({"destination_rejected", "redirect_validation_failed",
                                 "cross_origin_redirect_with_credentials"})
REPLAY_TRANSPORT_STOPS = frozenset({"repeated_transport_errors", "transport_failure"})
REPLAY_PUSHBACK_STOPS = frozenset({"target_rate_limited", "target_unavailable"})


def replay_exit_code(report: RunReport) -> int:
    """0 = completed or stopped at --max-requests; 3 safety / scope; 4 transport; 5 target pushback.

    A runtime refusal of an eligible request (pre-send gate) is a fail-closed safety stop
    too, even though the run continues. Precedence: 3 > 4 > 5.
    """
    reasons = {report.stop_reason} if report.stop_reason else set()
    runtime_refusal = any(r.outcome == "refused" and r.planned.eligible for r in report.results)
    if reasons & REPLAY_SAFETY_STOPS or runtime_refusal or any(
            r.outcome == "destination_rejected" for r in report.results):
        return EXIT_REPLAY_SAFETY
    if reasons & REPLAY_TRANSPORT_STOPS:
        return EXIT_REPLAY_TRANSPORT
    if reasons & REPLAY_PUSHBACK_STOPS:
        return EXIT_REPLAY_PUSHBACK
    return EXIT_OK


def _result_line(r: dict[str, object]) -> str:
    ref = str(r.get("concrete_resource_hash") or "")[:RESOURCE_REF_LEN] or "-"
    status = r["status_code"] if r["status_code"] is not None else "-"
    obs = r["response_observation"] or r["reason"] or "-"
    return (f"#{r['seq']:<4} {r['outcome']:<22} {r['http_method']:<6} {r['endpoint_identity']} [{ref}]  "
            f"{status} vs baseline {r['baseline_status']} ({r['baseline_comparison']}, structure "
            f"{r['structure_comparison']})  {obs}  {r['review_priority'] or '-'}")


@app.command("replay-results")
def replay_results(
    ctx: typer.Context,
    project: ProjectOpt,
    run: Annotated[int | None, typer.Option("--run", help="Only this replay run id.")] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="md or json.")] = "md",
) -> None:
    """Stored replay runs and outcomes (identity fields and neutral observations only)."""
    cfg = _config(ctx)
    if fmt not in ("md", "json"):
        _fail("--format must be 'md' or 'json'", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        runs = [r for r in repo.list_replay_runs(pid) if run is None or r["id"] == run]
        if run is not None and not runs:
            _fail(f"unknown replay run {run} in project {project!r}")
        results = repo.list_replay_results(pid, run)
    if fmt == "json":
        typer.echo(json.dumps({"runs": runs, "results": results, "note": REPLAY_NOTE}, indent=2, sort_keys=True))
        return
    for r in runs:
        typer.echo(f"run {r['id']}  {r['mode']}  {r['source_role']} -> {r['target_role']}  planned {r['planned']}, "
                   f"sent {r['sent']}, refused {r['refused']}, errors {r['errors']}"
                   + (f", stopped: {r['stop_reason']}" if r["stop_reason"] else ""))
        for res in (x for x in results if x["run_id"] == r["id"]):
            typer.echo("  " + _result_line(res))
    typer.echo(f"{len(runs)} runs, {len(results)} results")
    typer.echo(REPLAY_NOTE)

# --- capture (v1.1, optional extra `trafficdiff[browser]`) -------------------------------

EXIT_INTERRUPTED = 130
_ROLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _capture_browser(guard: NetworkGuard, browser: str, headless: bool, nav_timeout: float):
    """Context manager for the real browser (tests replace this function)."""
    from trafficdiff.capture.pw_driver import PlaywrightBrowser

    return PlaywrightBrowser(guard, browser=browser, headless=headless, navigation_timeout=nav_timeout)


def _capture_preflight() -> None:
    """Fail fast (exit 2) with install instructions when the extra is missing."""
    from trafficdiff.capture.pw_driver import BrowserExtraMissing, require_playwright

    try:
        require_playwright()
    except BrowserExtraMissing as exc:
        _fail(str(exc), EXIT_USAGE)


def _capture_wait() -> None:
    typer.echo("Log in in the browser window (2FA / CAPTCHA are fine), then press Enter here to "
               "start exploring. Nothing is recorded until you press Enter.", err=True)
    input()


def _capture_importer(cfg: AppConfig, project: str, role: str):
    def run(path: Path) -> ImportOutcome:
        progress = IngestProgress()
        try:
            conn = connect(cfg.storage.db_path)
        except (StorageError, sqlite3.Error, OSError) as exc:
            return ImportOutcome("failed", message=f"cannot open database ({type(exc).__name__})")
        try:
            repo = Repository(conn)
            pid = repo.require_project(project)
            res = _ingestor(cfg).ingest_file(repo, pid, role, path, "har", progress, source_name=path.name)
            return ImportOutcome("imported", progress.written, progress.total, res.summary(project, role))
        except (CaptureImportError, RedactionError) as exc:
            return ImportOutcome("failed", 0, progress.total, str(exc))
        except (StorageError, sqlite3.Error) as exc:
            state = "partial" if progress.written else "failed"
            return ImportOutcome(state, progress.written, progress.total,
                                 f"database error ({type(exc).__name__}) after {progress.written} of "
                                 f"{progress.total} records")
        finally:
            conn.close()
    return run


def _script_collector(cfg: AppConfig) -> ScriptCollector | None:
    """v1.3: in-memory miner for in-scope scripts the capture guard fetches (None when disabled)."""
    settings = miner_settings(cfg, HostMatcher(cfg.scope))
    return ScriptCollector(settings) if settings.enabled else None


def _capture_script_saver(cfg: AppConfig, project: str, role: str):
    def save(collector: ScriptCollector) -> None:
        conn = connect(cfg.storage.db_path)
        try:
            repo = Repository(conn)
            pid = repo.require_project(project)
            for rec in collector.items():
                repo.upsert_script_facts(pid, role, rec.host, rec.route, "capture", rec.facts, JS_FACTS_VERSION,
                                         merge=merge_facts)
        finally:
            conn.close()
    return save


def _limit(name: str, value: int | None, default: int, lo: int, hi: int) -> int:
    v = default if value is None else value
    if not lo <= v <= hi:
        _fail(f"--{name.replace('_', '-')} must be between {lo} and {hi}", EXIT_USAGE)
    return v


def _capture_text(out: CaptureOutcome) -> list[str]:
    r = out.report
    sm = r["summary"]
    lines = [
        f"capture {r['role']!r} ({r['mode'].replace('_', ' ')}): {sm['pages_visited']} pages visited, "
        f"{sm['routes_ok']} routes ok, {len(r['failed_navigations'])} failed navigations, "
        f"{sum(b['count'] for b in r['blocked_actions'])} blocked actions, "
        f"{sum(b['count'] for b in r['blocked_requests'])} blocked requests",
    ]
    if "clicks" in sm:
        ck = sm["clicks"]
        lines.append(f"clicks: {ck['clicked']} clicked, {ck['blocked']} blocked, {ck['skipped_cap']} over the cap; "
                     f"{len(ck['routes_from_clicks'])} routes and {len(ck['api_calls_from_clicks'])} API calls "
                     "revealed by clicks")
    if sm["stopped_by"] or sm["truncated"]:
        parts = [f"stopped by {sm['stopped_by']}"] if sm["stopped_by"] else []
        parts += [f"{len(v)} routes cut by {k}" for k, v in sorted(sm["truncated"].items())]
        lines.append("limits: " + "; ".join(parts))
    cmp_ = r.get("comparison")
    if cmp_:
        lines.append(f"A/B vs {cmp_['source_role']!r}: {len(cmp_['shared'])} shared, "
                     f"{len(cmp_['a_only'])} only in {cmp_['source_role']!r}, {len(cmp_['b_only'])} only in "
                     f"{r['role']!r}")
    net = r["network"]
    lines.append(f"HAR: {net['har_entries']} entries recorded ({net['not_recorded_assets']} assets not recorded, "
                 f"{net['requests_sent']} requests sent)")
    imp = r["import"]
    if imp["state"] == "imported":
        lines.append(imp["message"])
    elif imp["state"] == "skipped_empty":
        lines.append("import: nothing recorded, nothing imported")
    else:
        lines.append(f"import {imp['state'].upper()}: {imp['records_written']} of {imp['records_total']} records "
                     f"written. {imp['message']}")
    js = r.get("js")
    if js and (js["scripts_mined"] or js["skipped_oversize"]):
        lines.append(f"js: {js['scripts_mined']} scripts mined in memory ({js['skipped_oversize']} over the size cap), "
                     f"{js['endpoint_refs']} API path references, {js['graphql_operations']} GraphQL operations; "
                     f"facts {js['saved']}")
    if out.plan_path:
        lines.append(f"plan: {out.plan_path}")
    lines.append(f"coverage: {out.coverage_path}")
    lines.append(_temp_line(r["temp_files"]))
    return lines


def _temp_line(t: dict[str, object]) -> str:
    if t.get("state") == "deleted":
        return (f"temp files: {t.get('files_deleted', 0)} deleted and temp directory removed "
                "(ordinary deletion, not a secure erase)")
    return f"temp files: CLEANUP FAILED, still present: {', '.join(map(str, t.get('leftover', [])))}"


@app.command()
def capture(
    ctx: typer.Context,
    project: ProjectOpt,
    role: Annotated[str, typer.Option("--role", "-r", help="Role label for this browser session, e.g. A.")],
    start_url: Annotated[str | None, typer.Option(
        "--start-url", help="Where exploration starts (its origin is the navigation scope). "
                            "With --plan, defaults to the plan's start route.")] = None,
    login_url: Annotated[str | None, typer.Option(
        "--login-url", help="Page opened for manual login (default: the start URL).")] = None,
    plan_file: Annotated[Path | None, typer.Option(
        "--plan", help="Role A's discovery-plan.json: replay its routes as this role instead of exploring.")] = None,
    no_login: Annotated[bool, typer.Option("--no-login", help="Skip the manual login pause (unauthenticated role).")] = False,
    max_pages: Annotated[int | None, typer.Option("--max-pages", help="Pages to open (default 50, max 1000).")] = None,
    max_depth: Annotated[int | None, typer.Option("--max-depth", help="Link depth (default 3, max 10).")] = None,
    max_requests: Annotated[int | None, typer.Option(
        "--max-requests", help="Requests let through while exploring (default 500, max 10000).")] = None,
    max_duration: Annotated[int | None, typer.Option(
        "--max-duration", help="Seconds of exploration, login excluded (default 600, max 3600).")] = None,
    allow_path: Annotated[list[str] | None, typer.Option(
        "--allow-path", help="Only navigate under this path prefix (repeatable).")] = None,
    deny_path: Annotated[list[str] | None, typer.Option(
        "--deny-path", help="Never navigate under this path prefix (repeatable).")] = None,
    login_host: Annotated[list[str] | None, typer.Option(
        "--login-host", help="Extra host allowed during manual login only, e.g. an SSO provider.")] = None,
    allow_mutations: Annotated[bool, typer.Option(
        "--allow-mutations", help="Let POST/PUT/PATCH/DELETE through while exploring (off by default).")] = False,
    allow_graphql_reads: Annotated[bool, typer.Option(
        "--allow-graphql-reads", help="Let a POST through only if it is a GraphQL query (never a mutation).")] = False,
    allow_websockets: Annotated[bool, typer.Option(
        "--allow-websockets", help="Allow in-scope WebSocket / EventSource connections.")] = False,
    strict_assets: Annotated[bool, typer.Option(
        "--strict-assets", help="Block third-party scripts, styles, fonts and images entirely.")] = False,
    record_assets: Annotated[bool, typer.Option(
        "--record-assets", help="Also record in-scope static assets in the HAR.")] = False,
    browser: Annotated[str, typer.Option("--browser", help="chromium, firefox or webkit.")] = "chromium",
    headless: Annotated[bool, typer.Option("--headless", help="No window (only with --no-login).")] = False,
    out_dir: Annotated[Path | None, typer.Option(
        "--out-dir", help="Where the plan and coverage go (default .trafficdiff/capture/<project>/<role>).")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the coverage report as JSON.")] = False,
    click_buttons: Annotated[bool | None, typer.Option(
        "--click-buttons/--no-click-buttons",
        help="v1.2: click safe UI controls (non-submit buttons, tabs, menu items, disclosure toggles); "
             "never forms, submit or denylisted controls. Default: capture.click_buttons (off).")] = None,
    max_clicks_per_page: Annotated[int | None, typer.Option(
        "--max-clicks-per-page", help="Clicks per page with --click-buttons (default 10, max 25).")] = None,
) -> None:
    """Deterministic browser capture: manual login, guarded in-scope exploration, HAR -> import -> cleanup.

    Role A explores and writes discovery-plan.json; other roles replay it with --plan,
    reaching each route only through links on their own pages.
    """
    from trafficdiff.capture.denylist import Denylist
    from trafficdiff.capture.explorer import MAX_CLICKS_HARD_CAP, ClickSettings, Limits
    from trafficdiff.capture.plan import PlanError, load_plan
    from trafficdiff.capture.policy import ScopeRules
    from trafficdiff.capture.routes import has_parameters, origin_of
    from trafficdiff.capture.session import CaptureRequest, output_dir, run_capture
    from trafficdiff.capture.workspace import TempWorkspace
    from trafficdiff.config import CaptureConfig, ScopeConfig

    cfg = _config(ctx)
    cc = cfg.capture
    if not _ROLE_RE.match(role):
        _fail("--role must be 1-64 chars: letters, digits, '_', '.', '-'", EXIT_USAGE)
    if browser not in ("chromium", "firefox", "webkit"):
        _fail("--browser must be chromium, firefox or webkit", EXIT_USAGE)
    if headless and not no_login:
        _fail("--headless needs --no-login (manual login requires a visible window)", EXIT_USAGE)
    try:
        extra = CaptureConfig(allow_paths=allow_path or [], deny_paths=deny_path or [], login_hosts=login_host or [])
    except ValueError as exc:
        _fail(f"invalid capture option: {exc}".splitlines()[0] + " (use /path prefixes and host.tld patterns)",
              EXIT_USAGE)
    limits = Limits(
        max_pages=_limit("max_pages", max_pages, cc.max_pages, 1, 1000),
        max_depth=_limit("max_depth", max_depth, cc.max_depth, 0, 10),
        max_requests=_limit("max_requests", max_requests, cc.max_requests, 1, 10000),
        max_duration=_limit("max_duration", max_duration, cc.max_duration, 10, 3600),
        samples_per_route=cc.samples_per_route,
    )
    clicking = cc.click_buttons if click_buttons is None else click_buttons
    if max_clicks_per_page is not None and not clicking:
        _fail("--max-clicks-per-page needs --click-buttons", EXIT_USAGE)
    clicks = ClickSettings(enabled=clicking, max_per_page=_limit(
        "max_clicks_per_page", max_clicks_per_page, cc.max_clicks_per_page, 1, MAX_CLICKS_HARD_CAP))
    plan = None
    if plan_file is not None:
        try:
            plan = load_plan(plan_file)
        except PlanError as exc:
            _fail(str(exc), EXIT_USAGE)
        if plan.project != project:
            _fail(f"plan was made for project {plan.project!r}, not {project!r}", EXIT_USAGE)
        if start_url is None:
            if has_parameters(plan.start_route) or "?" in plan.start_route or "#" in plan.start_route:
                _fail("the plan's start route has parameters; give this role's own --start-url", EXIT_USAGE)
            start_url = plan.origin + plan.start_route
    if not start_url:
        _fail("--start-url is required (or --plan)", EXIT_USAGE)
    origin = origin_of(start_url)
    hosts = HostMatcher(cfg.scope)
    if origin is None or not hosts.is_url_allowed(start_url):
        _fail("--start-url must be an http(s) URL on a host in scope.allowed_hosts", EXIT_USAGE)
    if plan is not None and str(origin) != plan.origin:
        _fail(f"--start-url must be on the plan's origin {plan.origin}", EXIT_USAGE)
    login_hosts = list(dict.fromkeys([*cc.login_hosts, *extra.login_hosts]))
    login_matcher = HostMatcher(ScopeConfig(allowed_hosts=login_hosts)) if login_hosts else None
    if login_url is not None:
        if no_login:
            _fail("--login-url and --no-login cannot be combined", EXIT_USAGE)
        if not (hosts.is_url_allowed(login_url) or (login_matcher and login_matcher.is_url_allowed(login_url))):
            _fail("--login-url must be on a host in scope.allowed_hosts or --login-host", EXIT_USAGE)
    rules = ScopeRules(
        origin=origin, hosts=hosts, denylist=Denylist(cc.deny_words),
        allow_paths=tuple(dict.fromkeys([*cc.allow_paths, *extra.allow_paths])),
        deny_paths=tuple(dict.fromkeys([*cc.deny_paths, *extra.deny_paths])),
        login_hosts=login_matcher, allow_mutations=allow_mutations, allow_graphql_reads=allow_graphql_reads,
        allow_websockets=allow_websockets, strict_assets=strict_assets, record_assets=record_assets,
    )
    if not rules.navigation_allowed(start_url):
        _fail("--start-url is outside --allow-path / --deny-path", EXIT_USAGE)
    with _repo(cfg) as repo:  # unknown project: fail before any browser starts
        repo.require_project(project)
    _capture_preflight()

    root = Path(".trafficdiff")
    req = CaptureRequest(
        project=project, role=role, start_url=start_url, rules=rules, limits=limits,
        out_dir=out_dir or output_dir(root, project, role), login_url=login_url, manual_login=not no_login,
        plan=plan, clicks=clicks,
    )
    workspace = TempWorkspace(root)
    scripts = _script_collector(cfg)
    try:
        out = run_capture(
            req, open_browser=lambda guard: _capture_browser(guard, browser, headless, cc.navigation_timeout),
            wait_for_login=_capture_wait, importer=_capture_importer(cfg, project, role),
            workspace=workspace, clock=time.monotonic,
            scripts=scripts, save_scripts=_capture_script_saver(cfg, project, role),
        )
    except KeyboardInterrupt:
        typer.echo("interrupted: nothing imported", err=True)
        typer.echo(_temp_line(workspace.cleanup_result.as_dict()), err=True)
        raise typer.Exit(EXIT_INTERRUPTED) from None
    except EOFError:
        typer.echo(_temp_line(workspace.cleanup_result.as_dict()), err=True)
        _fail("no terminal input for the login pause; use --no-login for an unauthenticated role", EXIT_USAGE)
    except Exception as exc:  # noqa: BLE001 - browser / filesystem errors; messages never carry page data
        from trafficdiff.capture.pw_driver import BrowserError

        typer.echo(_temp_line(workspace.cleanup_result.as_dict()), err=True)
        _fail(str(exc) if isinstance(exc, BrowserError) else f"capture failed ({type(exc).__name__})")
    if as_json:
        typer.echo(json.dumps(out.report, indent=2, sort_keys=True))
    else:
        for line in _capture_text(out):
            typer.echo(line)
    if not out.ok:
        raise typer.Exit(EXIT_ERROR)


if __name__ == "__main__":  # pragma: no cover
    app()
