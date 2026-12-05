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

Exit codes: 0 ok, 1 operational error (unknown project, bad HAR, nothing to
diff, unknown signature), 2 usage or invalid config.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from trafficdiff import __version__
from trafficdiff.config import AppConfig, ConfigError, HostMatcher, load_config
from trafficdiff.dedup import build_evidence, record_diffs
from trafficdiff.differ import diff_roles
from trafficdiff.exporter import ExportError, export_report, write_report
from trafficdiff.graphql import decompose_all
from trafficdiff.identity import concrete_resource_hash, graphql_variables
from trafficdiff.importer import FORMATS, CapturedExchange, CaptureImportError, import_capture
from trafficdiff.inventory import EndpointKey, endpoint_key, graphql_operation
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
from trafficdiff.noise import NoiseFilter
from trafficdiff.observations import CREDENTIAL_HEADERS, passive_observations
from trafficdiff.normalizer import Normalizer
from trafficdiff.priority import PRIORITY_NOTE, rank
from trafficdiff.redactor import REDACTION_FAILED, RedactionError, Redactor
from trafficdiff.signals import (
    WRITE_METHODS,
    ReviewSignals,
    Sighting,
    body_key_paths,
    build_signals,
    endpoint_label,
    extract_identifiers,
    hashed_sightings,
    render_signals_json,
    render_signals_md,
    summarize_signals,
)
from trafficdiff.storage import AnomalyRow, CaptureIn, CaptureRow, Repository, StorageError, connect

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2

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
    matcher = HostMatcher(cfg.scope)
    redactor = Redactor(cfg.redaction)
    noise = NoiseFilter(cfg.noise)
    markers = cfg.signals.identifier_markers
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        id_key = repo.identifier_key(pid)
        for file in files:
            try:
                result = import_capture(file, matcher, fmt)
            except CaptureImportError as exc:
                _fail(str(exc))
            kept = [ex for ex in result.exchanges if not noise.ignores_path(ex.path)]
            ignored = len(result.exchanges) - len(kept)
            # Phase A for the whole file first, in memory: if any exchange cannot be
            # redacted safely, nothing from this file is written (fail closed).
            try:
                prepared = _prepare_file(kept, redactor, id_key, markers)
            except RedactionError as exc:
                _fail(f"{Path(file).name}: {exc}")
            endpoints: set[int] = set()
            for ex, ids in prepared:
                k = endpoint_key(ex)
                eid = repo.upsert_endpoint(pid, k.method, k.host, k.path_template, k.query_keys, k.content_type)
                endpoints.add(eid)
                cid = repo.add_capture(pid, _capture_in(ex, label, result.source_file), endpoint_id=eid)
                repo.add_sightings(pid, cid, ids)
            records = prepared
            batch = f", {len(records)} records after GraphQL batch split" if len(records) != len(kept) else ""
            noisy = f", {ignored} ignored by noise rules" if ignored else ""
            typer.echo(
                f"imported {len(kept)} exchanges{batch} into {project!r} as {label!r} "
                f"({len(endpoints)} endpoints; skipped {result.skipped_out_of_scope} out of scope, "
                f"{result.skipped_invalid} invalid{noisy})"
            )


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
            ex = _annotate(redactor.redact_exchange(raw), id_key)  # Phase A before persistence
            out.append((ex.model_copy(update={"jwt_metadata": jwt_meta}), ids))
    except RedactionError:
        failed = True
    except Exception:  # noqa: BLE001 - fail closed on anything unexpected
        failed = True
    if failed:
        raise RedactionError(REDACTION_FAILED)
    return out


def _annotate(ex: CapturedExchange, id_key: bytes) -> CapturedExchange:
    """Derive value-free request features from the Phase A-redacted request body."""
    keys = body_key_paths(ex.request_body, ex.request_mime) if ex.method.upper() in WRITE_METHODS else ()
    op = graphql_operation(ex.method, ex.path, ex.request_body)
    variables = graphql_variables(ex.request_body) if op else None
    return ex.model_copy(update={
        "graphql_operation": op,
        "request_key_paths": keys,
        "concrete_resource_hash": concrete_resource_hash(id_key, ex.host, ex.path, ex.url, op, variables),
    })


def _capture_in(ex: CapturedExchange, label: str, source: str) -> CaptureIn:
    return CaptureIn(
        role_label=label, source_file=source, method=ex.method, url=ex.url, host=ex.host,
        path=ex.path, query_keys=ex.query_keys, status_code=ex.status_code,
        request_headers=ex.request_headers, response_headers=ex.response_headers,
        response_mime=ex.response_mime, response_body=ex.response_body,
        graphql_operation=ex.graphql_operation, request_key_paths=ex.request_key_paths,
        concrete_resource_hash=ex.concrete_resource_hash, jwt_metadata=ex.jwt_metadata,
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


def _load_sides(cfg: AppConfig, repo: Repository, pid: int, a: str, b: str) -> Sides:
    """Phase B normalized captures for both labels (stored captures are Phase A redacted)."""
    return _load_role(cfg, repo, pid, a), _load_role(cfg, repo, pid, b)


def _load_role(cfg: AppConfig, repo: Repository, pid: int, label: str) -> tuple[CapturedExchange, ...]:
    """Phase B normalized captures for one auth context, minus `noise.ignore_paths`."""
    norm = Normalizer(cfg.normalization, cfg.redaction.placeholder_order)
    noise = NoiseFilter(cfg.noise)
    return norm.normalize_all(_exchange(r) for r in repo.list_captures(pid, label) if not noise.ignores_path(r.path))


def _sides(cfg: AppConfig, repo: Repository, pid: int, project: str, a: str, b: str) -> Sides:
    side_a, side_b = _load_sides(cfg, repo, pid, a, b)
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
                 roles: list[str] | None, strict: bool = True) -> RoleMatrix | None:
    """N-role matrix over the given (or all) auth contexts."""
    known = repo.list_roles(pid)
    if roles is None:
        roles = known
    elif strict:
        for label in roles:
            if label not in known:
                _fail(f"no captures for label {label!r} in project {project!r}")
    sides = {r: _load_role(cfg, repo, pid, r) for r in roles}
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
            side_a, side_b = _sides(cfg, repo, pid, project, a, b)
            m2: BoundaryMatrix | None = build_matrix(side_a, side_b, a, b)
            mn: RoleMatrix | None = None
        else:
            m2, mn = None, _role_matrix(cfg, repo, pid, project, role_list)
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
    cfg: AppConfig, repo: Repository, pid: int, rows: list[AnomalyRow], a: str | None, b: str | None
) -> BoundaryMatrix | None:
    """Matrix for export: explicit --a/--b, else the single role pair recorded by `diff`."""
    pair = _export_pair(rows, a, b)
    if pair is None:
        return None
    side_a, side_b = _load_sides(cfg, repo, pid, *pair)
    if not side_a and not side_b:
        return None
    return build_matrix(side_a, side_b, *pair)


def _default_export_matrix(
    cfg: AppConfig, repo: Repository, pid: int, project: str, rows: list[AnomalyRow], a: str | None, b: str | None
) -> BoundaryMatrix | RoleMatrix | None:
    """Export matrix without --roles.

    Explicit --a/--b, or a project whose only two roles are the pair recorded by
    `diff`: the two-role layout (unchanged from v0.2/v0.3). Otherwise the N-role
    matrix over every role label in the database.
    """
    if a is not None and b is not None:
        return _export_matrix(cfg, repo, pid, rows, a, b)
    pair = _export_pair(rows, None, None)
    known = repo.list_roles(pid)
    if pair is not None and sorted(pair) == known:
        return _export_matrix(cfg, repo, pid, rows, None, None)
    return _role_matrix(cfg, repo, pid, project, None, strict=False)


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
) -> None:
    """Write a budgeted, redacted md/json report to disk (sorted by Review Priority, R0 first)."""
    cfg = _config(ctx)
    if fmt not in ("md", "json"):
        _fail("--format must be 'md' or 'json'", EXIT_USAGE)
    if (a is None) != (b is None) or (a is not None and a == b):
        _fail("--a and --b must be given together and differ", EXIT_USAGE)
    total = budget if budget is not None else cfg.export.budget
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        rows = repo.list_anomalies(pid, include_reviewed=True)
        n_endpoints = len(repo.list_endpoints(pid))
        bm: BoundaryMatrix | RoleMatrix | None = None
        if with_matrix and roles is not None:
            bm = _role_matrix(cfg, repo, pid, project, _parse_roles(roles), strict=False)
        elif with_matrix:
            bm = _default_export_matrix(cfg, repo, pid, project, rows, a, b)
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
    signature_id: Annotated[str, typer.Argument(help="16-char signature id.")],
    project: ProjectOpt,
) -> None:
    """Mark a finding as reviewed (hidden from exports and --unreviewed)."""
    cfg = _config(ctx)
    with _repo(cfg) as repo:
        ok = repo.mark_reviewed(repo.require_project(project), signature_id)
    if not ok:
        _fail(f"unknown signature_id {signature_id!r} in project {project!r}")
    typer.echo(f"marked {signature_id} reviewed")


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


if __name__ == "__main__":  # pragma: no cover
    app()
