"""Module 10 — cli: typer CLI wiring every module.

Pipelines:
  import:  importer (pure) -> redactor (Phase A) -> storage + inventory endpoints
           (no raw secret is ever written to SQLite)
  diff:    storage -> normalizer (Phase B) -> differ -> dedup (evidence + upsert)
  matrix:  storage -> normalizer (Phase B) -> Authorization Boundary Matrix
           (neutral status observations per endpoint, never findings)
  export:  storage -> exporter (budgeted md/json + compact matrix) -> file on disk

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
from trafficdiff.importer import CapturedExchange, HarImportError, import_har
from trafficdiff.inventory import EndpointKey, endpoint_key
from trafficdiff.matrix import BoundaryMatrix, build_matrix, render_matrix_json, render_matrix_md, summarize
from trafficdiff.normalizer import Normalizer
from trafficdiff.redactor import Redactor
from trafficdiff.storage import AnomalyRow, CaptureIn, CaptureRow, Repository, StorageError, connect

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2

app = typer.Typer(
    name="trafficdiff",
    help="Passive, offline HAR analyzer and Role A vs Role B structural JSON differ.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
import_app = typer.Typer(help="Import local capture files.", no_args_is_help=True)
app.add_typer(import_app, name="import")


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


# --- import har ----------------------------------------------------------------------------

@import_app.command("har")
def import_har_cmd(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(help="Local .har file.")],
    project: ProjectOpt,
    label: Annotated[str, typer.Option("--label", "-l", help="Role label, e.g. A or B.")],
) -> None:
    """Import a HAR file: scope filter -> Phase A redaction -> SQLite."""
    cfg = _config(ctx)
    if not label.strip():
        _fail("--label must not be empty", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        try:
            result = import_har(file, HostMatcher(cfg.scope))
        except HarImportError as exc:
            _fail(str(exc))
        redacted = Redactor(cfg.redaction).redact_all(result.exchanges)  # before persistence
        endpoints: set[int] = set()
        for ex in redacted:
            k = endpoint_key(ex)
            eid = repo.upsert_endpoint(pid, k.method, k.host, k.path_template, k.query_keys, k.content_type)
            endpoints.add(eid)
            repo.add_capture(pid, _capture_in(ex, label, result.source_file), endpoint_id=eid)
    typer.echo(
        f"imported {len(redacted)} exchanges into {project!r} as {label!r} "
        f"({len(endpoints)} endpoints; skipped {result.skipped_out_of_scope} out of scope, "
        f"{result.skipped_invalid} invalid)"
    )


def _capture_in(ex: CapturedExchange, label: str, source: str) -> CaptureIn:
    return CaptureIn(
        role_label=label, source_file=source, method=ex.method, url=ex.url, host=ex.host,
        path=ex.path, query_keys=ex.query_keys, status_code=ex.status_code,
        request_headers=ex.request_headers, response_headers=ex.response_headers,
        response_mime=ex.response_mime, response_body=ex.response_body,
    )


def _exchange(row: CaptureRow) -> CapturedExchange:
    return CapturedExchange(
        method=row.method, url=row.url, host=row.host, path=row.path, query_keys=row.query_keys,
        status_code=row.status_code, request_headers=row.request_headers,
        response_headers=row.response_headers, response_mime=row.response_mime,
        response_body=row.response_body,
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
        diffs = diff_roles(side_a, side_b, endpoint=endpoint)
        first_a = _first_by_key(side_a)
        first_b = _first_by_key(side_b)
        evidence = {d.key: build_evidence(d, first_a.get(d.key), first_b.get(d.key)) for d in diffs}
        ids = {
            EndpointKey(e.host, e.path_template, e.method, e.query_keys, e.content_type): e.id
            for e in repo.list_endpoints(pid)
        }
        report = record_diffs(repo, pid, diffs, a, b, evidence=evidence, endpoint_ids=ids)
    structural = sum(1 for d in diffs if d.classification == "structural_anomaly")
    for row in report.rows:
        typer.echo(f"{row.signature_id}  {row.classification:<25} {row.confidence:<6} "
                   f"x{row.occurrence_count}  {row.method} {row.endpoint_template}")
    typer.echo(
        f"{len(diffs)} findings ({structural} structural, {len(diffs) - structural} informational); "
        f"{report.new} new, {report.repeated} repeated"
    )


Sides = tuple[tuple[CapturedExchange, ...], tuple[CapturedExchange, ...]]


def _load_sides(cfg: AppConfig, repo: Repository, pid: int, a: str, b: str) -> Sides:
    """Phase B normalized captures for both labels (stored captures are Phase A redacted)."""
    norm = Normalizer(cfg.normalization, cfg.redaction.placeholder_order)
    return (
        norm.normalize_all(_exchange(r) for r in repo.list_captures(pid, a)),
        norm.normalize_all(_exchange(r) for r in repo.list_captures(pid, b)),
    )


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

@app.command()
def matrix(
    ctx: typer.Context,
    project: ProjectOpt,
    a: Annotated[str, typer.Option("--a", help="Role A label.")],
    b: Annotated[str, typer.Option("--b", help="Role B label.")],
    fmt: Annotated[str, typer.Option("--format", "-f", help="md or json.")] = "md",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to file instead of stdout.")] = None,
) -> None:
    """Authorization Boundary Matrix: Role A vs Role B status per endpoint (observations only)."""
    cfg = _config(ctx)
    if a == b:
        _fail("--a and --b must be different labels", EXIT_USAGE)
    if fmt not in ("md", "json"):
        _fail("--format must be 'md' or 'json'", EXIT_USAGE)
    with _repo(cfg) as repo:
        pid = repo.require_project(project)
        side_a, side_b = _sides(cfg, repo, pid, project, a, b)
    m = build_matrix(side_a, side_b, a, b)
    text = render_matrix_json(m) if fmt == "json" else render_matrix_md(m)
    if output is None:
        typer.echo(text, nl=False)
        return
    try:
        path = write_report(text, output)
    except OSError as exc:
        _fail(f"cannot write {output}: {exc}")
    typer.echo(f"wrote {path} ({len(m.rows)} endpoints: {summarize(m.rows) or 'none'})")


def _export_matrix(
    cfg: AppConfig, repo: Repository, pid: int, rows: list[AnomalyRow], a: str | None, b: str | None
) -> BoundaryMatrix | None:
    """Matrix for export: explicit --a/--b, else the single role pair recorded by `diff`."""
    if a is None or b is None:
        pairs = {(r.role_a, r.role_b) for r in rows}
        if len(pairs) != 1:
            return None
        a, b = pairs.pop()
    side_a, side_b = _load_sides(cfg, repo, pid, a, b)
    if not side_a and not side_b:
        return None
    return build_matrix(side_a, side_b, a, b)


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
    a: Annotated[str | None, typer.Option("--a", help="Role A label for the matrix.")] = None,
    b: Annotated[str | None, typer.Option("--b", help="Role B label for the matrix.")] = None,
) -> None:
    """Write a budgeted, redacted md/json report to disk."""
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
        bm = _export_matrix(cfg, repo, pid, rows, a, b) if with_matrix else None
    try:
        text = export_report(
            rows, project, fmt,  # type: ignore[arg-type]
            budget=total, per_item_budget=min(cfg.export.per_item_budget, total),
            include_reviewed=include_reviewed, endpoint_count=n_endpoints, matrix=bm,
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
    for r in rows:
        flag = "reviewed" if r.reviewed else "open"
        typer.echo(f"{r.signature_id}  {flag:<8} {r.classification:<25} {r.confidence:<6} "
                   f"x{r.occurrence_count}  {r.method} {r.endpoint_template}")
    typer.echo(f"{len(rows)} findings")


if __name__ == "__main__":  # pragma: no cover
    app()
