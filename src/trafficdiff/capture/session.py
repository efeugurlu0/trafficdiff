"""One capture run: browser -> guard -> explorer -> HAR -> import -> cleanup.

The temp HAR lives only inside a `TempWorkspace`; it is deleted in `finally` whether
the walk, the import or anything else fails, and the cleanup outcome is reported.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from trafficdiff.capture.coverage import build_report
from trafficdiff.capture.explorer import ClickSettings, Limits, PageSnapshot, discover, replay_plan
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.harwriter import HarWriter
from trafficdiff.capture.plan import DiscoveryPlan, build_plan, plan_json, write_json
from trafficdiff.capture.policy import ScopeRules
from trafficdiff.capture.routes import normalize_route
from trafficdiff.capture.workspace import TempWorkspace, ensure_gitignored
from trafficdiff.passive.js_miner import ScriptCollector

_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


class CaptureBrowser(Protocol):
    def login(self, url: str, wait: Callable[[], None]) -> None: ...
    def goto(self, url: str) -> PageSnapshot: ...


BrowserFactory = Callable[[NetworkGuard], AbstractContextManager[CaptureBrowser]]


@dataclass(frozen=True)
class ImportOutcome:
    state: str              # imported | partial | failed | skipped_empty
    records_written: int = 0
    records_total: int = 0
    message: str = ""

    def as_dict(self) -> dict[str, object]:
        return {"state": self.state, "records_written": self.records_written,
                "records_total": self.records_total, "message": self.message}


Importer = Callable[[Path], ImportOutcome]


@dataclass(frozen=True)
class CaptureRequest:
    project: str
    role: str
    start_url: str
    rules: ScopeRules
    limits: Limits
    out_dir: Path
    login_url: str | None = None
    manual_login: bool = True
    plan: DiscoveryPlan | None = None
    clicks: ClickSettings = field(default_factory=ClickSettings)


@dataclass
class CaptureOutcome:
    report: dict[str, Any]
    coverage_path: Path
    plan_path: Path | None = None
    har_entries: int = 0
    import_outcome: ImportOutcome = field(default_factory=lambda: ImportOutcome("skipped_empty"))

    @property
    def ok(self) -> bool:
        return (self.import_outcome.state in ("imported", "skipped_empty")
                and self.report["temp_files"].get("state") == "deleted")


def safe_name(value: str) -> str:
    return _SAFE_NAME.sub("_", value)[:64] or "_"


def output_dir(root: Path, project: str, role: str) -> Path:
    return root / "capture" / safe_name(project) / safe_name(role)


def limits_dict(limits: Limits, clicks: ClickSettings | None = None) -> dict[str, float]:
    out: dict[str, float] = {
        "max_pages": limits.max_pages, "max_depth": limits.max_depth, "max_requests": limits.max_requests,
        "max_duration": limits.max_duration, "samples_per_route": limits.samples_per_route}
    if clicks is not None and clicks.enabled:
        out["max_clicks_per_page"] = clicks.max_per_page
    return out


def run_capture(
    req: CaptureRequest, *, open_browser: BrowserFactory, wait_for_login: Callable[[], None],
    importer: Importer, workspace: TempWorkspace, clock: Callable[[], float],
    scripts: ScriptCollector | None = None, save_scripts: Callable[[ScriptCollector], None] | None = None,
) -> CaptureOutcome:
    """One capture run. With `scripts`, in-scope scripts the guard fetched are mined in memory (v1.3)
    and `save_scripts` stores their value-free facts after the import; the HAR never holds them."""
    login_route = normalize_route(req.login_url) if req.login_url else (req.plan.login_route if req.plan else None)
    mode = "plan_replay" if req.plan is not None else "discovery"
    limits = limits_dict(req.limits, req.clicks)
    ensure_gitignored(workspace.root)
    tmp = workspace.create()
    writer: HarWriter | None = None
    plan_path: Path | None = None
    outcome = ImportOutcome("skipped_empty")
    try:
        writer = HarWriter(tmp / f"capture-{safe_name(req.role)}.har")
        guard = NetworkGuard(req.rules, writer, max_requests=req.limits.max_requests)
        if scripts is not None:
            guard.on_script = scripts.add
        with open_browser(guard) as browser:
            if req.manual_login:
                browser.login(req.login_url or req.start_url, wait_for_login)
            guard.start_exploring()
            if req.plan is None:
                result = discover(browser, req.start_url, req.rules, req.limits, guard, clock, login_route,
                                  clicks=req.clicks)
            else:
                result = replay_plan(browser, req.start_url, req.plan.target_routes, req.rules, req.limits,
                                     guard, clock, login_route, clicks=req.clicks,
                                     plan_clicks=req.plan.clicks_by_route)
        writer.close()
        report = build_report(project=req.project, role=req.role, mode=mode, result=result, guard=guard,
                              limits=limits, plan=req.plan)
        if req.plan is None:
            plan = build_plan(result, project=req.project, role=req.role, origin=str(req.rules.origin),
                              login_route=login_route, limits=limits)
            plan_path = req.out_dir / "discovery-plan.json"
            write_json(plan_path, plan_json(plan))
        if writer.count:
            try:
                outcome = importer(writer.path)
            except Exception as exc:  # noqa: BLE001 - reported, never raised past cleanup
                outcome = ImportOutcome("failed", message=f"import error ({type(exc).__name__})")
        if scripts is not None:
            js: dict[str, object] = {**scripts.stats(), "saved": "none"}
            if scripts.records and save_scripts is not None and outcome.state in ("imported", "skipped_empty"):
                try:
                    save_scripts(scripts)
                    js["saved"] = "saved"
                except Exception as exc:  # noqa: BLE001 - reported, never raised past cleanup
                    js["saved"] = f"failed ({type(exc).__name__})"
            report["js"] = js
    finally:
        if writer is not None:
            writer.close()
        cleanup = workspace.cleanup()
    report["import"] = outcome.as_dict()
    report["temp_files"] = cleanup.as_dict()
    coverage_path = req.out_dir / "coverage.json"
    write_json(coverage_path, json.dumps(report, indent=2, sort_keys=True) + "\n")
    return CaptureOutcome(report=report, coverage_path=coverage_path, plan_path=plan_path,
                          har_entries=writer.count if writer else 0, import_outcome=outcome)
