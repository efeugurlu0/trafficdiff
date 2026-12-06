"""`discovery-plan.json`: Role A's reusable, value-free route plan.

Holds only normalized routes (templated path, query key names, templated hash
route), how they link to each other, parameter positions, blocked actions with the
matched deny word (never the link text), coverage counts and the limits used. No
concrete IDs, query values, link texts, headers, cookies or bodies.

v1.2 (`plan_version: 2`, only written when button clicking was on): `click_actions`
lists each clicked control as route + structural signature + structural selector
(tag / nth-of-type path) + kind. Never a button text, id or class. Version 1 plans
still load.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from trafficdiff import __version__
from trafficdiff.capture.explorer import OK, CrawlResult
from trafficdiff.capture.routes import MAX_ROUTE_LEN, route_parameters

PLAN_VERSION: Literal[1] = 1
CLICK_PLAN_VERSION: Literal[2] = 2
_SIGNATURE = r"^[0-9a-f]{12}$"
_SELECTOR = r"^html(?:>[a-z0-9._\-]+:nth-of-type\(\d{1,5}\))*$"
MAX_PLAN_BYTES = 5 * 1024 * 1024
MAX_PLAN_ROUTES = 10_000


class PlanError(ValueError):
    """The plan file is missing, unreadable or not a valid TrafficDiff discovery plan."""


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _route_ok(value: str) -> str:
    if not value.startswith("/") or len(value) > MAX_ROUTE_LEN or any(c in value for c in "\r\n\x00 "):
        raise ValueError("route must be a normalized path starting with '/'")
    return value


class PlanRoute(_M):
    route: str
    depth: int = Field(ge=0, le=100)
    outcome: str = Field(max_length=64)

    @field_validator("route")
    @classmethod
    def _route(cls, value: str) -> str:
        return _route_ok(value)


class NavAction(_M):
    from_route: str = Field(alias="from")
    to_route: str = Field(alias="to")
    kind: Literal["link"] = "link"

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    @field_validator("from_route", "to_route")
    @classmethod
    def _route(cls, value: str) -> str:
        return _route_ok(value)


class RouteParams(_M):
    route: str
    path_params: list[int]
    query_keys: list[str]
    fragment_params: list[int] | None = None


class ClickAction(_M):
    route: str
    signature: str = Field(pattern=_SIGNATURE)
    selector: str = Field(pattern=_SELECTOR)
    kind: Literal["button", "tab", "menuitem", "disclosure"]

    @field_validator("route")
    @classmethod
    def _route(cls, value: str) -> str:
        return _route_ok(value)


class BlockedAction(_M):
    kind: str = Field(max_length=16)
    where: str = Field(max_length=MAX_ROUTE_LEN)
    reason: str = Field(max_length=64)
    field: str = Field(default="", max_length=16)
    count: int = Field(ge=1)


class DiscoveryPlan(_M):
    plan_version: Literal[1, 2] = PLAN_VERSION
    generator: str
    project: str
    source_role: str
    origin: str
    start_route: str
    login_route: str | None = None
    normalized_routes: list[PlanRoute] = Field(max_length=MAX_PLAN_ROUTES)
    navigation_actions: list[NavAction] = Field(max_length=MAX_PLAN_ROUTES * 10)
    route_parameters: list[RouteParams] = Field(max_length=MAX_PLAN_ROUTES)
    blocked_actions: list[BlockedAction] = Field(max_length=MAX_PLAN_ROUTES)
    coverage: dict[str, object]
    limits: dict[str, float]
    click_actions: list[ClickAction] = Field(default_factory=list, max_length=MAX_PLAN_ROUTES)

    @property
    def target_routes(self) -> list[str]:
        """Routes Role A reached successfully: what Role B tries to reach."""
        return sorted({r.route for r in self.normalized_routes if r.outcome == OK})

    @property
    def clicks_by_route(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for c in self.click_actions:
            out.setdefault(c.route, set()).add(c.signature)
        return out


def blocked_list(result: CrawlResult) -> list[dict[str, object]]:
    return [
        {"kind": k, "where": w, "reason": r, "field": f, "count": n}
        for (k, w, r, f), n in sorted(result.blocked_actions.items())
    ]


def coverage_summary(result: CrawlResult) -> dict[str, object]:
    truncated: dict[str, list[str]] = {}
    for route, why in sorted(result.discovered.items()):
        if why.startswith("truncated:"):
            truncated.setdefault(why.split(":", 1)[1], []).append(route)
    out: dict[str, object] = {
        "pages_visited": len(result.visits),
        "routes_visited": len(result.visited_routes),
        "routes_ok": len(result.ok_routes),
        "discovered_not_visited": len(result.discovered),
        "stopped_by": result.stopped_by,
        "truncated": truncated,
    }
    if result.clicks_enabled:
        out["clicks"] = click_summary(result)
    return out


def click_summary(result: CrawlResult) -> dict[str, object]:
    """Value-free click coverage: counts, normalized routes and `METHOD /route` API calls only."""
    blocked = sum(n for (kind, _, _, _), n in result.blocked_actions.items() if kind == "click")
    return {
        "clicked": result.clicks,
        "skipped_cap": result.clicks_skipped_cap,
        "failed": result.clicks_failed,
        "blocked": blocked,
        "not_in_plan": result.clicks_not_in_plan,
        "missing_from_plan": [{"route": r, "signature": s} for r, s in result.click_missing],
        "routes_from_clicks": sorted(result.routes_from_clicks),
        "api_calls_from_clicks": sorted(result.api_from_clicks),
    }


def build_plan(
    result: CrawlResult, *, project: str, role: str, origin: str, login_route: str | None,
    limits: dict[str, float],
) -> DiscoveryPlan:
    routes: dict[str, PlanRoute] = {}
    for v in result.visits:
        for r in filter(None, (v.route, v.final_route)):
            outcome = result.outcome_of(r) or v.outcome
            routes[r] = PlanRoute(route=r, depth=result.route_depth.get(r, v.depth), outcome=outcome)
    ordered = [routes[r] for r in sorted(routes)]
    return DiscoveryPlan(
        generator=f"trafficdiff {__version__}",
        project=project, source_role=role, origin=origin, start_route=result.start_route,
        login_route=login_route,
        normalized_routes=ordered,
        navigation_actions=[NavAction(from_route=a, to_route=b) for a, b in sorted(result.navigation)],
        route_parameters=[RouteParams(**route_parameters(r.route)) for r in ordered],  # type: ignore[arg-type]
        blocked_actions=[BlockedAction(**b) for b in blocked_list(result)],  # type: ignore[arg-type]
        coverage=coverage_summary(result),
        limits=limits,
        plan_version=CLICK_PLAN_VERSION if result.clicks_enabled else PLAN_VERSION,
        click_actions=[ClickAction(route=r, signature=sig, selector=sel, kind=k)  # type: ignore[arg-type]
                       for r, sig, sel, k in sorted(set(result.click_actions))],
    )


def plan_json(plan: DiscoveryPlan) -> str:
    data = plan.model_dump(mode="json", by_alias=True, exclude_none=True)
    if plan.plan_version == PLAN_VERSION and not plan.click_actions:
        data.pop("click_actions", None)  # v1 plans stay byte-identical to v1.1
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def write_json(path: Path, text: str) -> None:
    """Write atomically (temp file in the same folder, then replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def load_plan(path: str | Path) -> DiscoveryPlan:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_PLAN_BYTES:
            raise PlanError(f"plan {p} is too large")
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlanError(f"cannot read plan {p}: {type(exc).__name__}") from None
    try:
        return DiscoveryPlan.model_validate(data)
    except ValidationError as exc:
        raise PlanError(f"{p} is not a valid discovery plan ({exc.error_count()} problems)") from None
