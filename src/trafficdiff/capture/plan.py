"""`discovery-plan.json`: Role A's reusable, value-free route plan.

Holds only normalized routes (templated path, query key names, templated hash
route), how they link to each other, parameter positions, blocked actions with the
matched deny word (never the link text), coverage counts and the limits used. No
concrete IDs, query values, link texts, headers, cookies or bodies.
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

PLAN_VERSION = 1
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


class BlockedAction(_M):
    kind: str = Field(max_length=16)
    where: str = Field(max_length=MAX_ROUTE_LEN)
    reason: str = Field(max_length=64)
    field: str = Field(default="", max_length=16)
    count: int = Field(ge=1)


class DiscoveryPlan(_M):
    plan_version: Literal[1] = PLAN_VERSION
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

    @property
    def target_routes(self) -> list[str]:
        """Routes Role A reached successfully: what Role B tries to reach."""
        return sorted({r.route for r in self.normalized_routes if r.outcome == OK})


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
    return {
        "pages_visited": len(result.visits),
        "routes_visited": len(result.visited_routes),
        "routes_ok": len(result.ok_routes),
        "discovered_not_visited": len(result.discovered),
        "stopped_by": result.stopped_by,
        "truncated": truncated,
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
    )


def plan_json(plan: DiscoveryPlan) -> str:
    return json.dumps(plan.model_dump(mode="json", by_alias=True, exclude_none=True), indent=2, sort_keys=True) + "\n"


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
