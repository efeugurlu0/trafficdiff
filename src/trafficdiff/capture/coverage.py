"""Structured coverage report written next to each capture (`coverage.json`).

Value-free like the plan: routes are normalized, out-of-scope targets are named by
host only, and blocked actions carry the matched deny word and field, never text.
"""

from __future__ import annotations

from typing import Any

from trafficdiff.capture.explorer import OK, CrawlResult
from trafficdiff.capture.plan import DiscoveryPlan, blocked_list, coverage_summary

REPORT_VERSION = 1


def compare(plan: DiscoveryPlan, result: CrawlResult) -> dict[str, Any]:
    """A/B route coverage: shared, A-only (with why B missed it) and B-only."""
    targets = plan.target_routes
    shared, a_only = [], []
    for r in targets:
        outcome = result.outcome_of(r)
        if outcome == OK:
            shared.append(r)
        elif outcome is not None:
            a_only.append({"route": r, "reason": f"inaccessible:{outcome}"})
        else:
            a_only.append({"route": r, "reason": result.discovered.get(r, "no_link_found")})
    target_set = set(targets)
    b_only = [{"route": r, "state": "visited"} for r in result.ok_routes if r not in target_set]
    b_only += [{"route": r, "state": "seen_not_visited"}
               for r, why in sorted(result.discovered.items()) if why == "not_in_plan"]
    b_only.sort(key=lambda x: (x["route"], x["state"]))
    return {"source_role": plan.source_role, "shared": shared, "a_only": a_only, "b_only": b_only}


def build_report(
    *, project: str, role: str, mode: str, result: CrawlResult, guard: Any, limits: dict[str, float],
    plan: DiscoveryPlan | None = None,
) -> dict[str, Any]:
    visits = [
        {"route": v.route, "depth": v.depth, "outcome": v.outcome, "status": v.status,
         **({"final_route": v.final_route} if v.final_route else {})}
        for v in result.visits
    ]
    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "project": project,
        "role": role,
        "mode": mode,
        "summary": coverage_summary(result),
        "visited": visits,
        "failed_navigations": [
            {"route": v.route, "outcome": v.outcome} for v in result.visits if v.outcome != OK
        ],
        "discovered_not_visited": [{"route": r, "reason": why} for r, why in sorted(result.discovered.items())],
        "blocked_actions": blocked_list(result),
        "blocked_requests": guard.blocked_summary(),
        "links": {
            "external": result.external_links, "non_http": result.non_http_links,
            "buttons_not_clicked": result.buttons_not_clicked,
        },
        "network": {
            "requests_sent": guard.requests_sent, "har_entries": guard.recorded,
            "not_recorded_assets": guard.assets_not_recorded, "fetch_failures": guard.fetch_failures,
        },
        "limits": limits,
        "import": {"state": "not_run"},
        "temp_files": {"state": "not_run"},
    }
    if plan is not None:
        report["comparison"] = compare(plan, result)
    return report
