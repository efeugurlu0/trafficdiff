"""v1.1 capture: deterministic exploration, limits, discovery plan, A/B plan replay,
coverage report (fake browser driving the real guard; offline)."""

from __future__ import annotations

import json

import pytest
from capture_fakes import ORIGIN, Button, Clock, FakeBrowser, FakeSite, Form, Link, Page, rules

from trafficdiff.capture.coverage import build_report, compare
from trafficdiff.capture.explorer import Limits, discover, replay_plan
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.plan import DiscoveryPlan, PlanError, build_plan, load_plan, plan_json

LIMITS = {"max_pages": 50, "max_depth": 3, "max_requests": 500, "max_duration": 600, "samples_per_route": 1}


def site_for(order_ids: list[int], extra: dict[str, Page] | None = None) -> FakeSite:
    pages = {
        "/home": Page(links=["/orders", "/profile", "/settings", "https://docs.example.org/help", "mailto:x@y.z",
                             Link("/account/logout", text="Log out"), "#top"],
                      subrequests=[("GET", "https://api.target.com/v1/me", "fetch", None),
                                   ("GET", "https://cdn.example.net/app.js", "script", None),
                                   ("POST", "https://api.target.com/v1/track", "fetch", "{}")]),
        "/orders": Page(links=[f"/orders/{i}" for i in order_ids] + ["/home"],
                        subrequests=[("GET", "https://api.target.com/v1/orders", "fetch", None)]),
        "/profile": Page(links=[Link("/profile/edit", aria="Delete profile"), "/home"],
                         forms=[Form(ORIGIN + "/profile", "post", "Save"), Form(ORIGIN + "/profile/x", "post", "Remove")],
                         buttons=[Button("Cancel subscription"), Button("Show more")]),
        "/settings": Page(links=["/settings/security"]),
        "/settings/security": Page(links=["/settings/security/keys"]),
        "/settings/security/keys": Page(links=["/settings/security/keys/new"]),
        "/settings/security/keys/new": Page(),
    }
    for i in order_ids:
        pages[f"/orders/{i}"] = Page(subrequests=[("GET", f"https://api.target.com/v1/orders/{i}", "fetch", None)])
    pages.update(extra or {})
    api = {"/v1/me": {"id": 1}, "/v1/orders": {"items": order_ids}}
    api.update({f"/v1/orders/{i}": {"id": i} for i in order_ids})
    return FakeSite(pages, api)


def run_a(site: FakeSite, limits: Limits = Limits(), clock=None, **rk):
    r = rules(**rk)
    g = NetworkGuard(r, None, max_requests=limits.max_requests)
    g.start_exploring()
    b = FakeBrowser(site, g)
    res = discover(b, ORIGIN + "/home", r, limits, g, clock or Clock(), login_route="/login")
    return res, g, b


def test_discovery_is_deterministic_and_scoped():
    res1, _, b1 = run_a(site_for([101, 102]))
    res2, _, b2 = run_a(site_for([101, 102]))
    assert b1.gotos == b2.gotos
    assert b1.gotos[:4] == [ORIGIN + "/home", ORIGIN + "/orders", ORIGIN + "/profile", ORIGIN + "/settings"]
    assert all(u.startswith(ORIGIN) for u in b1.gotos)
    assert "/orders/{id}" in res1.ok_routes
    # one concrete page per route template
    assert sum(1 for u in b1.gotos if u.startswith(ORIGIN + "/orders/")) == 1
    assert res1.external_links == 1 and res1.non_http_links == 1


def test_denylisted_links_forms_buttons_are_blocked_actions_with_field():
    res, _, b = run_a(site_for([101]))
    assert not any("logout" in u or "/profile/edit" in u for u in b.gotos)
    acts = {(k, w, r, f) for (k, w, r, f) in res.blocked_actions}
    assert ("link", "/account/logout", "denylist:logout", "url") in acts
    assert ("link", "/profile/edit", "denylist:delete", "aria") in acts
    assert ("form", "/profile", "form_submission_disabled", "post") in acts
    assert ("form", "/profile/x", "denylist:remove", "intent") in acts
    assert ("button", "/profile", "denylist:cancel", "text") in acts
    assert res.buttons_not_clicked == 1


def test_guard_blocks_subrequests_during_walk():
    _, g, _ = run_a(site_for([101]))
    reasons = {b["reason"] for b in g.blocked_summary()}
    assert "method:POST" in reasons
    assert g.assets_not_recorded == 1


@pytest.mark.parametrize("limits,stop", [
    (Limits(max_pages=3), "max_pages"),
    (Limits(max_requests=4), "max_requests"),
])
def test_page_and_request_caps(limits, stop):
    res, g, b = run_a(site_for([101]), limits)
    assert res.stopped_by == stop
    if stop == "max_pages":
        assert len(b.gotos) == 3
    else:
        assert g.requests_sent == 4
    assert any(why == f"truncated:{stop}" for why in res.discovered.values())


def test_duration_cap_uses_injected_clock():
    # clock reads: start=4, then 8 and 12 (elapsed 4, 8) -> 2 pages, then 16 (elapsed 12) -> stop
    res, _, b = run_a(site_for([101]), Limits(max_duration=10), clock=Clock(step=4))
    assert res.stopped_by == "max_duration" and len(b.gotos) == 2


def test_depth_cap():
    res, _, b = run_a(site_for([101]), Limits(max_depth=2))
    assert ORIGIN + "/settings/security" in b.gotos
    assert ORIGIN + "/settings/security/keys" not in b.gotos
    assert res.discovered["/settings/security/keys"] == "truncated:max_depth"
    res0, _, b0 = run_a(site_for([101]), Limits(max_depth=0))
    assert b0.gotos == [ORIGIN + "/home"]


def test_samples_per_route():
    _, _, b = run_a(site_for([101, 102, 103]), Limits(samples_per_route=2))
    assert sum(1 for u in b.gotos if u.startswith(ORIGIN + "/orders/")) == 2


def test_redirect_to_login_and_http_errors_are_failed_navigations():
    site = site_for([101], {"/settings": Page(redirect="/login"), "/login": Page(),
                            "/profile": Page(status=403)})
    res, _, _ = run_a(site)
    outcomes = {v.route: v.outcome for v in res.visits}
    assert outcomes["/settings"] == "redirected_to_login"
    assert outcomes["/profile"] == "http_403"


def test_out_of_scope_redirect_is_blocked_navigation():
    res, g, _ = run_a(site_for([101], {"/settings": Page(redirect="https://evil.example/")}))
    assert {v.route: v.outcome for v in res.visits}["/settings"] == "blocked"
    assert any(b["reason"] == "redirect:out_of_scope_navigation" for b in g.blocked_summary())


def test_allow_and_deny_paths():
    _, _, b = run_a(site_for([101]), allow_paths=("/home", "/orders"))
    assert {u.split(".com")[1].split("/")[1] for u in b.gotos} == {"home", "orders"}
    _, _, b = run_a(site_for([101]), deny_paths=("/settings",))
    assert not any("/settings" in u for u in b.gotos)


def plan_of(res) -> DiscoveryPlan:
    return build_plan(res, project="acme", role="A", origin=ORIGIN, login_route="/login", limits=LIMITS)


def test_plan_is_value_free_and_complete():
    res, _, _ = run_a(site_for([424242]), Limits(max_depth=2))
    plan = plan_of(res)
    text = plan_json(plan)
    data = json.loads(text)
    assert set(data) >= {"normalized_routes", "navigation_actions", "route_parameters", "blocked_actions",
                         "coverage"}
    assert "424242" not in text and "Log out" not in text and "Delete profile" not in text
    assert "s3cr3t" not in text and "api.target.com" not in text
    assert {"from": "/orders", "to": "/orders/{id}", "kind": "link"} in data["navigation_actions"]
    assert {"route": "/orders/{id}", "path_params": [1], "query_keys": []} in data["route_parameters"]
    assert data["coverage"]["truncated"] == {"max_depth": ["/settings/security/keys"]}
    assert text == plan_json(plan_of(run_a(site_for([424242]), Limits(max_depth=2))[0]))  # deterministic


def test_plan_round_trip_and_validation(tmp_path):
    res, _, _ = run_a(site_for([1]))
    p = tmp_path / "discovery-plan.json"
    p.write_text(plan_json(plan_of(res)), encoding="utf-8")
    plan = load_plan(p)
    assert "/orders/{id}" in plan.target_routes and "/home" in plan.target_routes
    bad = json.loads(p.read_text())
    bad["normalized_routes"][0]["route"] = "https://evil.example/"
    p.write_text(json.dumps(bad))
    with pytest.raises(PlanError):
        load_plan(p)
    p.write_text("{not json")
    with pytest.raises(PlanError):
        load_plan(p)
    with pytest.raises(PlanError):
        load_plan(tmp_path / "missing.json")


def test_role_b_replays_routes_with_its_own_ids_never_a_ids():
    res_a, _, _ = run_a(site_for([111]))
    plan = plan_of(res_a)
    site_b = site_for([222], {"/settings": Page(status=403)})
    r = rules()
    g = NetworkGuard(r, None)
    g.start_exploring()
    b = FakeBrowser(site_b, g)
    res_b = replay_plan(b, ORIGIN + "/home", plan.target_routes, r, Limits(), g, Clock(), "/login")
    assert ORIGIN + "/orders/222" in b.gotos
    assert not any("111" in u for u in b.gotos + site_b.served)
    cmp_ = compare(plan, res_b)
    assert "/orders/{id}" in cmp_["shared"]
    a_only = {x["route"]: x["reason"] for x in cmp_["a_only"]}
    assert a_only["/settings"] == "inaccessible:http_403"
    assert a_only["/settings/security"] == "no_link_found"


def test_role_b_missing_route_is_reported_not_substituted():
    res_a, _, _ = run_a(site_for([111]))
    plan = plan_of(res_a)
    site_b = site_for([], {"/orders": Page(links=["/home"])})  # B has no orders at all
    r = rules()
    g = NetworkGuard(r, None)
    g.start_exploring()
    b = FakeBrowser(site_b, g)
    res_b = replay_plan(b, ORIGIN + "/home", plan.target_routes, r, Limits(), g, Clock(), "/login")
    cmp_ = compare(plan, res_b)
    assert {"route": "/orders/{id}", "reason": "no_link_found"} in cmp_["a_only"]
    assert not any("/orders/" in u for u in b.gotos)


def test_role_b_only_routes_seen_not_visited():
    res_a, _, _ = run_a(site_for([111]))
    plan = plan_of(res_a)
    site_b = site_for([222], {"/home": Page(links=["/orders", "/admin"]), "/admin": Page()})
    r = rules()
    g = NetworkGuard(r, None)
    g.start_exploring()
    b = FakeBrowser(site_b, g)
    res_b = replay_plan(b, ORIGIN + "/home", plan.target_routes, r, Limits(), g, Clock(), "/login")
    assert ORIGIN + "/admin" not in b.gotos
    assert {"route": "/admin", "state": "seen_not_visited"} in compare(plan, res_b)["b_only"]


def test_isolated_guards_per_role_share_nothing():
    _, g_a, _ = run_a(site_for([111]))
    _, g_b, _ = run_a(site_for([222]))
    assert g_a is not g_b and g_a.blocked is not g_b.blocked


def test_coverage_report_sections():
    res, g, _ = run_a(site_for([101], {"/settings": Page(status=500)}), Limits(max_depth=1))
    rep = build_report(project="acme", role="A", mode="discovery", result=res, guard=g, limits=LIMITS)
    assert set(rep) >= {"summary", "visited", "failed_navigations", "discovered_not_visited", "blocked_actions",
                        "blocked_requests", "links", "network", "limits", "import", "temp_files"}
    assert {"route": "/settings", "outcome": "http_500"} in rep["failed_navigations"]
    assert rep["summary"]["truncated"]["max_depth"]
    assert "comparison" not in rep
    text = json.dumps(rep)
    assert "Log out" not in text and "s3cr3t" not in text
