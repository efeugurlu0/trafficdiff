"""v1.2 `capture --click-buttons`: safe, deterministic UI interaction (fake browser driving the real guard)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from capture_fakes import ORIGIN, ClickEffect, Clock, FakeBrowser, FakeSite, Link, Page, rules

from trafficdiff.capture.coverage import build_report
from trafficdiff.capture.denylist import Denylist
from trafficdiff.capture.explorer import ClickSettings, Clickable, Crawler, Limits, discover, replay_plan
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.plan import ClickAction, PlanError, build_plan, load_plan, plan_json
from trafficdiff.capture.pw_driver import snapshot_from

LIMITS = {"max_pages": 50, "max_depth": 3, "max_requests": 500, "max_duration": 600, "samples_per_route": 1}
PII = "ZqP12ButtonTextCanary08 jane.doe@example.test"


class Recorder:
    def __init__(self) -> None:
        self.entries: list = []

    def add(self, entry) -> None:
        self.entries.append(entry)


def sel(*idx: int) -> str:
    return "html>body:nth-of-type(1)>" + ">".join(f"button:nth-of-type({i})" for i in idx)


def btn(i: int, text: str = "Show details", **kw) -> Clickable:
    return Clickable(selector=sel(i), text=text, **kw)


def site(clickables=None, effects=None, extra=None) -> FakeSite:
    pages = {
        "/home": Page(links=["/about"], clickables=clickables or [], click_effects=effects or {}),
        "/about": Page(),
        "/reports": Page(subrequests=[("GET", "https://api.target.com/v1/reports", "fetch", None)]),
        "/drawer": Page(),
    }
    pages.update(extra or {})
    return FakeSite(pages, {"/v1/reports": {"n": 1}, "/v1/tabs/billing": {"ok": True}, "/v1/menu": {"items": []}})


def run(s: FakeSite, clicks: ClickSettings | None = ClickSettings(True, 10), **rk):
    r = rules(**rk)
    g = NetworkGuard(r, Recorder(), max_requests=500)
    g.start_exploring()
    b = FakeBrowser(s, g)
    res = discover(b, ORIGIN + "/home", r, Limits(), g, Clock(), clicks=clicks)
    return res, g, b


# --- opt-in ------------------------------------------------------------------------------------

def test_off_by_default_nothing_is_clicked() -> None:
    res, _, b = run(site([btn(1)]), clicks=None)
    assert getattr(b, "clicks", []) == [] and not res.clicks_enabled
    plan = build_plan(res, project="p", role="A", origin=ORIGIN, login_route=None, limits=LIMITS)
    assert plan.plan_version == 1 and "click_actions" not in json.loads(plan_json(plan))
    assert "clicks" not in plan.coverage


def test_clicks_reveal_api_calls_and_routes() -> None:
    effects = {
        sel(1): ClickEffect(subrequests=[("GET", "https://api.target.com/v1/tabs/billing", "fetch", None)]),
        sel(2): ClickEffect(links=["/reports"]),
        sel(3): ClickEffect(navigate="/drawer"),
    }
    cl = [btn(1, role="tab"), btn(2, expanded="false"), btn(3, role="menuitem")]
    res, g, b = run(site(cl, effects))
    assert res.clicks == 3 and sorted(b.clicks) == sorted([sel(1), sel(2), sel(3)])
    assert res.api_from_clicks == {"GET /v1/tabs/billing"}
    assert res.routes_from_clicks == {"/reports", "/drawer"}
    assert {"/reports", "/drawer"} <= set(res.ok_routes)  # revealed routes are explored like links
    kinds = {k for _, _, _, k in res.click_actions}
    assert kinds == {"tab", "disclosure", "menuitem"}


def test_deterministic_order_and_dedup() -> None:
    cl = [btn(3), btn(1), btn(2), btn(1)]
    _, _, b1 = run(site(cl))
    _, _, b2 = run(site(list(reversed(cl))))
    assert b1.clicks == b2.clicks and len(b1.clicks) == 3


def test_per_page_cap_and_hard_cap() -> None:
    res, _, b = run(site([btn(i) for i in range(1, 9)]), clicks=ClickSettings(True, 3))
    assert len(b.clicks) == 3 and res.clicks_skipped_cap == 5
    with pytest.raises(ValueError):
        ClickSettings(True, 26)
    with pytest.raises(ValueError):
        ClickSettings(True, 0)


def test_only_first_visit_of_a_route_is_clicked() -> None:
    extra = {"/about": Page(links=["/home"])}
    _, _, b = run(site([btn(1)], extra=extra))
    assert b.clicks == [sel(1)]


# --- safety locks ------------------------------------------------------------------------------

@pytest.mark.parametrize(("c", "reason"), [
    (btn(1, type="submit"), "type_submit"),
    (btn(1, type="reset"), "type_reset"),
    (btn(1, in_form=True), "inside_form"),
    (btn(1, is_link=True), "link_not_clicked"),
    (btn(1, editable=True), "editable"),
    (btn(1, role="checkbox"), "role_not_allowed"),
    (btn(1, text="Delete account"), "denylist:delete"),
    (btn(1, text="Log out"), "denylist:logout"),
    (btn(1, aria="Confirm transfer"), "denylist:confirm"),
    (btn(1, title="Save changes"), "denylist:save"),
    (btn(1, text="Pay now"), "denylist:pay"),
    (btn(1, text="Submit"), "denylist:submit"),
    (btn(1, text="Publish"), "denylist:publish"),
    (btn(1, text="Upload file"), "denylist:upload"),
    (btn(1, text="Approve request"), "denylist:approve"),
])
def test_unsafe_controls_are_never_clicked(c: Clickable, reason: str) -> None:
    res, _, b = run(site([c]))
    assert getattr(b, "clicks", []) == [] and res.clicks == 0
    assert any(k == "click" and r == reason for (k, _, r, _) in res.blocked_actions)


def test_configured_deny_words_apply_to_clicks() -> None:
    res, _, b = run(site([btn(1, text="Rotate keys")]), denylist=Denylist(["rotate"]))
    assert getattr(b, "clicks", []) == [] and ("click", "/home", "denylist:rotate", "text") in res.blocked_actions


def test_guard_blocks_mutations_and_out_of_scope_calls_from_clicks() -> None:
    effects = {sel(1): ClickEffect(subrequests=[
        ("POST", "https://api.target.com/v1/items", "fetch", "{}"),
        ("DELETE", "https://api.target.com/v1/items/1", "fetch", None),
        ("GET", "https://evil.example/collect", "fetch", None),
        ("GET", "https://api.target.com/v1/menu", "fetch", None),
    ])}
    res, g, b = run(site([btn(1, text="More")], effects))
    assert res.clicks == 1 and res.api_from_clicks == {"GET /v1/menu"}
    assert res.blocked_actions[("click", "/home", "guard_blocked_request", "")] == 3
    reasons = {r for (r, _, _) in g.blocked}
    assert {"out_of_scope_request"} <= reasons and any("method" in r or "mutation" in r for r in reasons)
    assert not any(s.startswith(("POST", "DELETE")) for s in b.site.served)
    assert not any("evil.example" in s for s in b.site.served)


def test_allow_mutations_never_extends_to_clicks() -> None:
    effects = {sel(1): ClickEffect(subrequests=[("POST", "https://api.target.com/v1/items", "fetch", "{}")])}
    _, g, b = run(site([btn(1)], effects), allow_mutations=True)
    assert ("mutation_during_click", "fetch", "/v1/items") in g.blocked
    assert not any(s.startswith("POST") for s in b.site.served)


def test_graphql_reads_still_allowed_during_clicks_when_opted_in() -> None:
    q = json.dumps({"query": "query Me { me { id } }"})
    effects = {sel(1): ClickEffect(subrequests=[("POST", "https://api.target.com/graphql", "fetch", q)])}
    s = site([btn(1)], effects)
    s.api["/graphql"] = {"data": {}}
    res, _, b = run(s, allow_mutations=True, allow_graphql_reads=True)
    assert any(x.startswith("POST") for x in b.site.served)


def test_unsafe_at_click_time_is_reported() -> None:
    res, _, _ = run(site([btn(1)], {sel(1): ClickEffect(unsafe_now=True)}))
    assert res.clicks == 0 and res.clicks_failed == 1
    assert ("click", "/home", "unsafe_at_click_time", "") in res.blocked_actions


def test_v11_browser_without_click_support_is_fine() -> None:
    class NoClick(FakeBrowser):
        click = None  # type: ignore[assignment]

    r = rules()
    g = NetworkGuard(r, None)
    g.start_exploring()
    res = Crawler(NoClick(site([btn(1)]), g), r, Limits(), g, Clock(), clicks=ClickSettings(True, 5)).run(
        ORIGIN + "/home")
    assert res.clicks == 0


# --- plan, coverage, A/B ------------------------------------------------------------------------

def _plan(res):
    return build_plan(res, project="p", role="A", origin=ORIGIN, login_route=None,
                      limits={**LIMITS, "max_clicks_per_page": 10})


def test_plan_and_coverage_are_value_free(tmp_path: Path) -> None:
    cl = [btn(1, text=PII, aria=PII, title=PII, role="tab"), btn(2, text="Delete " + PII)]
    effects = {sel(1): ClickEffect(links=["/reports"])}
    res, g, _ = run(site(cl, effects))
    plan = _plan(res)
    text = plan_json(plan)
    report = json.dumps(build_report(project="p", role="A", mode="discovery", result=res, guard=g, limits=LIMITS))
    for out in (text, report):
        assert "ZqP12ButtonTextCanary08" not in out and "jane.doe" not in out and "Delete" not in out
    data = json.loads(text)
    assert data["plan_version"] == 2
    (action,) = data["click_actions"]
    assert set(action) == {"route", "signature", "selector", "kind"} and action["kind"] == "tab"
    ck = data["coverage"]["clicks"]
    assert ck["clicked"] == 1 and ck["blocked"] == 1 and ck["routes_from_clicks"] == ["/reports"]
    p = tmp_path / "plan.json"
    p.write_text(text, encoding="utf-8")
    assert load_plan(p).clicks_by_route == {"/home": {action["signature"]}}


def test_plan_rejects_non_structural_selectors(tmp_path: Path) -> None:
    for bad in ("#user-48151623", "html>button.secret", "html>div[data-email='a@b.c']", "html>button:has-text(x)"):
        with pytest.raises(ValueError):
            ClickAction(route="/home", signature="0123456789ab", selector=bad, kind="button")


def test_role_b_clicks_only_plan_signatures() -> None:
    cl = [btn(1), btn(2), btn(3)]
    effects = {sel(2): ClickEffect(links=["/reports"])}
    res_a, _, _ = run(site(cl, effects), clicks=ClickSettings(True, 1))
    plan = _plan(res_a)
    assert len(plan.click_actions) == 1
    r = rules()
    g = NetworkGuard(r, Recorder())
    g.start_exploring()
    b = FakeBrowser(site(cl[::-1] + [btn(9)], effects), g)
    res_b = replay_plan(b, ORIGIN + "/home", plan.target_routes, r, Limits(), g, Clock(),
                        clicks=ClickSettings(True, 10), plan_clicks=plan.clicks_by_route)
    assert b.clicks == [plan.click_actions[0].selector] and res_b.clicks_not_in_plan == 3


def test_role_b_reports_missing_plan_clicks() -> None:
    res_a, _, _ = run(site([btn(1)]))
    plan = _plan(res_a)
    r = rules()
    g = NetworkGuard(r, Recorder())
    g.start_exploring()
    res_b = replay_plan(FakeBrowser(site([]), g), ORIGIN + "/home", plan.target_routes, r, Limits(), g, Clock(),
                        clicks=ClickSettings(True, 10), plan_clicks=plan.clicks_by_route)
    assert res_b.click_missing == [("/home", plan.click_actions[0].signature)]


def test_v1_plans_still_load(tmp_path: Path) -> None:
    res, _, _ = run(site([btn(1)]), clicks=None)
    p = tmp_path / "v1.json"
    p.write_text(plan_json(_plan(res)), encoding="utf-8")
    plan = load_plan(p)
    assert plan.plan_version == 1 and plan.click_actions == [] and plan.clicks_by_route == {}
    data = json.loads(p.read_text(encoding="utf-8"))
    data["plan_version"] = 3
    p.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(PlanError):
        load_plan(p)


def test_snapshot_parsing_drops_oversized_and_keeps_text_in_memory_only() -> None:
    snap = snapshot_from({"clickables": [
        {"selector": sel(1), "tag": "button", "text": PII, "role": "tab"},
        {"selector": "html>" + "div:nth-of-type(1)>" * 100, "tag": "div"},
        {"selector": 7},
    ]}, ORIGIN + "/home", 200)
    assert len(snap.clickables) == 1 and snap.clickables[0].kind == "tab"


def test_signature_is_structural() -> None:
    a = Clickable(selector=sel(1), text="Alice")
    b = Clickable(selector=sel(1), text="Bob")
    assert a.signature == b.signature and len(a.signature) == 12
    assert Clickable(selector=sel(1), role="tab").signature != a.signature


def test_links_revealed_by_clicks_still_pass_the_denylist() -> None:
    effects = {sel(1): ClickEffect(links=["/account/logout", "/reports"])}
    s = site([btn(1)], effects, extra={"/account/logout": Page()})
    res, _, b = run(s)
    assert ORIGIN + "/account/logout" not in b.gotos and ORIGIN + "/reports" in b.gotos


def test_link_texts_from_clicks_use_link_rules() -> None:
    s = site([btn(1)], {sel(1): ClickEffect()})
    s.pages["/home"].links.append(Link("/about", text="About"))
    res, _, _ = run(s)
    assert res.clicks == 1


# --- CLI ---------------------------------------------------------------------------------------

def test_cli_click_buttons_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil

    from typer.testing import CliRunner

    from trafficdiff import cli
    from trafficdiff.cli import EXIT_OK, EXIT_USAGE, app

    root = Path(__file__).resolve().parent.parent
    shutil.copy(root / "config.yaml", tmp_path / "config.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRAFFICDIFF_CONFIG", raising=False)
    monkeypatch.setattr(cli, "_capture_preflight", lambda: None)
    monkeypatch.setattr(cli, "_capture_wait", lambda: None)
    runner = CliRunner()
    assert runner.invoke(app, ["init", "acme"]).exit_code == 0
    effects = {sel(1): ClickEffect(subrequests=[("GET", "https://api.target.com/v1/tabs/billing", "fetch", None),
                                                ("POST", "https://api.target.com/v1/items", "fetch", "{}")])}
    s = site([btn(1, text=PII, role="tab"), btn(2, text="Delete all")], effects)
    browsers: list = []

    def factory(guard, browser, headless, nav_timeout):
        b = FakeBrowser(s, guard)
        browsers.append(b)
        return b

    monkeypatch.setattr(cli, "_capture_browser", factory)
    base = ["capture", "-p", "acme", "--role", "A", "--start-url", ORIGIN + "/home"]
    r = runner.invoke(app, [*base, "--max-clicks-per-page", "3"])
    assert r.exit_code == EXIT_USAGE and "--click-buttons" in r.output
    r = runner.invoke(app, [*base, "--click-buttons", "--max-clicks-per-page", "26"])
    assert r.exit_code == EXIT_USAGE
    r = runner.invoke(app, [*base, "--click-buttons", "--max-clicks-per-page", "5"])
    assert r.exit_code == EXIT_OK, r.output
    assert "clicks: 1 clicked, 2 blocked, 0 over the cap; 0 routes and 1 API calls revealed by clicks" in r.output
    out_dir = tmp_path / ".trafficdiff/capture/acme/A"
    plan = json.loads((out_dir / "discovery-plan.json").read_text())
    cov = json.loads((out_dir / "coverage.json").read_text())
    assert plan["plan_version"] == 2 and plan["limits"]["max_clicks_per_page"] == 5
    assert cov["summary"]["clicks"]["api_calls_from_clicks"] == ["GET /v1/tabs/billing"]
    for text in (json.dumps(plan), json.dumps(cov), r.output):
        assert "ZqP12ButtonTextCanary08" not in text and "jane.doe" not in text
    assert not any(x.startswith("POST") for x in s.served)
    # the billing call revealed by the click was recorded and imported
    st = runner.invoke(app, ["inventory", "-p", "acme"]).output
    assert "/v1/tabs/billing" in st
    # off by default: no clicks, v1 plan
    browsers.clear()
    r = runner.invoke(app, [*base, "--out-dir", "plain"])
    assert r.exit_code == EXIT_OK and getattr(browsers[0], "clicks", []) == []
    assert json.loads((tmp_path / "plain/discovery-plan.json").read_text())["plan_version"] == 1
