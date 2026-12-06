"""The only module that imports Playwright (lazily, when a capture runs).

`PlaywrightBrowser` is a context manager giving the explorer its `goto()` and the
manual login step. Isolation: every capture launches its own browser process with a
fresh, non-persistent context (no profile, no saved storage state), so roles never
share cookies, storage or cache. Service workers are blocked so every request goes
through the guard; downloads are refused; popups are closed; dialogs dismissed.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from trafficdiff.capture.explorer import Button, Clickable, ClickResult, Form, Link, PageSnapshot
from trafficdiff.capture.explorer import strip_anchor
from trafficdiff.capture.guard import NetworkGuard
from trafficdiff.capture.policy import MAX_REDIRECT_HOPS

INSTALL_HINT = (
    "browser capture needs the optional extra: pip install \"trafficdiff[browser]\" "
    "and then a browser: python -m playwright install chromium"
)
BROWSERS = ("chromium", "firefox", "webkit")
MAX_TEXT = 200
MAX_LINKS = 2000
MAX_CLICKABLES = 300
MAX_SELECTOR = 1000
CLICK_TIMEOUT_MS = 3000
CLICK_SETTLE_MS = 250

# Collects only what the explorer needs; texts are capped and never persisted.
_SNAPSHOT_JS = """() => {
  const cap = (s) => (s || '').replace(/\\s+/g, ' ').trim().slice(0, %d);
  const labelled = (el) => (el.getAttribute('aria-labelledby') || '').split(/\\s+/).filter(Boolean)
      .map((id) => { const n = document.getElementById(id); return n ? n.textContent : ''; }).join(' ');
  const aria = (el) => cap((el.getAttribute('aria-label') || '') + ' ' + labelled(el));
  const links = [];
  for (const a of document.querySelectorAll('a[href], area[href]')) {
    if (links.length >= %d) break;
    links.push({href: a.href, text: cap(a.innerText || a.textContent), aria: aria(a),
                title: cap(a.getAttribute('title')), download: a.hasAttribute('download')});
  }
  const forms = [];
  for (const f of Array.from(document.forms).slice(0, 200)) {
    const intent = Array.from(f.querySelectorAll('button, input[type=submit], input[type=button], input[type=image]'))
      .map((b) => b.innerText || b.value || b.getAttribute('aria-label') || '').join(' ');
    forms.push({action: f.action || '', method: (f.getAttribute('method') || 'get').toLowerCase(),
                intent: cap(intent), aria: aria(f)});
  }
  const buttons = [];
  for (const b of document.querySelectorAll('button, [role=button], input[type=button]')) {
    if (b.closest('form') || buttons.length >= 500) continue;
    buttons.push({text: cap(b.innerText || b.value), aria: aria(b)});
  }
  // v1.2 click candidates: structural selector only (tag + nth-of-type), never ids or classes
  const path = (el) => {
    const parts = [];
    for (let n = el; n && n.nodeType === 1 && n !== document.documentElement; n = n.parentElement) {
      let i = 1;
      for (let s = n.previousElementSibling; s; s = s.previousElementSibling) if (s.tagName === n.tagName) i++;
      parts.unshift(n.tagName.toLowerCase() + ':nth-of-type(' + i + ')');
    }
    return 'html>' + parts.join('>');
  };
  const clickables = [];
  const SEL = 'button, [role=button], [role=tab], [role=menuitem], [aria-expanded=false]';
  for (const el of document.querySelectorAll(SEL)) {
    if (clickables.length >= %d) break;
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    if (r.width <= 0 || r.height <= 0 || st.visibility === 'hidden' || st.display === 'none') continue;
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
    const tag = el.tagName.toLowerCase();
    clickables.push({selector: path(el), tag, type: (el.getAttribute('type') || '').toLowerCase(),
      role: (el.getAttribute('role') || '').toLowerCase(), expanded: (el.getAttribute('aria-expanded') || ''),
      in_form: !!el.closest('form'), is_link: !!el.closest('a[href]'), editable: !!el.isContentEditable,
      text: cap(el.innerText || el.value), aria: aria(el), title: cap(el.getAttribute('title'))});
  }
  return {links, forms, buttons, clickables};
}""" % (MAX_TEXT, MAX_LINKS, MAX_CLICKABLES)

# Re-checked right before a click: the element must still be there and still be safe.
_CLICK_CHECK_JS = """(sel) => {
  const el = document.querySelector(sel);
  if (!el) return 'gone';
  const tag = el.tagName.toLowerCase();
  const type = (el.getAttribute('type') || '').toLowerCase();
  if (el.closest('form') || el.closest('a[href]') || el.isContentEditable) return 'unsafe';
  if (['submit', 'reset', 'image', 'file'].includes(type) || tag === 'input' || tag === 'a') return 'unsafe';
  if (el.disabled || el.getAttribute('aria-disabled') === 'true') return 'gone';
  return 'ok';
}"""


class BrowserExtraMissing(RuntimeError):
    """Playwright (the `browser` extra) is not installed."""


class BrowserError(RuntimeError):
    """The browser could not be started or was closed; message never echoes page data."""


def require_playwright() -> Any:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise BrowserExtraMissing(INSTALL_HINT) from None
    return sync_playwright


def _error_kind(exc: BaseException) -> str:
    name = type(exc).__name__
    msg = str(exc)
    if "Timeout" in name:
        return "timeout"
    if "ERR_BLOCKED_BY_CLIENT" in msg or "blocked" in msg.lower():
        return "blocked"
    return "failed"


def snapshot_from(data: Any, final_url: str, status: int | None) -> PageSnapshot:
    data = data if isinstance(data, dict) else {}

    def s(v: Any) -> str:
        return v[:MAX_TEXT] if isinstance(v, str) else ""

    links = tuple(Link(href=s(x.get("href")) or "", text=s(x.get("text")), aria=s(x.get("aria")),
                       title=s(x.get("title")), download=bool(x.get("download")))
                  for x in data.get("links", []) if isinstance(x, dict) and isinstance(x.get("href"), str))
    forms = tuple(Form(action=x.get("action") if isinstance(x.get("action"), str) else "",
                       method=s(x.get("method")) or "get", intent=s(x.get("intent")), aria=s(x.get("aria")))
                  for x in data.get("forms", []) if isinstance(x, dict))
    buttons = tuple(Button(text=s(x.get("text")), aria=s(x.get("aria")))
                    for x in data.get("buttons", []) if isinstance(x, dict))
    clickables = tuple(
        Clickable(selector=x["selector"], tag=s(x.get("tag"))[:32], type=s(x.get("type"))[:16],
                  role=s(x.get("role"))[:32], expanded=s(x.get("expanded"))[:8], in_form=bool(x.get("in_form")),
                  is_link=bool(x.get("is_link")), editable=bool(x.get("editable")), text=s(x.get("text")),
                  aria=s(x.get("aria")), title=s(x.get("title")))
        for x in data.get("clickables", [])
        if isinstance(x, dict) and isinstance(x.get("selector"), str) and len(x["selector"]) <= MAX_SELECTOR)
    return PageSnapshot(final_url=final_url, status=status, links=links, forms=forms, buttons=buttons,
                        clickables=clickables)


class PlaywrightBrowser:
    def __init__(
        self, guard: NetworkGuard, browser: str = "chromium", headless: bool = False,
        navigation_timeout: float = 30, settle_ms: int = 1500, executable_path: str | None = None,
    ) -> None:
        if browser not in BROWSERS:
            raise ValueError(f"browser must be one of {', '.join(BROWSERS)}")
        self.guard = guard
        self.browser_name = browser
        self.headless = headless
        self.navigation_timeout_ms = int(navigation_timeout * 1000)
        self.settle_ms = settle_ms
        self.executable_path = executable_path
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self.page: Any = None
        self._opening = False

    def __enter__(self) -> PlaywrightBrowser:
        sync_playwright = require_playwright()
        try:
            self._pw = sync_playwright().start()
            launch: dict[str, Any] = {"headless": self.headless}
            if self.browser_name == "chromium":
                # no speculative DNS lookups for links the guard would never let through
                launch["args"] = ["--dns-prefetch-disable"]
            if self.executable_path:
                launch["executable_path"] = self.executable_path
            self._browser = getattr(self._pw, self.browser_name).launch(**launch)
            self._context = self._browser.new_context(service_workers="block", accept_downloads=False)
            if not hasattr(self._context, "route_web_socket"):
                raise BrowserError("Playwright is too old: WebSocket routing needs playwright>=1.48")
            self._context.route("**/*", self.guard.handle_route)
            self._context.route_web_socket("**/*", self.guard.handle_websocket)
            self.page = self._context.new_page()
            self._context.on("page", self._on_page)
            self._setup_page(self.page)
        except BrowserError:
            self._shutdown()
            raise
        except Exception as exc:  # noqa: BLE001
            self._shutdown()
            raise BrowserError(f"cannot start {self.browser_name} ({type(exc).__name__}); "
                               f"try: python -m playwright install {self.browser_name}") from None
        return self

    def __exit__(self, *exc: object) -> None:
        self._shutdown()

    def _shutdown(self) -> None:
        for closer in (self._context, self._browser):
            if closer is not None:
                try:
                    closer.close()
                except Exception:  # noqa: BLE001
                    pass
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception:  # noqa: BLE001
                pass
        self._context = self._browser = self._pw = None

    def _setup_page(self, page: Any) -> None:
        page.on("dialog", lambda d: d.dismiss())
        page.set_default_navigation_timeout(self.navigation_timeout_ms)
        page.set_default_timeout(self.navigation_timeout_ms)

    def _on_page(self, page: Any) -> None:
        if page is not self.page and not self._opening:  # popups / target=_blank: the walk stays in one tab
            try:
                page.close()
            except Exception:  # noqa: BLE001
                pass

    def login(self, url: str, wait: Callable[[], None]) -> None:
        """Open the login page and keep Playwright's event loop running (so the guard
        keeps handling requests) until `wait()` returns in a helper thread."""
        try:
            self.page.goto(url, wait_until="domcontentloaded")
        except Exception:  # noqa: BLE001 - the analyst can still navigate by hand
            pass
        done = threading.Event()
        failure: list[BaseException] = []

        def waiter() -> None:
            try:
                wait()
            except BaseException as exc:  # noqa: BLE001
                failure.append(exc)
            finally:
                done.set()

        threading.Thread(target=waiter, name="trafficdiff-login-wait", daemon=True).start()
        while not done.is_set():
            try:
                self.page.wait_for_timeout(200)
            except Exception:  # noqa: BLE001
                raise BrowserError("the browser window was closed during login") from None
        if failure:
            raise failure[0]

    def goto(self, url: str) -> PageSnapshot:
        """Open `url`; a redirect is followed hop by hop with fresh, guard-checked navigations."""
        current, resp = url, None
        for _ in range(MAX_REDIRECT_HOPS + 1):
            try:
                resp = self._navigate(current)
            except Exception as exc:  # noqa: BLE001 - messages may echo URLs: only the kind is kept
                self._settle_error_page()
                return PageSnapshot(final_url="", error=_error_kind(exc))
            target = self.guard.take_redirect(current)
            if target is None:
                break
            current = target
        else:
            return PageSnapshot(final_url="", error="blocked")
        try:
            self.page.wait_for_load_state("networkidle", timeout=self.settle_ms)
        except Exception:  # noqa: BLE001 - busy SPAs never go idle; the snapshot is taken anyway
            pass
        try:
            data = self.page.evaluate(_SNAPSHOT_JS)
        except Exception:  # noqa: BLE001
            data = {}
        status = resp.status if resp is not None else None
        return snapshot_from(data, self.page.url, status)

    def click(self, page_url: str, target: Clickable) -> ClickResult:
        """Click one safe control on the current page, let XHR / fetch / DOM settle, report what
        changed. The guard keeps blocking mutations and out-of-scope calls during the click."""
        rec_before, blk_before = len(self.guard.recorded_log), sum(self.guard.blocked.values())
        before = strip_anchor(self.page.url)
        self.guard.clicking = True
        try:
            try:
                check = self.page.evaluate(_CLICK_CHECK_JS, target.selector)
            except Exception:  # noqa: BLE001
                return ClickResult("error")
            if check != "ok":
                return ClickResult("unsafe" if check == "unsafe" else "gone")
            try:
                self.page.locator(f"css={target.selector}").first.click(timeout=CLICK_TIMEOUT_MS)
            except Exception:  # noqa: BLE001 - messages may echo URLs: only the outcome is kept
                return self._click_result("error", rec_before, blk_before)
            try:
                self.page.wait_for_timeout(CLICK_SETTLE_MS)
                self.page.wait_for_load_state("networkidle", timeout=self.settle_ms)
            except Exception:  # noqa: BLE001 - busy SPAs never go idle
                pass
        finally:
            self.guard.clicking = False
        after = strip_anchor(self.page.url)
        if after != before:
            # the click moved the page (navigation or pushState): report it and reopen the page
            moved = self.page.url
            self.goto(page_url)
            return self._click_result("navigated", rec_before, blk_before, final_url=moved)
        try:
            data = self.page.evaluate(_SNAPSHOT_JS)
        except Exception:  # noqa: BLE001
            data = {}
        links = snapshot_from(data, self.page.url, None).links
        return self._click_result("ok", rec_before, blk_before, links=links)

    def _click_result(self, outcome: str, rec_before: int, blk_before: int, *, links: tuple[Link, ...] = (),
                      final_url: str = "") -> ClickResult:
        calls = tuple(dict.fromkeys(self.guard.recorded_log[rec_before:]))
        blocked = sum(self.guard.blocked.values()) - blk_before
        return ClickResult(outcome, links=links, final_url=final_url, api_calls=calls, blocked_requests=blocked)

    def _navigate(self, url: str) -> Any:
        try:
            return self.page.goto(url, wait_until="load")
        except Exception as exc:  # noqa: BLE001
            # a late error page from an earlier blocked navigation can cut this one short
            if "interrupted by another navigation" not in str(exc):
                raise
            self._settle_error_page()
            return self.page.goto(url, wait_until="load")

    def _settle_error_page(self) -> None:
        """After a blocked or failed navigation, replace the tab with a fresh one in the same
        context (same role session) so the browser's error page cannot interrupt the next
        navigation."""
        old = self.page
        try:
            self._opening = True
            page = self._context.new_page()
        except Exception:  # noqa: BLE001 - keep the old tab if a new one cannot be opened
            return
        finally:
            self._opening = False
        self._setup_page(page)
        self.page = page
        try:
            old.close()
        except Exception:  # noqa: BLE001
            pass
