"""Rule tables for the passive signal engine (v1.2): names, patterns and thresholds in one place.

Everything here is data: detectors read it, tests pin it. Pattern IDs are what gets
stored (`stack_trace:python`), never the matched text.
"""

from __future__ import annotations

import re

FACTS_VERSION = 2  # v1.2: 1; v1.3: + surface facts (uploads, xml, oauth, graphql, url/html params)

# --- finding types and categories -----------------------------------------------------------

OPEN_REDIRECT = "open_redirect_candidate"
SSRF = "ssrf_candidate"
XSS_REFLECTION = "xss_reflection"
WEAK_CSP = "weak_csp"
CORS_MISCONFIG = "cors_misconfig"
SESSION_COOKIE = "session_cookie_weak"
JWT_WEAKNESS = "jwt_weakness"
DATA_EXPOSURE = "data_exposure"
MASS_ASSIGNMENT = "mass_assignment_hint"
# v1.3 attack-surface radar
UPLOAD_SINK = "upload_or_import_sink"
XXE_SURFACE = "xml_xxe_surface"
OAUTH_SURFACE = "oauth_sso_surface"
GRAPHQL_SURFACE = "graphql_surface"
RENDERER_SINK = "ssrf_renderer_sink"
SURFACE_TYPES: tuple[str, ...] = (UPLOAD_SINK, XXE_SURFACE, OAUTH_SURFACE, GRAPHQL_SURFACE, RENDERER_SINK)
# v1.3 JS bundle leads (script_facts)
JS_HIDDEN_ENDPOINT = "js_hidden_endpoint"
JS_SECRET = "js_secret_pattern"
JS_GRAPHQL_OPERATION = "js_graphql_operation"
JS_FEATURE_FLAG = "js_feature_flag"
JS_TYPES: tuple[str, ...] = (JS_HIDDEN_ENDPOINT, JS_SECRET, JS_GRAPHQL_OPERATION, JS_FEATURE_FLAG)

PASSIVE_TYPES: tuple[str, ...] = (
    OPEN_REDIRECT, SSRF, XSS_REFLECTION, WEAK_CSP, CORS_MISCONFIG, SESSION_COOKIE, JWT_WEAKNESS,
    DATA_EXPOSURE, MASS_ASSIGNMENT, *SURFACE_TYPES, *JS_TYPES,
)
CATEGORY_OF: dict[str, str] = {
    OPEN_REDIRECT: "ssrf", SSRF: "ssrf",
    XSS_REFLECTION: "xss", WEAK_CSP: "xss",
    CORS_MISCONFIG: "cors", SESSION_COOKIE: "cors", JWT_WEAKNESS: "cors",
    DATA_EXPOSURE: "exposure", MASS_ASSIGNMENT: "exposure",
    **{t: "surface" for t in SURFACE_TYPES},
    JS_HIDDEN_ENDPOINT: "js", JS_GRAPHQL_OPERATION: "js", JS_FEATURE_FLAG: "js",
    JS_SECRET: "exposure",  # leaked data, wherever it was found
}
CATEGORIES: tuple[str, ...] = ("authz", "ssrf", "xss", "cors", "exposure", "surface", "js")

# words that make a JS lead worth a closer look (whole tokens; camelCase and separators split)
JS_SENSITIVE_PATH_WORDS = frozenset({
    "admin", "admins", "administrator", "internal", "debug", "private", "actuator", "staff", "superuser", "sudo",
    "impersonate", "impersonation", "backup", "backups", "export", "exports", "config", "configuration",
    "swagger", "openapi", "docs", "metrics", "graphql", "gql", "secret", "secrets", "keys", "token", "tokens",
    "manage", "management", "console", "root", "system", "sys", "audit", "billing", "payout", "payouts",
    "role", "roles", "permission", "permissions", "tenants", "env", "dump", "migrate",
})
JS_SENSITIVE_OP_WORDS = frozenset({
    "admin", "delete", "remove", "role", "roles", "permission", "permissions", "impersonate", "invite", "transfer",
    "payout", "refund", "grant", "revoke", "promote", "elevate", "superuser", "staff", "owner", "ownership",
    "password", "reset", "verify", "billing", "credit", "credits", "balance", "approve", "ban", "suspend",
    "token", "apikey", "secret", "tenant", "org", "organization", "member", "members", "export", "import",
})
JS_SENSITIVE_FLAG_WORDS = frozenset({
    "admin", "internal", "beta", "debug", "staff", "experimental", "bypass", "impersonate", "impersonation",
    "unreleased", "dev", "developer", "test", "testing", "preview", "hidden", "secret", "superuser", "override",
    "legacy", "unsafe", "god", "sudo", "qa",
})
CONFIDENCES: tuple[str, ...] = ("high", "medium", "low")
CONFIDENCE_RANK = {c: i for i, c in enumerate(CONFIDENCES)}

# --- limits ------------------------------------------------------------------------------------

MAX_BODY_SCAN = 512 * 1024      # chars of a body that are scanned
MAX_VALUES = 200                # request values considered per exchange
MAX_PARAM_FACTS = 50
MAX_COOKIE_FACTS = 50
MAX_JWT_FACTS = 10
MAX_EXPOSURE_FACTS = 30
MAX_NAME = 64
MAX_JSON_DEPTH = 32

# --- URL-valued parameters ----------------------------------------------------------------------


def norm_name(name: str) -> str:
    """`redirect_uri` / `redirectUri` / `Redirect-URI` -> `redirecturi`."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


REDIRECT_NAMES = frozenset({
    "redirect", "redirecturi", "redirecturl", "redirectto", "redir", "redirurl", "next", "nexturl",
    "return", "returnto", "returnurl", "returnpath", "returnuri", "continue", "continueurl", "goto",
    "dest", "destination", "forward", "forwardurl", "target", "targeturl", "url", "callback", "to", "out",
    "rurl", "backurl", "successurl", "cancelurl", "failureurl", "logouturl", "loginurl",
})
REDIRECT_EXCLUDE = frozenset({"state"})  # OAuth `state` is opaque; kept out on purpose
FETCH_NAMES = frozenset({
    "url", "uri", "link", "webhook", "webhookurl", "callbackurl", "endpoint", "proxy", "proxyurl",
    "imageurl", "image", "img", "imgurl", "imagesrc", "avatarurl", "feed", "feedurl", "fetch", "fetchurl",
    "host", "hostname", "domain", "server", "serverurl", "src", "source", "sourceurl", "remote", "remoteurl",
    "api", "apiurl", "baseurl", "uploadurl", "fileurl", "pdfurl", "preview", "previewurl", "load", "loadurl",
    "dest", "destination", "target", "targeturl", "site", "siteurl",
})


def is_redirect_name(name: str) -> bool:
    n = norm_name(name)
    return n not in REDIRECT_EXCLUDE and (n in REDIRECT_NAMES or n.startswith(("redirect", "return")))


def is_fetch_name(name: str) -> bool:
    n = norm_name(name)
    return n in FETCH_NAMES or (len(n) > 3 and n.endswith(("url", "uri")) and not is_redirect_name(name))


# --- reflection -------------------------------------------------------------------------------

MIN_REFLECT_LEN = 6
MIN_PLAIN_REFLECT_LEN = 8
COMMON_VALUES = frozenset({
    "true", "false", "null", "none", "undefined", "yes", "no", "on", "off", "asc", "desc", "ascending",
    "descending", "json", "html", "xml", "text", "default", "english", "search", "submit", "update",
    "create", "delete", "index", "list", "view", "edit", "details", "summary", "enabled", "disabled",
    "active", "inactive", "public", "private", "newest", "oldest", "relevance", "popular", "dashboard",
    "settings", "profile", "account", "products", "category", "standard", "utf-8", "mobile", "desktop",
})
SPECIAL_CHARS = frozenset("<>\"'`")
_NUMERIC = re.compile(r"^[+-]?(?:\d+(?:[.,]\d+)*|\d*\.\d+)(?:e[+-]?\d+)?$", re.I)
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$")
_LOCALE = re.compile(r"^[a-z]{2,3}(?:[-_][a-z]{2,4})?$", re.I)


def reflectable(value: str) -> bool:
    """Is this request value worth looking for in the response? (false-positive control)"""
    v = value.strip()
    if len(v) < MIN_REFLECT_LEN or len(v) > 2048:
        return False
    low = v.lower()
    if low in COMMON_VALUES or _NUMERIC.match(v) or _DATE.match(v) or _LOCALE.match(v):
        return False
    if not any(c in SPECIAL_CHARS for c in v) and len(v) < MIN_PLAIN_REFLECT_LEN:
        return False
    return any(c.isalpha() for c in v) or any(c in SPECIAL_CHARS for c in v)


HTML_MIMES = ("text/html", "application/xhtml")
JS_MIMES = ("javascript", "ecmascript")

# --- cookies ----------------------------------------------------------------------------------

SESSION_COOKIE_NAMES = frozenset({
    "sid", "sess", "session", "sessionid", "sessid", "phpsessid", "jsessionid", "aspnetsessionid",
    "connectsid", "laravelsession", "auth", "authtoken", "accesstoken", "refreshtoken", "jwt", "token",
    "remembertoken", "rememberme", "identity", "aspxauth", "aspnetcoreidentityapplication", "login",
})
SESSION_COOKIE_WORDS = ("session", "sess", "auth", "token", "jwt", "login", "remember", "sid")

# --- JWT --------------------------------------------------------------------------------------

JWT_KEY_HEADERS = ("jku", "jwk", "x5c", "x5u")
DEFAULT_JWT_MAX_LIFETIME = 24 * 3600

# --- data exposure ----------------------------------------------------------------------------

EXPOSURE_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    # (pattern id, confidence, regex)
    ("stack_trace:python", "high", re.compile(r"Traceback \(most recent call last\)")),
    ("stack_trace:java", "high", re.compile(r"\bat (?:[\w$]+\.){2,}[\w$<>]+\([\w$]+\.java:\d+\)")),
    ("stack_trace:dotnet", "high", re.compile(r"\bat [\w.`<>]+\([^)\n]*\) in [^\n]{1,300}:line \d+")),
    ("stack_trace:node", "high", re.compile(
        r"\bat (?:[\w.<>$]+ )?\((?:/|[A-Za-z]:\\{1,2})[^\s()]{1,300}\.(?:js|mjs|cjs|ts):\d+:\d+\)")),
    ("stack_trace:php", "high", re.compile(
        r"(?:PHP (?:Fatal|Parse) error|<b>(?:Fatal|Parse) error</b>:|Stack trace:\s*(?:<br\s*/?>)?\s*#0 )")),
    ("stack_trace:ruby", "high", re.compile(r"\.rb:\d+:in [`'][\w<> ]+'")),
    ("stack_trace:go", "high", re.compile(r"\bgoroutine \d+ \[running\]:")),
    ("debug_page:django", "high", re.compile(r"You're seeing this error because you have <code>DEBUG = True")),
    ("debug_page:werkzeug", "high", re.compile(r"Werkzeug Debugger|The debugger caught an exception")),
    ("debug_page:laravel", "high", re.compile(r"(?:Illuminate|Symfony\\Component)\\{1,2}(?:\w+\\{1,2})*\w*Exception")),
    ("debug_page:rails", "high", re.compile(r"Action Controller: Exception caught|ActiveRecord::\w+Error")),
    ("debug_page:spring", "high", re.compile(r"Whitelabel Error Page")),
    ("debug_page:aspnet", "high", re.compile(r"Server Error in '/[^']*' Application|ASP\.NET is configured to show")),
    ("sql_error:mysql", "high", re.compile(
        r"You have an error in your SQL syntax|\bmysqli?_(?:fetch|query|num_rows)\w*\(|MySqlException")),
    ("sql_error:oracle", "high", re.compile(r"\bORA-\d{5}\b")),
    ("sql_error:postgres", "high", re.compile(
        r"\bPG::\w+Error|\bpsycopg2\.\w+|syntax error at or near \"|PSQLException")),
    ("sql_error:sqlite", "high", re.compile(r"sqlite3\.OperationalError|SQLiteException|SQLITE_ERROR")),
    ("sql_error:mssql", "high", re.compile(
        r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server")),
    ("sql_error:generic", "high", re.compile(r"\bSQLSTATE\[\w{5}\]")),
    ("server_path:unix", "medium", re.compile(
        r"(?:^|[\s\"'(=:])(?:/home/[a-z_][\w.-]{0,31}/|/var/www/|/usr/local/lib/python\d|/usr/lib/python\d"
        r"|/srv/www/|/opt/app/)")),
    ("server_path:windows", "medium", re.compile(r"\b[A-Za-z]:\\{1,2}(?:Users|inetpub|Windows)\\{1,2}")),
)
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])")
EXPOSURE_MIMES = ("json", "html", "text/plain", "xml", "problem")
SENSITIVE_RESPONSE_KEYS = frozenset({
    "password", "passwd", "passwordhash", "hashedpassword", "passwordsalt", "salt", "secret", "clientsecret",
    "apisecret", "secretkey", "apikey", "privatekey", "ssn", "socialsecuritynumber", "creditcard",
    "cardnumber", "ccnumber", "cvv", "cvc", "otpsecret", "mfasecret", "totpsecret", "awssecretaccesskey",
    "secretaccesskey", "encryptionkey", "signingkey",
})
MASKED_VALUE = re.compile(r"^[*•xX#.\-\s]*$|^\[?(?:REDACTED|MASKED|HIDDEN|FILTERED)\]?$", re.I)


def private_ip_class(text: str) -> str | None:
    """`private` (RFC 1918), `metadata` (169.254.169.254) or None, for a dotted IPv4 literal."""
    m = _IPV4.fullmatch(text.strip())
    if not m:
        return None
    o = [int(x) for x in m.groups()]
    if any(x > 255 for x in o):
        return None
    if o == [169, 254, 169, 254]:
        return "metadata"
    if o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168):
        return "private"
    if o[0] == 127 or o == [0, 0, 0, 0]:
        return "loopback"
    return "public"


def private_ips_in(text: str) -> set[str]:
    """Classes (`private`, `metadata`) of internal IPv4 literals found in a text."""
    out: set[str] = set()
    for m in _IPV4.finditer(text):
        cls = private_ip_class(m.group(0))
        if cls in ("private", "metadata"):
            out.add(cls)
            if len(out) == 2:
                break
    return out


# --- mass assignment ----------------------------------------------------------------------------

PRIVILEGE_FIELDS: tuple[str, ...] = (
    "is_admin", "isAdmin", "admin", "role", "roles", "permissions", "account_type", "accountType",
    "user_type", "userType", "verified", "is_verified", "balance", "credits", "owner_id", "ownerId",
    "tenant_id", "tenantId", "org_id", "orgId", "is_staff", "is_superuser", "plan", "tier", "scopes",
)
