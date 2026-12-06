"""Per-class text for `trafficdiff report` (v1.3): titles, CWE, severity guidance, impact,
safe manual verification steps and remediation.

Plain data. Nothing here is a verdict: severity is a *typical range* for the class, and the
report always says `Severity: <SET AFTER VERIFICATION>`. Steps are manual and payload-free:
TrafficDiff never sends anything, and the steps never contain exploit strings.
Placeholders in `{braces}` are filled with value-free names only (roles, method, path,
parameter / field names).
"""

from __future__ import annotations

from dataclasses import dataclass

from trafficdiff.passive import rules as R


@dataclass(frozen=True)
class ClassText:
    label: str
    title: str
    cwe: tuple[str, ...]
    severity: str
    impact: str
    steps: tuple[str, ...]
    remediation: str


AUTHZ = "authz"
_NO_WRITE = "Do not create, change or delete data that belongs to anyone but your own test accounts."

CLASSES: dict[str, ClassText] = {
    AUTHZ: ClassText(
        "Broken access control (IDOR / BOLA candidate)",
        "Possible broken access control on `{method} {path}` ({compared} vs {baseline})",
        ("CWE-639", "CWE-285"),
        "High to Critical when another user's personal data or a write is reachable; Medium for limited "
        "non-sensitive data; informational if the data is public by design.",
        "If confirmed, `{compared}` can read or act on resources that belong to `{baseline}` on `{path}`, "
        "bypassing the authorization the application intends for this endpoint.",
        ("Sign in as `{baseline}` (test account A) and open a resource that account A owns on `{path}`.",
         "Send the same request with the session of `{compared}` (test account B), changing only the "
         "credentials (template below).",
         "Compare status codes and the fields listed under Evidence; confirm the returned data is account A's "
         "and not public or shared by design.",
         "Repeat once with a second resource of account A to rule out a shared object.",
         _NO_WRITE),
        "Enforce object-level authorization on the server for every request (owner / tenant check on the "
        "resource ID), deny by default, and add regression tests per role.",
    ),
    R.OPEN_REDIRECT: ClassText(
        "Open redirect candidate", "Possible open redirect via `{name}` on `{method} {path}`", ("CWE-601",),
        "Low on its own; Medium to High when it can leak OAuth codes / tokens or chain into account takeover.",
        "A user following a link to `{path}` could be sent to an attacker-chosen site that looks like part of "
        "the application.",
        ("Open the captured request in a browser with the parameter `{name}` pointing to a domain you control "
         "or a harmless public site.",
         "Note where the browser lands and whether any token, code or session data travels with the redirect.",
         "Check whether allowlists can be bypassed only with benign test URLs; stop at the first confirmation."),
        "Allow only relative paths or an exact allowlist of destinations; never redirect to a raw "
        "user-supplied URL.",
    ),
    R.SSRF: ClassText(
        "Server-side request forgery candidate", "Possible SSRF via `{name}` on `{method} {path}`", ("CWE-918",),
        "High to Critical with access to internal services or cloud metadata; Medium for blind requests "
        "with limited reach.",
        "If confirmed, the server can be made to send requests to hosts of the attacker's choosing, "
        "including internal services the attacker cannot reach directly.",
        ("Point `{name}` at an out-of-band endpoint you control (for example a request catcher) and check "
         "whether the server connects to it.",
         "Only if the program allows it, test whether internal addresses are reachable; never read or "
         "change internal data beyond proving reachability.",
         "Record source IP, user agent and timing of the callback as evidence."),
        "Fetch only allowlisted destinations, resolve and pin the IP before connecting, block private, "
        "loopback and link-local ranges, and disable redirects for server-side fetches.",
    ),
    R.XSS_REFLECTION: ClassText(
        "Reflected input (XSS candidate)", "Possible reflected XSS via `{name}` on `{method} {path}`", ("CWE-79",),
        "Medium to High for reflected XSS on an authenticated origin; lower when CSP blocks inline script.",
        "If the reflection can break out of its context, script runs in the victim's session on this origin.",
        ("Send a harmless marker containing the characters noted under Evidence in `{name}` and inspect the "
         "raw response for encoding.",
         "Check the context (HTML text, attribute, script) and whether the Content-Security-Policy would block "
         "inline script.",
         "Demonstrate with a benign proof (for example showing the document domain); never steal real data."),
        "Context-aware output encoding, input validation, and a strict CSP with nonces or hashes.",
    ),
    R.WEAK_CSP: ClassText(
        "Weak Content-Security-Policy", "Permissive Content-Security-Policy on `{path}`", ("CWE-693",),
        "Informational to Low on its own; raises the impact of any XSS on the host.",
        "The policy does not stop injected inline script, so it gives little protection if an injection exists.",
        ("Read the policy in the response headers and list the permissive directives noted under Evidence.",
         "Report together with an injection finding where possible; many programs treat CSP alone as "
         "informational."),
        "Use nonces or hashes for script-src, drop 'unsafe-inline' / 'unsafe-eval' and wildcard sources.",
    ),
    R.CORS_MISCONFIG: ClassText(
        "CORS misconfiguration", "Credentialed CORS misconfiguration on `{method} {path}`", ("CWE-942",),
        "High when authenticated sensitive data is readable cross-origin; Low when the response holds nothing "
        "sensitive.",
        "A malicious site visited by a logged-in user could read authenticated responses from this endpoint.",
        ("Send one manual request with an Origin header for a domain you control and check the "
         "Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers.",
         "Confirm the response contains user-specific data that would matter cross-origin.",
         "A proof page should only display that the read is possible; never exfiltrate real data."),
        "Reflect only an exact allowlist of trusted origins, never `null`, and do not allow credentials with "
        "wildcards.",
    ),
    R.SESSION_COOKIE: ClassText(
        "Weak session cookie flags", "Session cookie `{name}` missing protective flags", ("CWE-1004", "CWE-614"),
        "Informational to Low on its own; raises the impact of XSS or network attackers.",
        "Missing flags make the session easier to steal through script access or plaintext transport.",
        ("Inspect the Set-Cookie header in a fresh login and confirm which flags are missing.",
         "Check whether the cookie actually carries the session (log out and compare)."),
        "Set HttpOnly, Secure and SameSite (Lax or Strict) on session cookies.",
    ),
    R.JWT_WEAKNESS: ClassText(
        "JWT weakness", "Weak JWT handling ({name}) on `{path}`", ("CWE-347",),
        "Critical when tokens can be forged (alg none, key confusion, attacker-controlled key URL); Low for "
        "lifetime-only issues.",
        "Weak token validation can let an attacker mint or extend tokens and impersonate users.",
        ("Decode the token header locally and review the algorithm and key headers noted under Evidence.",
         "Only on your own test account, check whether the server accepts a token it should reject; "
         "never use a forged token against other users."),
        "Pin the expected algorithm and key server-side, ignore key-location headers, and keep lifetimes short.",
    ),
    R.DATA_EXPOSURE: ClassText(
        "Sensitive data exposure", "Sensitive data exposed in `{method} {path}` ({name})", ("CWE-200", "CWE-209"),
        "Informational for generic errors; Medium to High when secrets, credentials or other users' personal "
        "data are exposed.",
        "Internal details or sensitive fields in responses help attackers and may leak user data directly.",
        ("Open the stored response locally and confirm what the flagged field or error reveals.",
         "Redact everything sensitive in the submission; describe the data class, not the values."),
        "Return generic errors in production and remove sensitive fields from API responses.",
    ),
    R.MASS_ASSIGNMENT: ClassText(
        "Mass assignment candidate", "Possible mass assignment of `{name}` on `{path}`", ("CWE-915",),
        "High to Critical when it allows privilege escalation or ownership change; Low if the field is ignored.",
        "If the server accepts this field from the client, a user could change privileges or ownership.",
        ("On your own test account, repeat a captured write and add the field named under Evidence with a "
         "harmless value.",
         "Read the object back and check whether the field changed. Revert any change immediately.",
         _NO_WRITE),
        "Bind request bodies to explicit allowlists (DTOs) and ignore privilege fields from clients.",
    ),
    R.UPLOAD_SINK: ClassText(
        "File upload / import / export sink", "File handling surface on `{method} {path}` ({name})",
        ("CWE-434", "CWE-22"),
        "High to Critical when uploads lead to stored XSS, path traversal or code execution; Low if files are "
        "validated and served from an isolated origin.",
        "File parsing, storage and serving paths are a frequent source of stored XSS, path traversal and parser "
        "bugs.",
        ("Review which file types, names and sizes the endpoint accepts and where the file is served from.",
         "With your own test account, upload a benign file of the risky type noted under Evidence and check "
         "its content type, origin and disposition when served back.",
         "For path-like parameters, only test with benign relative names; never read files beyond proving the "
         "behaviour.", _NO_WRITE),
        "Validate type by content, rename files server-side, store outside the web root, serve with "
        "`Content-Disposition: attachment` from a sandbox origin, and canonicalize paths.",
    ),
    R.XXE_SURFACE: ClassText(
        "XML parser surface (XXE candidate)", "XML input accepted on `{method} {path}` ({name})", ("CWE-611",),
        "High to Critical when external entities are resolved (file read, SSRF); informational if DTDs are "
        "disabled.",
        "An XML parser that resolves DTDs or external entities can disclose local files or make internal "
        "requests.",
        ("Check whether the endpoint processes a DTD at all using a benign internal entity that expands to "
         "a harmless word.",
         "Only if the program allows it, test external entity resolution against an out-of-band host you "
         "control; never read sensitive local files beyond a harmless proof.",
         "For SVG / office uploads, check whether the server parses the file (thumbnails, conversion)."),
        "Disable DTDs and external entity resolution in every XML parser and prefer JSON where possible.",
    ),
    R.OAUTH_SURFACE: ClassText(
        "OAuth / SSO flow weakness", "OAuth / SSO weakness ({name}) on `{path}`", ("CWE-352", "CWE-601"),
        "Medium to High for login CSRF or token leakage; Critical when it leads to account takeover.",
        "Weak state binding, loose redirect_uri matching or front-channel tokens can let an attacker log a "
        "victim into the attacker's account or steal authorization codes / tokens.",
        ("Walk the login flow by hand with your own test accounts and record each redirect.",
         "Check whether the flow works without `state` (or with another session's state) and how strictly "
         "`redirect_uri` is matched, using only benign test URLs.",
         "Never use captured codes or tokens of other users."),
        "Require and verify `state`, use PKCE, match redirect_uri exactly, and avoid the implicit flow.",
    ),
    R.GRAPHQL_SURFACE: ClassText(
        "GraphQL exposure", "GraphQL exposure ({name}) on `{path}`", ("CWE-200", "CWE-285"),
        "Informational to Low for introspection alone; High to Critical for sensitive mutations without "
        "authentication.",
        "Schema disclosure maps the whole API, and resolvers without authorization expose data or actions.",
        ("Review the captured response and list the sensitive types / mutations it reveals.",
         "For each sensitive operation, check with each captured role whether the resolver enforces "
         "authorization (read-only operations first).", _NO_WRITE),
        "Disable introspection and field suggestions in production and enforce authorization in every "
        "resolver.",
    ),
    R.RENDERER_SINK: ClassText(
        "Renderer / fetcher sink (SSRF / SSTI candidate)", "Server-side renderer input on `{method} {path}` "
        "({name})", ("CWE-918", "CWE-1336"),
        "High to Critical when the renderer fetches internal URLs, reads local files or evaluates templates; "
        "Low if input is sandboxed.",
        "PDF / screenshot / preview / webhook components often fetch URLs or render HTML on the server.",
        ("Point the URL-valued parameter at an out-of-band endpoint you control and check for a callback.",
         "For HTML-valued parameters, check whether markup is rendered server-side using harmless markup "
         "only (for example bold text).",
         "Never request internal resources beyond proving reachability."),
        "Render in a sandbox without network access, allowlist fetch destinations and escape user input "
        "before templating.",
    ),
    R.JS_HIDDEN_ENDPOINT: ClassText(
        "Unlinked API endpoint found in JavaScript", "Unlinked API endpoint `{path}` referenced in client code",
        ("CWE-425",),
        "Depends entirely on what the endpoint does; none on its own.",
        "Endpoints the UI never calls for this role are often missing the authorization the visible ones have.",
        ("Request the path by hand with each captured role (template below), read-only methods first.",
         "Compare responses across roles and with no credentials; report only what the endpoint actually "
         "exposes.", _NO_WRITE),
        "Enforce authorization on every endpoint, remove dead routes, and do not ship admin routes to "
        "unprivileged clients.",
    ),
    R.JS_SECRET: ClassText(
        "Secret in client-side JavaScript", "{name} pattern in client-side script `{path}`", ("CWE-798",),
        "Critical to High when the key is live and privileged; informational for keys that are public by "
        "design (for example restricted map keys).",
        "Anyone can download the script and use the credential with the provider's API.",
        ("Open the script locally and identify the provider and key type.",
         "Check validity only with the provider's harmless identity / whoami call, if the program allows "
         "it; never use the key for anything else.",
         "Report the provider and permissions, never the key itself."),
        "Remove the secret from client code, rotate it, and move the call behind a server-side proxy.",
    ),
    R.JS_GRAPHQL_OPERATION: ClassText(
        "Unobserved GraphQL operation in JavaScript", "Unobserved GraphQL {name} named in client code",
        ("CWE-285",),
        "Depends on what the operation does; none on its own.",
        "Operations shipped in the bundle but never used by this role may lack resolver authorization.",
        ("Check with each captured role whether the operation is accepted (read-only operations first).",
         _NO_WRITE),
        "Enforce authorization in every resolver and strip unused operations from client bundles.",
    ),
    R.JS_FEATURE_FLAG: ClassText(
        "Client-side feature flag", "Client-side feature flag `{name}`", ("CWE-602",),
        "Informational unless the server fails to enforce what the flag hides.",
        "Flags that hide privileged features only in the client can expose unfinished or privileged "
        "functionality.",
        ("Identify what the flag unlocks in the UI and which API calls that feature makes.",
         "Check whether those calls are authorized server-side for an unflagged account.", _NO_WRITE),
        "Enforce feature access on the server, not only in the client.",
    ),
}
