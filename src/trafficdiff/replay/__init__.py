"""Controlled replay (v0.4), kept apart from the passive analysis core.

Layers (each module only depends on the ones above it):

1. `reader`    - capture reader: HAR / Burp XML into RAM, scope + noise filtered, deduplicated
2. `hostguard` - host normalization, `replay.allowed_hosts`, DNS resolution once, IP policy, pinning
   `scrub`     - outbound secret scrubbing, auth swap, fail-closed pre-send gate
3. `transport` - pinned-IP HTTP(S) transport: TLS verify on, SNI/Host = original host,
                 mandatory timeout, request/response byte limits, no proxies, no retries
4. `runner`    - dry-run plan or active run: method gate, caps, rate, redirects, stop conditions
   `outcome`   - neutral response observations and baseline comparison (never verdicts)
5. `persist`   - Phase A redaction (fail closed) and secret-free SQLite persistence

Nothing here is imported by the passive commands; `cli.replay` wires it together.
"""
