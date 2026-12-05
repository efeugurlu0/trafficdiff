"""Replay host and destination policy: what may be contacted, and at which IP.

- Hostnames are normalized (case-folded, IDNA/punycode, one trailing dot stripped).
  Userinfo (`user@host`), backslashes, percent-escapes, whitespace, control
  characters and non-canonical numeric hosts (`127.1`, `0x7f000001`, `2130706433`)
  are refused.
- A host must equal an entry of `replay.allowed_hosts`, or sit under an explicit
  `*.base` entry (subdomains only, never the apex). `example.com.attacker.com`
  never matches `example.com`.
- Resolution happens once (`resolve_destination`). Every returned address must
  be public (or inside a designated lab network); the first one is pinned and
  the transport connects to exactly that IP. No second lookup is ever made, so
  DNS rebinding between validation and connection cannot redirect the socket.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Sequence[str]]

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_BAD_HOST_CHARS = re.compile(r"[\s\\%@/?#\x00-\x1f\x7f]")
_NUMERICISH = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")
DEFAULT_PORTS = {"https": 443, "http": 80}

# Always-blocked ranges (on top of `ipaddress.is_global`), listed for clarity and defence in depth.
BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(n) for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
        "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
    )
)
# Never allowed, even inside a designated lab network.
NEVER_ALLOWED: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(n) for n in ("0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "::/128", "ff00::/8")
)


class DestinationRejected(Exception):
    """A host, URL or resolved address fails the replay policy. `code` is fixed text (no values)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class Target:
    """A validated replay URL, split into the parts the transport needs."""

    scheme: str
    host: str          # normalized ASCII hostname or canonical IP literal (no brackets)
    port: int
    path: str          # raw path, percent-encoding preserved, starts with "/"
    query: str         # raw query string (no "?")

    @property
    def origin(self) -> tuple[str, str, int]:
        return self.scheme, self.host, self.port

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if DEFAULT_PORTS.get(self.scheme) == self.port else f"{host}:{self.port}"

    @property
    def target(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")

    def url(self, query: str | None = None) -> str:
        q = self.query if query is None else query
        return f"{self.scheme}://{self.netloc}{self.path}" + (f"?{q}" if q else "")


def _ip_literal(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def normalize_hostname(raw: str) -> str:
    """Normalized ASCII hostname or canonical IP literal; raises `DestinationRejected`."""
    if not raw or _BAD_HOST_CHARS.search(raw):
        raise DestinationRejected("host_malformed")
    host = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    ip = _ip_literal(host)
    if ip is not None:
        if ip.version == 6 and getattr(ip, "scope_id", None):
            raise DestinationRejected("host_malformed")
        return str(ip)
    if raw.startswith("["):
        raise DestinationRejected("host_malformed")
    if host.endswith("."):
        host = host[:-1]
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise DestinationRejected("host_idna_invalid") from None
    if len(ascii_host) > 253:
        raise DestinationRejected("host_malformed")
    labels = ascii_host.split(".")
    if not all(_LABEL_RE.match(label) for label in labels):
        raise DestinationRejected("host_malformed")
    if _NUMERICISH.match(labels[-1]):
        raise DestinationRejected("host_numeric_noncanonical")  # 127.1, 0x7f000001, 2130706433
    return ascii_host


def host_allowed(host: str, allowed: Iterable[str]) -> bool:
    """Exact entry, or under an explicit `*.base` entry (one or more extra labels; never the apex)."""
    for entry in allowed:
        if entry.startswith("*."):
            base = entry[2:]
            if host.endswith("." + base) and len(host) > len(base) + 1 and _ip_literal(host) is None:
                return True
        elif host == entry:
            return True
    return False


def parse_target(url: str, allowed_hosts: Sequence[str], allowed_ports: Sequence[int],
                 allow_http: bool) -> Target:
    """Validate a replay URL without any DNS lookup. Raises `DestinationRejected` with a fixed code."""
    if any(c in url for c in "\r\n\x00\t ") or "\\" in url:
        raise DestinationRejected("url_malformed")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise DestinationRejected("url_malformed") from None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise DestinationRejected("scheme_not_allowed")
    if scheme == "http" and not allow_http:
        raise DestinationRejected("plain_http_not_allowed")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise DestinationRejected("userinfo_in_url")
    raw_host = parts.netloc.rsplit(":", 1)[0] if port is not None else parts.netloc
    host = normalize_hostname(raw_host)
    if not host_allowed(host, allowed_hosts):
        raise DestinationRejected("host_not_allowed")
    effective = port if port is not None else DEFAULT_PORTS[scheme]
    if effective not in allowed_ports:
        raise DestinationRejected("port_not_allowed")
    path = parts.path or "/"
    if not path.startswith("/") or not _safe_ascii(path) or not _safe_ascii(parts.query):
        raise DestinationRejected("url_malformed")
    return Target(scheme, host, effective, path, parts.query)


def _safe_ascii(text: str) -> bool:
    return all(0x21 <= ord(c) < 0x7f for c in text)


def _embedded_v4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    if ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("64:ff9b:1::/48"):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def ip_permitted(ip: IPAddress, lab_networks: Sequence[str] = ()) -> bool:
    """Public unicast, or inside an explicitly designated lab network (never multicast/unspecified)."""
    if any(ip.version == n.version and ip in n for n in NEVER_ALLOWED):
        return False
    for cidr in lab_networks:
        net = ipaddress.ip_network(cidr)
        if ip.version == net.version and ip in net:
            return True
    if isinstance(ip, ipaddress.IPv6Address):
        inner = _embedded_v4(ip)
        if inner is not None and not ip_permitted(inner, ()):
            return False
    if any(ip.version == n.version and ip in n for n in BLOCKED_NETWORKS):
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_link_local


def system_resolver(host: str, port: int) -> list[str]:
    """One getaddrinfo call (TCP); returns address strings in resolver order."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    return [str(info[4][0]) for info in infos]


def resolve_destination(target: Target, resolver: Resolver, lab_networks: Sequence[str] = ()) -> str:
    """Resolve once and pin. Every returned address must be permitted, else the host is rejected."""
    literal = _ip_literal(target.host)
    if literal is not None:
        addresses: list[IPAddress] = [literal]
    else:
        try:
            raw = list(resolver(target.host, target.port))
        except (OSError, UnicodeError, ValueError):
            raise DestinationRejected("dns_resolution_failed") from None
        addresses = []
        for value in raw:
            ip = _ip_literal(str(value).split("%", 1)[0])
            if ip is None:
                raise DestinationRejected("dns_answer_malformed")
            addresses.append(ip)
    if not addresses:
        raise DestinationRejected("dns_resolution_failed")
    if not all(ip_permitted(ip, lab_networks) for ip in addresses):
        raise DestinationRejected("destination_ip_not_permitted")
    return str(addresses[0])
