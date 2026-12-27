"""Scope enforcement - the security core of the platform.

Every target is evaluated here BEFORE a task is planned on the master AND
again before any command executes on the worker (defense in depth).
Semantics:

* **Default deny** - anything not explicitly in scope is out of scope.
* **Deny wins** - explicit out-of-scope entries override allow entries.
* Wildcard domains (``*.api.example.com``), plain domains (apex + subdomains),
  IPv4/IPv6 literals and CIDR ranges are supported.
* Cloud/metadata endpoints, loopback, RFC1918 private ranges, CGNAT,
  unspecified/multicast/reserved/documentation addresses, NAT64/6to4/Teredo/
  IPv4-mapped IPv6 equivalents, and link-local addresses are hard-blocked
  even if someone puts them in scope.
* Pre-execution DNS resolution (``verify_dns_in_scope``) fails closed on
  DNS rebinding to hard-blocked or explicitly denied IPs.
* Targets are strictly sanitized; tool arguments are always passed as argv
  lists, never through a shell.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable

# Characters allowed in a normalized runtime target string (no '*' wildcards
# and no stray '['/']' brackets; IPv6 brackets are stripped during URL parsing).
_SAFE_TARGET_RE = re.compile(r"^[a-z0-9.:\-]{1,253}$")

# Hard-blocked ranges regardless of configuration.
HARD_BLOCKED_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),           # RFC1122 "this host" / unspecified
    ipaddress.ip_network("10.0.0.0/8"),          # RFC1918 private
    ipaddress.ip_network("100.64.0.0/10"),       # RFC6598 CGNAT
    ipaddress.ip_network("127.0.0.0/8"),         # loopback
    ipaddress.ip_network("169.254.0.0/16"),      # link-local incl. cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),       # RFC1918 private
    ipaddress.ip_network("192.0.0.0/24"),        # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),        # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),      # RFC1918 private
    ipaddress.ip_network("198.18.0.0/15"),       # benchmarking
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),         # IPv4 multicast
    ipaddress.ip_network("240.0.0.0/4"),         # reserved / broadcast
    ipaddress.ip_network("255.255.255.255/32"),  # limited broadcast
    ipaddress.ip_network("::/128"),              # IPv6 unspecified
    ipaddress.ip_network("::1/128"),             # IPv6 loopback
    ipaddress.ip_network("::/96"),               # deprecated IPv4-compatible IPv6
    ipaddress.ip_network("64:ff9b::/96"),        # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),      # NAT64 local-use prefix
    ipaddress.ip_network("100::/64"),            # discard-only prefix
    ipaddress.ip_network("2001:db8::/32"),       # documentation
    ipaddress.ip_network("2002::/16"),           # 6to4
    ipaddress.ip_network("fc00::/7"),            # IPv6 ULA private
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),            # IPv6 multicast
]
HARD_BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "169.254.170.2",
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
}

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class InvalidTarget(ValueError):
    """Raised when a target fails structural sanitization."""


class OutOfScopeError(PermissionError):
    """Raised when a target is not covered by an allow entry (or hits a deny)."""


def _validate_domain(domain: str) -> None:
    labels = domain.split(".")
    if len(domain) > 253 or any(not lbl or len(lbl) > 63 for lbl in labels):
        raise InvalidTarget(f"invalid domain pattern: {domain}")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        raise InvalidTarget(f"invalid characters in domain pattern: {domain}")


def _is_hard_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if addr (or any embedded IPv4 address) is non-global or hard-blocked."""
    if not addr.is_global:
        return True
    if any(addr in net for net in HARD_BLOCKED_NETS):
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        embedded: list[ipaddress.IPv4Address] = []
        if addr.ipv4_mapped is not None:
            embedded.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            embedded.append(addr.sixtofour)
        if addr.teredo is not None:
            embedded.extend(addr.teredo)
        for v4 in embedded:
            if not v4.is_global or any(v4 in net for net in HARD_BLOCKED_NETS):
                return True
    return False


def _is_noncanonical_ipv4(value: str) -> bool:
    """Detect octal/hex/decimal/shorthand IPv4 literals (e.g. 0177.0.0.1, 2130706433, 127.1)."""
    if _looks_like_ipv6(value):
        return False
    try:
        ipaddress.IPv4Address(value)
        return False  # canonical dotted-quad IPv4
    except ValueError:
        pass
    try:
        socket.inet_aton(value)
        return True   # accepted by libc inet_aton but NOT canonical IPv4!
    except OSError:
        return False


@dataclass(frozen=True)
class ScopeEntry:
    pattern: str      # normalized pattern (lowercase)
    kind: str         # 'domain' | 'cidr' | 'wildcard'
    is_allowed: bool

    @staticmethod
    def parse(pattern: str, is_allowed: bool) -> "ScopeEntry":
        raw = pattern.strip().lower().rstrip(".")
        if raw.startswith("*."):
            _validate_domain(raw[2:])
            return ScopeEntry(raw, "wildcard", is_allowed)
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            pass
        else:
            return ScopeEntry(str(net), "cidr", is_allowed)
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            pass
        else:
            addr = ipaddress.ip_address(raw)  # bare IP -> /32 or /128
            return ScopeEntry(
                str(ipaddress.ip_network(f"{raw}/{addr.max_prefixlen}", strict=False)),
                "cidr",
                is_allowed,
            )
        _validate_domain(raw)
        return ScopeEntry(raw, "domain", is_allowed)


@lru_cache(maxsize=8192)
def normalize_target(raw: str) -> str:
    """Sanitize + normalize a user-supplied target.

    Uses RFC 3986 URL splitting to strip scheme/userinfo/port/path/query/
    fragment and IPv6 brackets (`[::1]:8080` -> `::1`), applies IDNA encoding,
    and rejects leading hyphens, wildcards, and non-canonical IPv4 literals.
    """
    if not isinstance(raw, str):
        raise InvalidTarget("target must be a string")
    stripped = raw.strip().lower()
    if not stripped:
        raise InvalidTarget(f"empty target: {raw!r}")
    if stripped.startswith("-"):
        raise InvalidTarget(f"target cannot start with '-': {raw!r}")
    if "*" in stripped:
        raise InvalidTarget(f"wildcards are not valid runtime targets: {raw!r}")

    # Parse bare IPv6 literals directly before urlsplit (urlsplit needs brackets for bare IPv6)
    if _looks_like_ipv6(stripped) and "://" not in stripped and not stripped.startswith("["):
        value = stripped
    else:
        candidate = stripped if "://" in stripped else f"//{stripped}"
        try:
            parsed = urllib.parse.urlsplit(candidate)
        except ValueError as exc:
            raise InvalidTarget(f"malformed target URL: {raw!r}") from exc
        if parsed.hostname is None:
            raise InvalidTarget(f"could not extract hostname from target: {raw!r}")
        value = parsed.hostname.lower()

    value = value.rstrip(".")
    if not value:
        raise InvalidTarget(f"empty target: {raw!r}")
    if value.startswith("-"):
        raise InvalidTarget(f"target cannot start with '-': {raw!r}")
    if "*" in value:
        raise InvalidTarget(f"wildcards are not valid runtime targets: {raw!r}")

    # IDNA-encode BEFORE charset validation so Unicode homographs are folded
    # into their punycode form instead of being rejected outright.
    if not value.isascii() and not _looks_like_ipv6(value):
        try:
            value = value.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise InvalidTarget(f"target failed IDNA encoding: {raw!r}") from exc
    if not _SAFE_TARGET_RE.match(value):
        raise InvalidTarget(f"target contains forbidden characters: {raw!r}")
    if _is_noncanonical_ipv4(value):
        raise InvalidTarget(f"non-canonical IPv4 literal rejected: {raw!r}")
    return value


def _looks_like_ipv6(value: str) -> bool:
    return value.count(":") >= 2


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    matched_pattern: str | None = field(default=None)


def evaluate(target_raw: str, entries: list[ScopeEntry]) -> ScopeDecision:
    """Evaluate one target against the policy. Deny wins; default deny."""
    target = normalize_target(target_raw)

    # Hard blocks first (loopback / private / metadata), independent of configuration.
    if target in HARD_BLOCKED_HOSTS or target.endswith(".localhost"):
        return ScopeDecision(False, "hard-blocked endpoint")
    if _looks_like_ip(target):
        addr = ipaddress.ip_address(target)
        if _is_hard_blocked_ip(addr):
            return ScopeDecision(False, "hard-blocked network (non-global/private/loopback/metadata)")

    denies = [e for e in entries if not e.is_allowed]
    allows = [e for e in entries if e.is_allowed]

    for entry in denies:
        if _matches(entry, target):
            return ScopeDecision(
                False, f"explicitly out of scope (deny: {entry.pattern})", entry.pattern
            )
    for entry in allows:
        if _matches(entry, target):
            return ScopeDecision(True, f"in scope ({entry.pattern})", entry.pattern)

    return ScopeDecision(False, "not covered by any in-scope entry (default deny)")


def _matches(entry: ScopeEntry, target: str) -> bool:
    if entry.kind == "cidr":
        try:
            addr = ipaddress.ip_address(target)
            net = ipaddress.ip_network(entry.pattern)
            if addr in net:
                return True
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                return addr.ipv4_mapped in net
            return False
        except ValueError:
            return False
    if entry.kind == "wildcard":
        suffix = entry.pattern[1:]  # '*.api.x.com' -> '.api.x.com'
        return target.endswith(suffix)
    # plain domain: apex itself or any subdomain
    return target == entry.pattern or target.endswith("." + entry.pattern)


def assert_in_scope(target_raw: str, entries: list[ScopeEntry]) -> ScopeDecision:
    """Evaluate and raise OutOfScopeError unless explicitly authorized."""
    decision = evaluate(target_raw, entries)
    if not decision.allowed:
        raise OutOfScopeError(f"{target_raw}: {decision.reason}")
    return decision


def _default_dns_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos if info and info[4]})


def verify_dns_in_scope(
    target_raw: str,
    entries: list[ScopeEntry],
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> list[str]:
    """Resolve a target's DNS right before execution and fail closed on rebinding.

    Verifies that every resolved IP:
      1. Is global and NOT in HARD_BLOCKED_NETS (including NAT64/6to4/Teredo/IPv4-mapped).
      2. Does NOT match any explicit deny CIDR entry in ``entries``.
    Raises OutOfScopeError if DNS resolution fails, returns no IPs, or yields
    any blocked/denied address.
    """
    assert_in_scope(target_raw, entries)
    target = normalize_target(target_raw)
    if _looks_like_ip(target):
        return [target]

    resolve_fn = resolver or _default_dns_resolver
    try:
        raw_ips = list(resolve_fn(target))
    except OSError as exc:
        raise OutOfScopeError(f"{target}: DNS resolution failed (fail closed): {exc}") from exc

    if not raw_ips:
        raise OutOfScopeError(f"{target}: DNS resolved to zero addresses (fail closed)")

    deny_cidrs = [e for e in entries if not e.is_allowed and e.kind == "cidr"]
    verified: list[str] = []
    for ip_str in sorted(set(raw_ips)):
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise OutOfScopeError(
                f"{target}: resolver returned invalid IP {ip_str!r} (fail closed)"
            ) from exc
        if _is_hard_blocked_ip(addr):
            raise OutOfScopeError(
                f"{target}: DNS resolved to hard-blocked IP {addr} (SSRF/rebinding blocked)"
            )
        for deny in deny_cidrs:
            if _matches(deny, str(addr)):
                raise OutOfScopeError(
                    f"{target}: DNS resolved to explicitly denied IP {addr} (deny: {deny.pattern})"
                )
        verified.append(str(addr))
    return verified


def load_entries(rows: list[tuple[str, bool]]) -> list[ScopeEntry]:
    """Build ScopeEntry objects from (pattern, is_allowed) DB rows.

    Malformed patterns are skipped but logged - a broken pattern must never
    widen the scope.
    """
    import logging

    entries: list[ScopeEntry] = []
    for pattern, allowed in rows:
        try:
            entries.append(ScopeEntry.parse(pattern, bool(allowed)))
        except InvalidTarget:
            logging.getLogger(__name__).warning(
                "skipping malformed scope pattern", extra={"pattern": str(pattern)}
            )
    return entries
