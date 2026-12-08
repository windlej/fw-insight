"""Traffic-match model used by rule-relationship checks (shadowing, redundancy).

Each SecurityPolicy is compiled once into a ``RuleMatch``: the set of traffic it
matches, expressed as merged integer ranges (addresses, ports) plus exact-match
token sets for things that cannot be reasoned about numerically (FQDNs,
unresolved object names, named ports). Containment between two compiled rules
is then cheap integer arithmetic instead of repeated string parsing.

Semantics:
- "any" matches everything. A concrete value never contains "any".
- An empty zone/user/application list means "any".
- Unknown tokens (FQDN, unresolved names) only contain themselves. This keeps
  the analysis conservative: we never claim coverage we cannot prove.
"""

from __future__ import annotations

import bisect
import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache

from core.models import SecurityPolicy, ServiceRef

_V6_OFFSET = 1 << 128  # IPv6 addresses live above the IPv4 space in one int line
_ALL_V4 = (0, (1 << 32) - 1)
_ALL_V6 = (_V6_OFFSET, _V6_OFFSET + (1 << 128) - 1)
_ALL_PORTS = ((0, 65535),)
_ANY_WORDS = frozenset({"any", "all", "any4", "any6", "*"})
_PORTLESS_ANY = frozenset({"", "any", "*", "all"})


@dataclass(frozen=True, slots=True)
class RangeSet:
    """A set of integers as sorted, merged, non-adjacent closed ranges, plus opaque tokens."""

    ranges: tuple[tuple[int, int], ...] = ()
    tokens: frozenset[str] = frozenset()
    is_any: bool = False
    _starts: tuple[int, ...] = field(default=(), compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_starts", tuple(r[0] for r in self.ranges))

    def contains(self, other: RangeSet) -> bool:
        if self.is_any or self is other:
            return True
        if other.is_any:
            return False
        if other.tokens and not other.tokens <= self.tokens:
            return False
        starts = self._starts
        for lo, hi in other.ranges:
            i = bisect.bisect_right(starts, lo) - 1
            if i < 0 or self.ranges[i][1] < hi:
                return False
        return True

    @property
    def hull(self) -> tuple[int, int]:
        """Smallest single range covering every range (used as a cheap prefilter)."""
        if self.is_any:
            return (-1, 1 << 130)
        if not self.ranges:
            return (1 << 130, -1)  # empty hull: contains nothing, contained by anything
        return (self.ranges[0][0], self.ranges[-1][1])


ANY = RangeSet(is_any=True)


def _merge(ranges: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    if not ranges:
        return ()
    ranges.sort()
    out = [ranges[0]]
    for lo, hi in ranges[1:]:
        plo, phi = out[-1]
        if lo <= phi + 1:
            if hi > phi:
                out[-1] = (plo, hi)
        else:
            out.append((lo, hi))
    return tuple(out)


@lru_cache(maxsize=65536)
def _address_range(addr: str) -> tuple[int, int] | None:
    """Parse one address string to an int range, or None if it is not numeric."""
    a = addr.strip()
    try:
        if "-" in a and "/" not in a:
            first, last = (p.strip() for p in a.split("-", 1))
            lo_ip, hi_ip = ipaddress.ip_address(first), ipaddress.ip_address(last)
            if lo_ip.version != hi_ip.version:
                return None
            off = _V6_OFFSET if lo_ip.version == 6 else 0
            lo, hi = int(lo_ip) + off, int(hi_ip) + off
            return (lo, hi) if lo <= hi else (hi, lo)
        if " " in a:  # "10.0.0.0 255.255.255.0"
            ip, mask = a.split(None, 1)
            a = f"{ip}/{mask}"
        net = ipaddress.ip_network(a, strict=False)
    except ValueError:
        return None
    off = _V6_OFFSET if net.version == 6 else 0
    return (int(net.network_address) + off, int(net.broadcast_address) + off)


@lru_cache(maxsize=16384)
def compile_addresses(addresses: tuple[str, ...]) -> RangeSet:
    if not addresses or any(a.strip().lower() in _ANY_WORDS for a in addresses):
        return ANY
    ranges: list[tuple[int, int]] = []
    tokens: set[str] = set()
    for a in addresses:
        r = _address_range(a)
        if r is None:
            tokens.add(a.strip().lower())
        else:
            ranges.append(r)
    merged = _merge(ranges)
    if _ALL_V4 in merged and _ALL_V6 in merged and not tokens:
        return ANY
    return RangeSet(merged, frozenset(tokens))


# Well-known port names as written by Cisco ASA (and generally IANA).
_PORT_NAMES = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "tftp": 69,
    "www": 80,
    "http": 80,
    "kerberos": 88,
    "pop3": 110,
    "sunrpc": 111,
    "nntp": 119,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ssn": 139,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "ldap": 389,
    "https": 443,
    "isakmp": 500,
    "syslog": 514,
    "rsh": 514,
    "lpd": 515,
    "ldaps": 636,
    "imap4s": 993,
    "pop3s": 995,
    "radius": 1645,
    "radius-acct": 1646,
    "sqlnet": 1521,
    "h323": 1720,
    "pptp": 1723,
    "nfs": 2049,
    "ctiqbe": 2748,
    "sip": 5060,
    "aol": 5190,
    "citrix-ica": 1494,
}


def _port_number(token: str) -> int:
    return _PORT_NAMES[token] if token in _PORT_NAMES else int(token)


def _port_ranges(port: str) -> list[tuple[int, int]] | None:
    """Parse one port spec. Returns None for specs we can't evaluate numerically."""
    p = port.strip().lower()
    if p in _PORTLESS_ANY:
        return [(0, 65535)]
    try:
        if p.startswith("lt_"):
            return [(0, _port_number(p[3:]) - 1)]
        if p.startswith("gt_"):
            return [(_port_number(p[3:]) + 1, 65535)]
        if p.startswith("neq_"):
            n = _port_number(p[4:])
            return [r for r in ((0, n - 1), (n + 1, 65535)) if r[0] <= r[1]]
        # FortiGate "dst[:src]" and plain ranges "1000-2000" / "1000 2000"
        if p not in _PORT_NAMES:
            p = p.split(":", 1)[0]
        for sep in ("-", " "):
            if sep in p and p not in _PORT_NAMES:
                lo, hi = (_port_number(x.strip()) for x in p.split(sep, 1))
                return [(min(lo, hi), max(lo, hi))]
        n = _port_number(p)
        return [(n, n)]
    except (ValueError, KeyError):
        return None


_PROTO_ALIASES = {"tcp-udp": ("tcp", "udp"), "tcp_udp": ("tcp", "udp"), "ip": ("any",)}
_PORTED = frozenset({"tcp", "udp", "sctp"})


@dataclass(frozen=True, slots=True)
class ServiceSet:
    """Protocol -> ports matched. ``is_any`` means every protocol and port."""

    by_proto: tuple[tuple[str, RangeSet], ...] = ()
    is_any: bool = False
    _map: dict[str, RangeSet] = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_map", dict(self.by_proto))

    def __hash__(self) -> int:
        return hash((self.by_proto, self.is_any))

    def contains(self, other: ServiceSet) -> bool:
        if self.is_any or self is other:
            return True
        if other.is_any:
            return False
        mine = self._map
        for proto, ports in other.by_proto:
            have = mine.get(proto)
            if have is None or not have.contains(ports):
                return False
        return True


ANY_SERVICE = ServiceSet(is_any=True)


def compile_services(services: list[ServiceRef]) -> ServiceSet:
    if not services:
        return ANY_SERVICE
    per_proto: dict[str, list[tuple[int, int]]] = {}
    tokens: dict[str, set[str]] = {}
    for svc in services:
        protos = _PROTO_ALIASES.get(svc.protocol.lower(), (svc.protocol.lower(),))
        ports = [p for p in svc.ports if p is not None]
        for proto in protos:
            if proto == "any":
                if not ports or all(p.strip().lower() in _PORTLESS_ANY for p in ports):
                    return ANY_SERVICE
                # protocol unknown but a named service was given: opaque token
                tokens.setdefault("?", set()).update(p.strip().lower() for p in ports)
                continue
            bucket = per_proto.setdefault(proto, [])
            if proto not in _PORTED or not ports:
                bucket.extend(_ALL_PORTS)
                continue
            for p in ports:
                r = _port_ranges(p)
                if r is None:
                    tokens.setdefault(proto, set()).add(p.strip().lower())
                else:
                    bucket.extend(r)
    keys = set(per_proto) | set(tokens)
    return ServiceSet(
        tuple(
            sorted(
                (k, RangeSet(_merge(per_proto.get(k, [])), frozenset(tokens.get(k, ()))))
                for k in keys
            )
        )
    )


@dataclass(frozen=True, slots=True)
class NameSet:
    """A set of names where empty / containing "any" means everything."""

    names: frozenset[str] = frozenset()

    @property
    def is_any(self) -> bool:
        return not self.names

    def contains(self, other: NameSet) -> bool:
        return self.is_any or (not other.is_any and other.names <= self.names)


def _names(values: list[str] | None) -> NameSet:
    if not values:
        return NameSet()
    lowered = frozenset(v.strip().lower() for v in values if v and v.strip())
    if lowered & _ANY_WORDS:
        return NameSet()
    return NameSet(lowered)


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """Everything that determines which traffic a rule matches."""

    src: RangeSet
    dst: RangeSet
    src_zones: NameSet
    dst_zones: NameSet
    users: NameSet
    apps: NameSet
    services: ServiceSet
    schedule: str | None

    def contains(self, other: RuleMatch) -> bool:
        """True if every packet ``other`` matches is also matched by ``self``."""
        if self.schedule is not None and self.schedule != other.schedule:
            # a time-limited rule can't cover a rule that is active at other times
            return False
        return (
            self.src_zones.contains(other.src_zones)
            and self.dst_zones.contains(other.dst_zones)
            and self.src.contains(other.src)
            and self.dst.contains(other.dst)
            and self.services.contains(other.services)
            and self.apps.contains(other.apps)
            and self.users.contains(other.users)
        )


def compile_rule(policy: SecurityPolicy) -> RuleMatch:
    schedule = policy.schedule
    if schedule is not None and schedule.strip().lower() in ("", "always", "none"):
        schedule = None
    return RuleMatch(
        src=compile_addresses(tuple(policy.source.addresses)),
        dst=compile_addresses(tuple(policy.destination.addresses)),
        src_zones=_names(policy.source.zones),
        dst_zones=_names(policy.destination.zones),
        users=_names(policy.source.users),
        apps=_names(policy.applications),
        services=compile_services(policy.services),
        schedule=schedule,
    )


def rulebases(policies: list[SecurityPolicy]) -> dict[str | None, list[SecurityPolicy]]:
    """Group policies by rulebase, each group sorted by evaluation order."""
    groups: dict[str | None, list[SecurityPolicy]] = {}
    for p in policies:
        groups.setdefault(p.rulebase, []).append(p)
    for g in groups.values():
        g.sort(key=lambda p: p.position)
    return groups
