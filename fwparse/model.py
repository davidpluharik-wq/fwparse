"""Data model for parsed nftables rulesets and flow specifications."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

TERMINAL_VERDICTS = ("accept", "drop", "reject")
VERDICT_KINDS = ("accept", "drop", "reject", "jump", "goto", "return", "continue")

# Symbolic priority names used by nft when printing base chains.
PRIORITY_NAMES = {
    "raw": -300,
    "mangle": -150,
    "dstnat": -100,
    "filter": 0,
    "security": 50,
    "srcnat": 100,
}

CT_STATES = ("invalid", "established", "related", "new", "untracked")
PROTOCOLS = ("tcp", "udp", "icmp")


class IpSet:
    """A set of IPv4 addresses/CIDRs stored as inclusive integer intervals."""

    def __init__(self, intervals: List[Tuple[int, int]], texts: List[str]):
        self.intervals = normalize(intervals)
        self.texts = list(texts)

    @classmethod
    def from_cidrs(cls, values: List[str]) -> "IpSet":
        intervals = []
        for value in values:
            base, prefix = parse_cidr(value)
            size = 1 << (32 - prefix)
            intervals.append((base, base + size - 1))
        return cls(intervals, values)

    def contains(self, address: int) -> bool:
        return any(lo <= address <= hi for lo, hi in self.intervals)

    def covered_by(self, other: "IpSet") -> bool:
        return all(
            any(o_lo <= lo and hi <= o_hi for o_lo, o_hi in other.intervals)
            for lo, hi in self.intervals
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, IpSet) and self.intervals == other.intervals

    def __repr__(self) -> str:
        return "IpSet({!r})".format(self.texts)


def parse_cidr(value: str) -> Tuple[int, int]:
    """Parse an IPv4 address or CIDR into (network integer, prefix length)."""
    if "/" in value:
        address, prefix_text = value.split("/", 1)
        try:
            prefix = int(prefix_text)
        except ValueError:
            raise ValueError("invalid prefix length in {!r}".format(value)) from None
        if not 0 <= prefix <= 32:
            raise ValueError("prefix length out of range in {!r}".format(value))
    else:
        address, prefix = value, 32
    parts = address.split(".")
    if len(parts) != 4:
        raise ValueError("invalid IPv4 address {!r}".format(value))
    number = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            raise ValueError("invalid IPv4 address {!r}".format(value))
        octet = int(part)
        if octet > 255:
            raise ValueError("invalid IPv4 address {!r}".format(value))
        number = (number << 8) | octet
    mask = 0 if prefix == 0 else ((1 << 32) - 1) ^ ((1 << (32 - prefix)) - 1)
    return number & mask, prefix


def format_cidr(base: int, prefix: int) -> str:
    octets = ".".join(str((base >> shift) & 0xFF) for shift in (24, 16, 8, 0))
    return "{}/{}".format(octets, prefix)


def normalize(intervals: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    ordered = sorted(intervals)
    merged: List[Tuple[int, int]] = []
    for lo, hi in ordered:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def complement(intervals: List[Tuple[int, int]], maximum: int) -> List[Tuple[int, int]]:
    """Return the inclusive intervals of [0, maximum] not covered by intervals."""
    out: List[Tuple[int, int]] = []
    cursor = 0
    for lo, hi in normalize(intervals):
        if lo > cursor:
            out.append((cursor, lo - 1))
        cursor = max(cursor, hi + 1)
    if cursor <= maximum:
        out.append((cursor, maximum))
    return out


class IntervalSet:
    """A set of bounded integers stored as inclusive intervals (ports, icmp types)."""

    def __init__(self, intervals: List[Tuple[int, int]], texts: Optional[List[str]] = None):
        self.intervals = normalize(intervals)
        self.texts = list(texts) if texts is not None else []

    def contains(self, number: int) -> bool:
        return any(lo <= number <= hi for lo, hi in self.intervals)

    def covered_by(self, other: "IntervalSet") -> bool:
        return all(
            any(o_lo <= lo and hi <= o_hi for o_lo, o_hi in other.intervals)
            for lo, hi in self.intervals
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, IntervalSet) and self.intervals == other.intervals

    def __repr__(self) -> str:
        return "IntervalSet({!r})".format(self.intervals)


@dataclass
class Match:
    kind: str
    negated: bool = False
    value: object = None
    text: str = ""


@dataclass
class Rule:
    index: int
    raw: str
    line: int
    matches: List[Match] = field(default_factory=list)
    verdict: str = "continue"
    target: Optional[str] = None
    detail: Optional[str] = None

    @property
    def has_unknown(self) -> bool:
        return any(match.kind == "unknown" for match in self.matches)


@dataclass
class Chain:
    name: str
    table_family: str
    table_name: str
    line: int
    type: Optional[str] = None
    hook: Optional[str] = None
    priority: int = 0
    policy: Optional[str] = None
    rules: List[Rule] = field(default_factory=list)

    @property
    def qualified_name(self) -> str:
        return "{} {} chain {}".format(self.table_family, self.table_name, self.name)


@dataclass
class Table:
    family: str
    name: str
    line: int
    chains: List[Chain] = field(default_factory=list)


@dataclass
class Ruleset:
    tables: List[Table] = field(default_factory=list)
    warnings: List[Dict[str, object]] = field(default_factory=list)

    def chains(self) -> List[Chain]:
        return [chain for table in self.tables for chain in table.chains]

    def find_chain(self, name: str) -> Optional[Chain]:
        for chain in self.chains():
            if chain.name == name:
                return chain
        return None


@dataclass
class Flow:
    proto: str
    src: str
    dst: str
    sport: Optional[int] = None
    dport: Optional[int] = None
    iif: Optional[str] = None
    oif: Optional[str] = None
    ct_state: Optional[str] = None
    icmp_type: Optional[int] = None
    hook: str = "input"

    def as_dict(self) -> Dict[str, object]:
        return {
            "proto": self.proto,
            "src": self.src,
            "dst": self.dst,
            "sport": self.sport,
            "dport": self.dport,
            "iif": self.iif,
            "oif": self.oif,
            "ct_state": self.ct_state,
            "icmp_type": self.icmp_type,
            "hook": self.hook,
        }
