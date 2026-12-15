"""Conservative shadow and duplicate rule detection."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from fwparse.explain import wildcard_match
from fwparse.model import (
    CT_STATES,
    PROTOCOLS,
    TERMINAL_VERDICTS,
    Chain,
    IntervalSet,
    IpSet,
    Match,
    Rule,
    Ruleset,
    complement,
)

MAX_IPV4 = 0xFFFFFFFF
MAX_PORT = 65535
MAX_ICMP = 255

Constraints = Dict[str, Match]


def rule_constraints(rule: Rule) -> Optional[Constraints]:
    """Return the rule's match dimensions, or None when reasoning is unsafe."""
    constraints: Constraints = {}
    for match in rule.matches:
        if match.kind == "unknown":
            return None
        if match.kind in constraints:
            return None
        constraints[match.kind] = match
    return constraints


def _allowed_intervals(match: Match, maximum: int) -> List[Tuple[int, int]]:
    intervals = match.value.intervals  # type: ignore[union-attr]
    if match.negated:
        return complement(intervals, maximum)
    return list(intervals)


def _intervals_subset(inner: List[Tuple[int, int]], outer: List[Tuple[int, int]]) -> bool:
    return all(any(o_lo <= lo and hi <= o_hi for o_lo, o_hi in outer) for lo, hi in inner)


def _set_subset(inner: frozenset, outer: frozenset) -> bool:
    return inner.issubset(outer)


def _pattern_covers(outer: str, inner: str) -> bool:
    if outer in ("*", ""):
        return True
    if "*" not in outer:
        return "*" not in inner and outer == inner
    if outer.count("*") != 1:
        return outer == inner
    outer_prefix, outer_suffix = outer.split("*", 1)
    if "*" not in inner:
        return wildcard_match(outer, inner)
    if inner.count("*") != 1:
        return False
    inner_prefix, inner_suffix = inner.split("*", 1)
    return inner_prefix.startswith(outer_prefix) and inner_suffix.endswith(outer_suffix)


def _single_covers(outer: Match, inner: Match) -> bool:
    kind = outer.kind
    if kind in ("saddr", "daddr"):
        return _intervals_subset(
            _allowed_intervals(inner, MAX_IPV4), _allowed_intervals(outer, MAX_IPV4)
        )
    if kind in ("sport", "dport"):
        return _intervals_subset(
            _allowed_intervals(inner, MAX_PORT), _allowed_intervals(outer, MAX_PORT)
        )
    if kind == "icmp_type":
        return _intervals_subset(
            _allowed_intervals(inner, MAX_ICMP), _allowed_intervals(outer, MAX_ICMP)
        )
    if kind == "l4proto":
        domain = frozenset(PROTOCOLS)
        outer_set = domain - {outer.value} if outer.negated else frozenset({outer.value})
        inner_set = domain - {inner.value} if inner.negated else frozenset({inner.value})
        return _set_subset(inner_set, outer_set)
    if kind == "ct_state":
        domain = frozenset(CT_STATES)
        outer_set = domain - outer.value if outer.negated else outer.value
        inner_set = domain - inner.value if inner.negated else inner.value
        return _set_subset(inner_set, outer_set)
    if kind in ("iifname", "oifname"):
        if outer.negated and inner.negated:
            return outer.value == inner.value
        if outer.negated or inner.negated:
            return not outer.negated and str(outer.value) in ("*", "")
        return _pattern_covers(str(outer.value), str(inner.value))
    return False


def constraints_cover(outer: Constraints, inner: Constraints) -> bool:
    """True when every flow matching ``inner`` also matches ``outer``."""
    for kind, outer_match in outer.items():
        inner_match = inner.get(kind)
        if inner_match is None:
            return False
        if not _single_covers(outer_match, inner_match):
            return False
    return True


def _value_signature(value: object) -> object:
    if isinstance(value, IpSet):
        return ("ip", tuple(value.intervals))
    if isinstance(value, IntervalSet):
        return ("interval", tuple(value.intervals))
    if isinstance(value, frozenset):
        return ("set", tuple(sorted(value)))
    return value


def rule_signature(rule: Rule) -> Optional[Tuple[object, ...]]:
    constraints = rule_constraints(rule)
    if constraints is None:
        return None
    matches = tuple(
        sorted(
            (kind, match.negated, _value_signature(match.value))
            for kind, match in constraints.items()
        )
    )
    return (matches, rule.verdict, rule.target, rule.detail)


def analyze_chain(chain: Chain, table_family: str, table_name: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen: List[Tuple[Rule, Optional[Constraints], Optional[Tuple[object, ...]]]] = []
    for rule in chain.rules:
        constraints = rule_constraints(rule)
        signature = rule_signature(rule)
        finding: Optional[Dict[str, Any]] = None
        if constraints is not None:
            for previous, previous_constraints, _ in seen:
                if previous.verdict not in TERMINAL_VERDICTS:
                    continue
                if previous_constraints is None:
                    continue
                if constraints_cover(previous_constraints, constraints):
                    finding = {
                        "code": "shadowed",
                        "table": [table_family, table_name],
                        "chain": chain.name,
                        "rule": rule.index,
                        "shadowed_by": previous.index,
                        "duplicate_of": None,
                        "text": rule.raw,
                        "message": "rule {} is shadowed by earlier rule {}".format(
                            rule.index, previous.index
                        ),
                    }
                    break
        if finding is None and signature is not None:
            for previous, _, previous_signature in seen:
                if previous_signature == signature:
                    finding = {
                        "code": "duplicate",
                        "table": [table_family, table_name],
                        "chain": chain.name,
                        "rule": rule.index,
                        "shadowed_by": None,
                        "duplicate_of": previous.index,
                        "text": rule.raw,
                        "message": "rule {} duplicates earlier rule {}".format(
                            rule.index, previous.index
                        ),
                    }
                    break
        if finding is not None:
            findings.append(finding)
        seen.append((rule, constraints, signature))
    return findings


def analyze_ruleset(ruleset: Ruleset) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for table in ruleset.tables:
        for chain in table.chains:
            findings.extend(analyze_chain(chain, table.family, table.name))
    shadowed = sum(1 for finding in findings if finding["code"] == "shadowed")
    duplicate = sum(1 for finding in findings if finding["code"] == "duplicate")
    return {
        "findings": findings,
        "summary": {"total": len(findings), "shadowed": shadowed, "duplicate": duplicate},
    }
