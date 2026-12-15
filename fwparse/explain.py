"""Walk filter chains for a concrete flow and produce a verdict with a trace."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from fwparse.model import Chain, Flow, Match, Rule, Ruleset


def wildcard_match(pattern: str, text: str) -> bool:
    """Match interface names where ``*`` matches any sequence of characters."""
    if pattern in ("", "*"):
        return True
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == text
    if not text.startswith(parts[0]):
        return False
    position = len(parts[0])
    for part in parts[1:-1]:
        found = text.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    suffix = parts[-1]
    if len(text) - len(suffix) < position:
        return False
    return text.endswith(suffix)


def parse_flow_ip(text: str) -> Tuple[str, int]:
    """Validate a plain IPv4 address and return (text, integer)."""
    from fwparse.model import parse_cidr

    base, prefix = parse_cidr(text)
    if prefix != 32 or "/" in text:
        raise ValueError("expected a plain IPv4 address, got {!r}".format(text))
    return text, base


def match_holds(match: Match, flow: Flow) -> bool:
    """Return True when a single match condition holds for the flow."""
    kind = match.kind
    if kind == "unknown":
        return False
    if kind in ("saddr", "daddr"):
        _, src = parse_flow_ip(flow.src)
        _, dst = parse_flow_ip(flow.dst)
        address = src if kind == "saddr" else dst
        result = match.value.contains(address)  # type: ignore[union-attr]
        return not result if match.negated else result
    if kind == "l4proto":
        if flow.proto == "any":
            return False
        result = flow.proto == match.value
        return not result if match.negated else result
    if kind in ("sport", "dport"):
        port = flow.sport if kind == "sport" else flow.dport
        if port is None:
            return False
        result = match.value.contains(port)  # type: ignore[union-attr]
        return not result if match.negated else result
    if kind in ("iifname", "oifname"):
        interface = flow.iif if kind == "iifname" else flow.oif
        if interface is None:
            return False
        result = wildcard_match(str(match.value), interface)
        return not result if match.negated else result
    if kind == "ct_state":
        if flow.ct_state is None:
            return False
        result = flow.ct_state in match.value  # type: ignore[operator]
        return not result if match.negated else result
    if kind == "icmp_type":
        if flow.icmp_type is None:
            return False
        result = match.value.contains(flow.icmp_type)  # type: ignore[union-attr]
        return not result if match.negated else result
    return True


def rule_matches(rule: Rule, flow: Flow) -> bool:
    return all(match_holds(match, flow) for match in rule.matches)


def explain(ruleset: Ruleset, flow: Flow, hook: str = "input") -> Dict[str, Any]:
    warnings: List[Dict[str, Any]] = [dict(entry) for entry in ruleset.warnings]
    base_chains: List[Tuple[int, Chain]] = []
    for table in ruleset.tables:
        for chain in table.chains:
            if chain.type == "filter" and chain.hook == hook:
                base_chains.append((len(base_chains), chain))
    base_chains.sort(key=lambda pair: (pair[1].priority, pair[0]))

    trace: List[Dict[str, Any]] = []
    decided_by: Optional[Dict[str, Any]] = None
    verdict = "accept"

    if not base_chains:
        warnings.append(
            {
                "line": 0,
                "code": "no-filter-chain",
                "message": "no filter chain is attached to hook {!r}; the packet is accepted".format(
                    hook
                ),
            }
        )
        decided_by = {
            "kind": "implicit-policy",
            "action": "accept",
            "chain": None,
            "rule": None,
            "text": None,
        }
    else:
        for _, chain in base_chains:
            outcome = _evaluate_chain(ruleset, chain, flow, trace, warnings, set(), 0)
            if outcome is None:
                continue
            action, decided = outcome
            if action == "accept":
                decided_by = decided
                continue
            verdict = action
            decided_by = decided
            break

    return {
        "flow": flow.as_dict(),
        "hook": hook,
        "verdict": verdict,
        "decided_by": decided_by,
        "trace": trace,
        "warnings": warnings,
    }


def _decided(kind: str, chain: Chain, action: str, rule: Optional[Rule] = None) -> Dict[str, Any]:
    return {
        "kind": kind,
        "action": action,
        "table": [chain.table_family, chain.table_name],
        "chain": chain.name,
        "rule": rule.index if rule is not None else None,
        "text": rule.raw if rule is not None else None,
    }


def _evaluate_chain(
    ruleset: Ruleset,
    chain: Chain,
    flow: Flow,
    trace: List[Dict[str, Any]],
    warnings: List[Dict[str, Any]],
    visited: Set[str],
    depth: int,
) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Evaluate one chain; return (verdict, decided_by) or None for a plain return."""
    if chain.name in visited:
        warnings.append(
            {
                "line": chain.line,
                "code": "jump-loop",
                "message": "chain {!r} is already being evaluated; stopping the loop".format(
                    chain.name
                ),
            }
        )
        return None
    visited = visited | {chain.name}
    base = chain.type == "filter" and bool(chain.hook)

    for rule in chain.rules:
        entry: Dict[str, Any] = {
            "depth": depth,
            "table": [chain.table_family, chain.table_name],
            "chain": chain.name,
            "rule": rule.index,
            "text": rule.raw,
            "result": None,
            "effect": None,
        }
        if rule.has_unknown:
            entry["result"] = "unknown"
            trace.append(entry)
            continue
        if not rule_matches(rule, flow):
            entry["result"] = "no match"
            trace.append(entry)
            continue
        entry["result"] = "match"
        if rule.verdict in ("accept", "drop", "reject"):
            entry["effect"] = rule.verdict
            trace.append(entry)
            decided = _decided("rule", chain, rule.verdict, rule)
            if rule.verdict == "reject" and rule.detail:
                decided["detail"] = rule.detail
            return rule.verdict, decided
        if rule.verdict in ("jump", "goto"):
            entry["effect"] = "{} {}".format(rule.verdict, rule.target)
            trace.append(entry)
            target = ruleset.find_chain(rule.target or "")
            if target is None:
                warnings.append(
                    {
                        "line": rule.line,
                        "code": "unknown-jump-target",
                        "message": "{} rule {}: target chain {!r} does not exist".format(
                            chain.name, rule.index, rule.target
                        ),
                        "chain": chain.name,
                        "rule": rule.index,
                    }
                )
                continue
            outcome = _evaluate_chain(ruleset, target, flow, trace, warnings, visited, depth + 1)
            if outcome is not None:
                return outcome
            continue
        if rule.verdict == "return":
            entry["effect"] = "return"
            trace.append(entry)
            if base:
                policy = chain.policy or "accept"
                return policy, _decided("policy", chain, policy)
            return None
        entry["effect"] = "continue"
        trace.append(entry)

    if base:
        policy = chain.policy or "accept"
        return policy, _decided("policy", chain, policy)
    return None
