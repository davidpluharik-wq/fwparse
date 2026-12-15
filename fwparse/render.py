"""Human-readable rendering for summary, explain and shadow results."""

from __future__ import annotations

from typing import Any, Dict, List

from fwparse.model import PRIORITY_NAMES, Ruleset

_REVERSE_PRIORITY = {value: name for name, value in PRIORITY_NAMES.items()}


def priority_text(priority: int) -> str:
    name = _REVERSE_PRIORITY.get(priority)
    if name is None:
        return str(priority)
    return "{0} ({1})".format(name, priority)


def render_summary(ruleset: Ruleset) -> str:
    lines: List[str] = []
    total_rules = 0
    for table in ruleset.tables:
        table_rules = sum(len(chain.rules) for chain in table.chains)
        total_rules += table_rules
        lines.append(
            "table {} {}: {} chain{}, {} rule{}".format(
                table.family,
                table.name,
                len(table.chains),
                "" if len(table.chains) == 1 else "s",
                table_rules,
                "" if table_rules == 1 else "s",
            )
        )
        for chain in table.chains:
            suffix = "" if len(chain.rules) == 1 else "s"
            if chain.type and chain.hook:
                lines.append(
                    "  chain {}: type {} hook {} priority {}, policy {}, {} rule{}".format(
                        chain.name,
                        chain.type,
                        chain.hook,
                        priority_text(chain.priority),
                        chain.policy or "accept",
                        len(chain.rules),
                        suffix,
                    )
                )
            elif chain.type:
                lines.append(
                    "  chain {}: type {}, {} rule{}".format(
                        chain.name, chain.type, len(chain.rules), suffix
                    )
                )
            else:
                lines.append(
                    "  chain {}: regular chain, {} rule{}".format(
                        chain.name, len(chain.rules), suffix
                    )
                )
    if not lines:
        lines.append("no tables found")
    if ruleset.warnings:
        lines.append("warnings: {}".format(len(ruleset.warnings)))
        for warning in ruleset.warnings:
            lines.append(
                "  line {}: {}: {}".format(
                    warning.get("line", 0), warning.get("code", ""), warning.get("message", "")
                )
            )
    return "\n".join(lines) + "\n"


def _flow_line(flow: Dict[str, Any]) -> str:
    sport = ""
    if flow.get("sport") is not None:
        sport = ":{}".format(flow["sport"])
    dport = ""
    if flow.get("dport") is not None:
        dport = ":{}".format(flow["dport"])
    return (
        "flow: {proto} {src}{sport} -> {dst}{dport} iif {iif} oif {oif} "
        "ct-state {ct_state} icmp-type {icmp_type} hook {hook}"
    ).format(
        proto=flow["proto"],
        src=flow["src"],
        sport=sport,
        dst=flow["dst"],
        dport=dport,
        iif=flow.get("iif") or "-",
        oif=flow.get("oif") or "-",
        ct_state=flow.get("ct_state") or "-",
        icmp_type=flow.get("icmp_type") if flow.get("icmp_type") is not None else "-",
        hook=flow["hook"],
    )


def render_explain(report: Dict[str, Any]) -> str:
    lines: List[str] = [_flow_line(report["flow"])]
    last_base_chain = None
    for entry in report["trace"]:
        depth = entry["depth"]
        if depth == 0 and entry["chain"] != last_base_chain:
            last_base_chain = entry["chain"]
            table_family, table_name = entry["table"]
            chain_line = "table {} {} chain {}".format(table_family, table_name, entry["chain"])
            lines.append(chain_line + ":")
        indent = "  " * (depth + 1)
        prefix = ""
        if depth > 0:
            prefix = "[{}] ".format(entry["chain"])
        line = "{}{}{}. {:<8} {}".format(
            indent, prefix, entry["rule"], entry["result"], entry["text"]
        )
        if entry.get("effect") is not None:
            line += " => {}".format(entry["effect"])
        lines.append(line)
    lines.append("verdict: {}".format(report["verdict"]))
    decided = report.get("decided_by") or {}
    kind = decided.get("kind")
    if kind == "rule":
        table_family, table_name = decided["table"]
        detail = ""
        if decided.get("detail"):
            detail = " ({})".format(decided["detail"])
        lines.append(
            "decided by: table {} {} chain {} rule {} {!r}{}".format(
                table_family,
                table_name,
                decided["chain"],
                decided["rule"],
                decided["text"],
                detail,
            )
        )
    elif kind == "policy":
        table_family, table_name = decided["table"]
        lines.append(
            "decided by: table {} {} chain {} policy {}".format(
                table_family, table_name, decided["chain"], decided["action"]
            )
        )
    else:
        lines.append(
            "decided by: implicit {} (no filter chain for hook {})".format(
                decided.get("action", report["verdict"]), report["hook"]
            )
        )
    warnings = report.get("warnings") or []
    if warnings:
        lines.append("warnings: {}".format(len(warnings)))
        for warning in warnings:
            lines.append(
                "  line {}: {}: {}".format(
                    warning.get("line", 0), warning.get("code", ""), warning.get("message", "")
                )
            )
    return "\n".join(lines) + "\n"


def render_shadow(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    for finding in report["findings"]:
        if finding["code"] == "shadowed":
            lines.append(
                "shadowed   {} rule {} (shadowed by rule {}): {}".format(
                    finding["chain"], finding["rule"], finding["shadowed_by"], finding["text"]
                )
            )
        else:
            lines.append(
                "duplicate  {} rule {} (duplicate of rule {}): {}".format(
                    finding["chain"], finding["rule"], finding["duplicate_of"], finding["text"]
                )
            )
    summary = report["summary"]
    lines.append(
        "findings: {} (shadowed={}, duplicate={})".format(
            summary["total"], summary["shadowed"], summary["duplicate"]
        )
    )
    return "\n".join(lines) + "\n"
