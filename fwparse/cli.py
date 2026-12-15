"""Command line interface for fwparse."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from fwparse import __version__
from fwparse.errors import FwParseError, ParseError
from fwparse.explain import explain, parse_flow_ip
from fwparse.model import CT_STATES, Flow, Ruleset
from fwparse.parser import ICMP_TYPES, parse_ruleset
from fwparse.render import render_explain, render_shadow, render_summary
from fwparse.shadow import analyze_ruleset


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("fwparse: {}\n".format(message))
        raise SystemExit(2)


def fail(message: str) -> None:
    sys.stderr.write("fwparse: {}\n".format(message))
    raise SystemExit(2)


def port_type(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a numeric port, got {!r}".format(text)) from None
    if not 0 <= value <= 65535:
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return value


def build_parser() -> CliParser:
    parser = CliParser(
        prog="fwparse",
        description="Offline nftables ruleset explainer: summarize, trace flows and find shadowed rules.",
    )
    parser.add_argument("--version", action="version", version="fwparse {}".format(__version__))
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="emit JSON instead of text (accepted before or after the subcommand)",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    common = CliParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )

    summary = subparsers.add_parser(
        "summary",
        parents=[common],
        help="summarize tables, chains and rules",
        description="Print tables, chains, hooks, priorities, policies and rule counts.",
    )
    summary.add_argument("file", metavar="FILE", help="nft list ruleset output")
    summary.set_defaults(func=cmd_summary)

    explain_parser = subparsers.add_parser(
        "explain",
        parents=[common],
        help="trace a flow through the filter chains",
        description="Walk filter chains for a concrete flow and report the deciding rule.",
    )
    explain_parser.add_argument("file", metavar="FILE", help="nft list ruleset output")
    explain_parser.add_argument(
        "--proto",
        required=True,
        choices=["tcp", "udp", "icmp", "any"],
        help="transport protocol of the flow",
    )
    explain_parser.add_argument("--src", required=True, metavar="IP", help="source IPv4 address")
    explain_parser.add_argument(
        "--dst", required=True, metavar="IP", help="destination IPv4 address"
    )
    explain_parser.add_argument("--sport", type=port_type, metavar="PORT", help="source port")
    explain_parser.add_argument("--dport", type=port_type, metavar="PORT", help="destination port")
    explain_parser.add_argument("--iif", metavar="NAME", help="input interface name")
    explain_parser.add_argument("--oif", metavar="NAME", help="output interface name")
    explain_parser.add_argument(
        "--ct-state", choices=list(CT_STATES), help="conntrack state of the packet"
    )
    explain_parser.add_argument(
        "--icmp-type", metavar="TYPE", help="ICMP type as a number or common name"
    )
    explain_parser.add_argument(
        "--hook",
        choices=["input", "output", "forward"],
        default="input",
        help="hook to evaluate (default: input)",
    )
    explain_parser.set_defaults(func=cmd_explain)

    shadow = subparsers.add_parser(
        "shadow",
        parents=[common],
        help="find shadowed and duplicate rules",
        description="Find rules that can never match and rules that duplicate an earlier rule.",
    )
    shadow.add_argument("file", metavar="FILE", help="nft list ruleset output")
    shadow.set_defaults(func=cmd_shadow)

    return parser


def load_ruleset(path: str) -> Ruleset:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        fail("cannot read {}: {}".format(path, exc.strerror or exc))
    except UnicodeDecodeError:
        fail("cannot read {}: file is not valid UTF-8".format(path))
    try:
        return parse_ruleset(text, source=path)
    except ParseError as exc:
        fail(str(exc))
    except FwParseError as exc:
        fail(str(exc))
    raise AssertionError("unreachable")


def ruleset_to_dict(ruleset: Ruleset) -> Dict[str, Any]:
    tables: List[Dict[str, Any]] = []
    chain_count = 0
    rule_count = 0
    for table in ruleset.tables:
        chains: List[Dict[str, Any]] = []
        for chain in table.chains:
            chain_count += 1
            rule_count += len(chain.rules)
            chains.append(
                {
                    "name": chain.name,
                    "line": chain.line,
                    "type": chain.type,
                    "hook": chain.hook,
                    "priority": chain.priority,
                    "policy": chain.policy,
                    "rules": [
                        {
                            "index": rule.index,
                            "line": rule.line,
                            "text": rule.raw,
                            "verdict": rule.verdict,
                            "target": rule.target,
                            "unknown": rule.has_unknown,
                            "matches": [
                                {
                                    "kind": match.kind,
                                    "negated": match.negated,
                                    "text": match.text,
                                }
                                for match in rule.matches
                            ],
                        }
                        for rule in chain.rules
                    ],
                }
            )
        tables.append(
            {"family": table.family, "name": table.name, "line": table.line, "chains": chains}
        )
    return {
        "summary": {
            "tables": len(tables),
            "chains": chain_count,
            "rules": rule_count,
            "warnings": len(ruleset.warnings),
        },
        "tables": tables,
        "warnings": ruleset.warnings,
    }


def cmd_summary(args: argparse.Namespace) -> int:
    ruleset = load_ruleset(args.file)
    if args.json:
        print(json.dumps(ruleset_to_dict(ruleset), indent=2))
    else:
        sys.stdout.write(render_summary(ruleset))
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    ruleset = load_ruleset(args.file)
    for label, value in (("--src", args.src), ("--dst", args.dst)):
        try:
            parse_flow_ip(value)
        except ValueError as exc:
            fail("invalid {}: {}".format(label, exc))
    icmp_type: Optional[int] = None
    if args.icmp_type is not None:
        try:
            icmp_type = parse_icmp_type_text(args.icmp_type)
        except ValueError as exc:
            fail("invalid --icmp-type: {}".format(exc))
    flow = Flow(
        proto=args.proto,
        src=args.src,
        dst=args.dst,
        sport=args.sport,
        dport=args.dport,
        iif=args.iif,
        oif=args.oif,
        ct_state=args.ct_state,
        icmp_type=icmp_type,
        hook=args.hook,
    )
    report = explain(ruleset, flow, hook=args.hook)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render_explain(report))
    return 0 if report["verdict"] == "accept" else 1


def parse_icmp_type_text(text: str) -> int:
    if text in ICMP_TYPES:
        return ICMP_TYPES[text]
    if not text.isdigit():
        raise ValueError("expected a number or name, got {!r}".format(text))
    value = int(text)
    if not 0 <= value <= 255:
        raise ValueError("ICMP type must be between 0 and 255")
    return value


def cmd_shadow(args: argparse.Namespace) -> int:
    ruleset = load_ruleset(args.file)
    report = analyze_ruleset(ruleset)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render_shadow(report))
    return 1 if report["summary"]["total"] else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not hasattr(args, "func"):
        parser.print_help(sys.stderr)
        return 2
    try:
        return int(args.func(args))
    except FwParseError as exc:
        fail(str(exc))
    return 2


if __name__ == "__main__":
    sys.exit(main())
