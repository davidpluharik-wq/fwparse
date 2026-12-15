"""Shared helpers for the fwparse test suite."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
from typing import Tuple

from fwparse.cli import main
from fwparse.model import Chain, Flow, Ruleset
from fwparse.parser import parse_ruleset

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: str) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
    except SystemExit as exc:
        value = exc.code
        code = value if isinstance(value, int) else (0 if value is None else 2)
    return code, out.getvalue(), err.getvalue()


def parse(text: str) -> Ruleset:
    return parse_ruleset(text, source="test.nft")


def input_ruleset(*rules: str, policy: str = "accept") -> Ruleset:
    lines = [
        "table inet filter {",
        "    chain input {",
        "        type filter hook input priority filter; policy {};".format(policy),
    ]
    lines.extend("        " + rule for rule in rules)
    lines.extend(["    }", "}"])
    return parse("\n".join(lines) + "\n")


def only_chain(ruleset: Ruleset) -> Chain:
    return ruleset.chains()[0]


def input_chain(ruleset: Ruleset) -> Chain:
    for chain in ruleset.chains():
        if chain.name == "input":
            return chain
    raise AssertionError("no input chain")


def make_flow(**overrides: object) -> Flow:
    values = {
        "proto": "tcp",
        "src": "203.0.113.10",
        "dst": "198.51.100.5",
        "sport": 41234,
        "dport": 22,
        "iif": "eth0",
        "oif": None,
        "ct_state": None,
        "icmp_type": None,
        "hook": "input",
    }
    values.update(overrides)
    return Flow(**values)  # type: ignore[arg-type]
