"""Command line interface, rendering and exit code tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fwparse import __version__
from fwparse.render import priority_text
from tests.support import ROOT, run_cli

HOST = """\
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif lo accept
        ct state established,related accept
        ip saddr 203.0.113.0/24 tcp dport 22 accept
        ip saddr 203.0.113.0/24 tcp dport 22 accept
        tcp dport { 80, 443 } accept
        ip protocol icmp icmp type echo-request accept
        drop
    }
}
"""

FLOW_ARGS = [
    "--proto",
    "tcp",
    "--src",
    "203.0.113.10",
    "--dst",
    "198.51.100.5",
    "--sport",
    "41234",
    "--dport",
    "22",
    "--iif",
    "eth0",
]


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.counter = 0

    def write(self, text: str, name: str = None) -> str:
        self.counter += 1
        path = self.dir / (name or "rules-{}.nft".format(self.counter))
        path.write_text(text, encoding="utf-8")
        return str(path)

    def write_bytes(self, data: bytes) -> str:
        self.counter += 1
        path = self.dir / "raw-{}.nft".format(self.counter)
        path.write_bytes(data)
        return str(path)


class VersionAndUsageTests(CliTestCase):
    def test_version(self):
        code, out, err = run_cli("--version")
        self.assertEqual((code, out, err), (0, "fwparse {}\n".format(__version__), ""))
        self.assertEqual(
            ROOT.joinpath("fwparse", "__init__.py").read_text(encoding="utf-8").count("0.1.0"), 1
        )

    def test_no_command_prints_help_and_exits_2(self):
        code, out, err = run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("usage: fwparse", err)
        self.assertIn("summary", err)
        self.assertIn("explain", err)
        self.assertIn("shadow", err)

    def test_help_exits_0(self):
        code, out, err = run_cli("--help")
        self.assertEqual(code, 0)
        self.assertIn("usage: fwparse", out)
        self.assertEqual(err, "")

    def test_subcommand_help(self):
        for command in ("summary", "explain", "shadow"):
            code, out, err = run_cli(command, "--help")
            self.assertEqual(code, 0, command)
            self.assertIn("usage: fwparse", out)
            self.assertEqual(err, "")


class SummaryCliTests(CliTestCase):
    def test_summary_text(self):
        path = self.write(HOST)
        code, out, err = run_cli("summary", path)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "table inet filter: 1 chain, 7 rules\n"
            "  chain input: type filter hook input priority filter (0), policy drop, 7 rules\n",
        )

    def test_summary_empty_ruleset(self):
        path = self.write("# nothing here\n")
        code, out, err = run_cli("summary", path)
        self.assertEqual((code, out, err), (0, "no tables found\n", ""))

    def test_summary_regular_chain_and_singular_rule(self):
        path = self.write("table ip nat {\n chain helper {\n  return\n }\n}\n")
        code, out, err = run_cli("summary", path)
        self.assertEqual(code, 0)
        self.assertEqual(
            out,
            "table ip nat: 1 chain, 1 rule\n  chain helper: regular chain, 1 rule\n",
        )

    def test_summary_numeric_priority_and_wildcard(self):
        path = self.write(
            "table inet f {\n chain c {\n"
            "  type filter hook forward priority 25; policy accept;\n"
            '  iifname "eth*" accept\n }\n}\n'
        )
        code, out, err = run_cli("summary", path)
        self.assertEqual(code, 0)
        self.assertIn("priority 25, policy accept, 1 rule", out)
        self.assertEqual(priority_text(25), "25")
        self.assertEqual(priority_text(-150), "mangle (-150)")

    def test_summary_warnings_rendered(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  limit rate 5/second accept\n"
            "  tcp dport 80 accept\n }\n}\n"
        )
        code, out, err = run_cli("summary", path)
        self.assertEqual(code, 0)
        self.assertIn("warnings: 1\n", out)
        self.assertIn("  line 4: unknown-statement: input rule 1:", out)
        self.assertIn("limit rate 5/second accept", out)

    def test_summary_json(self):
        path = self.write(HOST)
        code, out, err = run_cli("summary", path, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["summary"], {"tables": 1, "chains": 1, "rules": 7, "warnings": 0})
        table = data["tables"][0]
        self.assertEqual((table["family"], table["name"]), ("inet", "filter"))
        chain = table["chains"][0]
        self.assertEqual(chain["name"], "input")
        self.assertEqual(chain["type"], "filter")
        self.assertEqual(chain["hook"], "input")
        self.assertEqual(chain["priority"], 0)
        self.assertEqual(chain["policy"], "drop")
        self.assertEqual(len(chain["rules"]), 7)
        third = chain["rules"][2]
        self.assertEqual(third["index"], 3)
        self.assertEqual(third["text"], "ip saddr 203.0.113.0/24 tcp dport 22 accept")
        self.assertEqual(third["verdict"], "accept")
        self.assertFalse(third["unknown"])
        self.assertEqual(
            [(m["kind"], m["negated"]) for m in third["matches"]],
            [("saddr", False), ("l4proto", False), ("dport", False)],
        )
        self.assertEqual(data["warnings"], [])

    def test_json_flag_before_subcommand(self):
        path = self.write(HOST)
        code, out, err = run_cli("--json", "summary", path)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["rules"], 7)

    def test_summary_json_empty(self):
        path = self.write("")
        code, out, err = run_cli("summary", "--json", path)
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out),
            {
                "summary": {"tables": 0, "chains": 0, "rules": 0, "warnings": 0},
                "tables": [],
                "warnings": [],
            },
        )


class ExplainCliTests(CliTestCase):
    def test_explain_accept_text(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "flow: tcp 203.0.113.10:41234 -> 198.51.100.5:22 iif eth0 oif - "
            "ct-state - icmp-type - hook input\n"
            "table inet filter chain input:\n"
            "  1. no match iif lo accept\n"
            "  2. no match ct state established, related accept\n"
            "  3. match    ip saddr 203.0.113.0/24 tcp dport 22 accept => accept\n"
            "verdict: accept\n"
            "decided by: table inet filter chain input rule 3 "
            "'ip saddr 203.0.113.0/24 tcp dport 22 accept'\n",
        )

    def test_explain_accept_json(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", "--json", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["verdict"], "accept")
        self.assertEqual(data["hook"], "input")
        self.assertEqual(data["decided_by"]["kind"], "rule")
        self.assertEqual(data["decided_by"]["chain"], "input")
        self.assertEqual(data["decided_by"]["rule"], 3)
        self.assertEqual(data["decided_by"]["action"], "accept")
        self.assertEqual(len(data["trace"]), 3)
        self.assertEqual(
            [entry["result"] for entry in data["trace"]], ["no match", "no match", "match"]
        )
        self.assertEqual(data["flow"]["src"], "203.0.113.10")
        self.assertEqual(data["flow"]["dport"], 22)
        self.assertEqual(data["warnings"], [])

    def test_explain_drop_exits_1(self):
        path = self.write(HOST)
        code, out, err = run_cli(
            "explain",
            path,
            "--proto",
            "tcp",
            "--src",
            "198.51.100.7",
            "--dst",
            "198.51.100.5",
            "--dport",
            "23",
            "--iif",
            "eth0",
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("verdict: drop\n", out)
        self.assertIn("rule 7 'drop'", out)
        self.assertIn("7. match    drop => drop", out)

    def test_policy_drop_text_and_json(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy drop;\n"
            "  tcp dport 99 accept\n }\n}\n"
        )
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 1)
        self.assertIn("verdict: drop\n", out)
        self.assertIn("decided by: table inet f chain input policy drop\n", out)
        code, out, err = run_cli("explain", path, "--json", *FLOW_ARGS)
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["decided_by"]["kind"], "policy")
        self.assertEqual(data["decided_by"]["chain"], "input")
        self.assertIsNone(data["decided_by"]["rule"])

    def test_reject_exits_1_with_detail(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  reject with tcp reset\n }\n}\n"
        )
        code, out, err = run_cli("explain", "--json", path, *FLOW_ARGS)
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "reject")
        self.assertEqual(data["decided_by"]["action"], "reject")
        self.assertEqual(data["decided_by"]["detail"], "with tcp reset")
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 1)
        self.assertIn("(with tcp reset)", out)

    def test_no_filter_chain_is_implicit_accept(self):
        path = self.write("table inet filter {\n chain other {\n  drop\n }\n}\n")
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        self.assertIn("verdict: accept\n", out)
        self.assertIn("decided by: implicit accept (no filter chain for hook input)\n", out)
        self.assertIn("no-filter-chain", out)
        code, out, err = run_cli("explain", "--json", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["decided_by"]["kind"], "implicit-policy")
        self.assertEqual(data["trace"], [])
        self.assertEqual(data["warnings"][0]["code"], "no-filter-chain")

    def test_hook_output(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy drop;\n"
            "  accept\n }\n"
            " chain output {\n"
            "  type filter hook output priority filter; policy drop;\n"
            "  tcp dport 443 accept\n }\n}\n"
        )
        code, out, err = run_cli(
            "explain",
            "--json",
            path,
            "--proto",
            "tcp",
            "--src",
            "203.0.113.10",
            "--dst",
            "198.51.100.5",
            "--dport",
            "443",
            "--hook",
            "output",
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["decided_by"]["chain"], "output")
        self.assertEqual(data["verdict"], "accept")

    def test_jump_trace_rendering(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy drop;\n"
            "  tcp dport 22 jump helper\n }\n"
            " chain helper {\n"
            "  ip saddr 10.0.0.0/8 drop\n"
            "  accept\n"
            " }\n}\n"
        )
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        self.assertIn("  1. match    tcp dport 22 jump helper => jump helper\n", out)
        self.assertIn("    [helper] 1. no match ip saddr 10.0.0.0/8 drop\n", out)
        self.assertIn("    [helper] 2. match    accept => accept\n", out)
        self.assertIn("decided by: table inet f chain helper rule 2 'accept'\n", out)

    def test_unknown_jump_target_warning(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy drop;\n"
            "  tcp dport 22 jump missing\n"
            "  tcp dport 22 accept\n }\n}\n"
        )
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        self.assertIn("warnings: 1\n", out)
        self.assertIn("unknown-jump-target", out)
        self.assertIn("decided by: table inet f chain input rule 2", out)

    def test_icmp_flow_with_named_type(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy drop;\n"
            "  ip protocol icmp icmp type echo-request accept\n }\n}\n"
        )
        code, out, err = run_cli(
            "explain",
            path,
            "--proto",
            "icmp",
            "--src",
            "203.0.113.10",
            "--dst",
            "198.51.100.5",
            "--icmp-type",
            "echo-request",
        )
        self.assertEqual(code, 0)
        self.assertIn("verdict: accept\n", out)
        self.assertIn("icmp-type 8", out)

    def test_flow_without_ports_or_interfaces_renders_dashes(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  ip saddr 10.0.0.1 accept\n }\n}\n"
        )
        code, out, err = run_cli(
            "explain",
            "--json",
            path,
            "--proto",
            "any",
            "--src",
            "10.0.0.1",
            "--dst",
            "10.0.0.2",
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "accept")
        self.assertEqual(data["flow"]["sport"], None)
        code, out, err = run_cli(
            "explain",
            path,
            "--proto",
            "any",
            "--src",
            "10.0.0.1",
            "--dst",
            "10.0.0.2",
        )
        self.assertEqual(
            out.splitlines()[0],
            "flow: any 10.0.0.1 -> 10.0.0.2 iif - oif - ct-state - icmp-type - hook input",
        )

    def test_flow_with_ct_state_renders_value(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  ct state new drop\n }\n}\n"
        )
        code, out, err = run_cli(
            "explain",
            path,
            "--proto",
            "tcp",
            "--src",
            "203.0.113.10",
            "--dst",
            "198.51.100.5",
            "--ct-state",
            "new",
        )
        self.assertEqual(code, 1)
        self.assertIn("ct-state new", out)
        self.assertIn("verdict: drop\n", out)

    def test_unknown_rule_in_text_output(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy drop;\n"
            "  limit rate 5/second accept\n"
            "  accept\n }\n}\n"
        )
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 0)
        self.assertIn("  1. unknown  limit rate 5/second accept\n", out)
        self.assertIn("warnings: 1\n", out)


class ExplainErrorTests(CliTestCase):
    def test_invalid_src(self):
        path = self.write(HOST)
        args = list(FLOW_ARGS)
        args[3] = "203.0.113.999"
        code, out, err = run_cli("explain", path, *args)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("fwparse: invalid --src: "), err)
        self.assertIn("203.0.113.999", err)

    def test_invalid_dst_cidr_rejected(self):
        path = self.write(HOST)
        code, out, err = run_cli(
            "explain",
            path,
            "--proto",
            "tcp",
            "--src",
            "203.0.113.10",
            "--dst",
            "198.51.100.0/24",
        )
        self.assertEqual(code, 2)
        self.assertIn("fwparse: invalid --dst:", err)
        self.assertIn("plain IPv4 address", err)

    def test_invalid_port_value(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path, *FLOW_ARGS, "--sport", "abc")
        self.assertEqual(code, 2)
        self.assertIn("fwparse: argument --sport:", err)

    def test_port_out_of_range(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path, *FLOW_ARGS, "--dport", "70000")
        self.assertEqual(code, 2)
        self.assertIn("fwparse: argument --dport:", err)
        self.assertIn("between 0 and 65535", err)

    def test_invalid_proto_choice(self):
        path = self.write(HOST)
        code, out, err = run_cli(
            "explain",
            path,
            "--proto",
            "gre",
            "--src",
            "203.0.113.10",
            "--dst",
            "198.51.100.5",
        )
        self.assertEqual(code, 2)
        self.assertIn("fwparse: argument --proto:", err)

    def test_invalid_ct_state_choice(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path, *FLOW_ARGS, "--ct-state", "bogus")
        self.assertEqual(code, 2)
        self.assertIn("fwparse: argument --ct-state:", err)

    def test_invalid_icmp_type(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path, *FLOW_ARGS, "--icmp-type", "bogus")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("fwparse: invalid --icmp-type:", err)
        code, out, err = run_cli("explain", path, *FLOW_ARGS, "--icmp-type", "300")
        self.assertEqual(code, 2)
        self.assertIn("between 0 and 255", err)

    def test_missing_required_arguments(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path)
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("fwparse: "), err)
        self.assertIn("--proto", err)

    def test_invalid_hook_choice(self):
        path = self.write(HOST)
        code, out, err = run_cli("explain", path, *FLOW_ARGS, "--hook", "prerouting")
        self.assertEqual(code, 2)
        self.assertIn("fwparse: argument --hook:", err)


class FileAndParseErrorTests(CliTestCase):
    def test_missing_file(self):
        missing = str(self.dir / "nope.nft")
        code, out, err = run_cli("summary", missing)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(
            err, "fwparse: cannot read {}: No such file or directory\n".format(missing)
        )

    def test_directory_cannot_be_read(self):
        code, out, err = run_cli("summary", str(self.dir))
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("fwparse: cannot read "), err)

    def test_invalid_utf8(self):
        path = self.write_bytes(b"table inet f {\n # \xff\xfe\n}\n")
        code, out, err = run_cli("summary", path)
        self.assertEqual(code, 2)
        self.assertIn("file is not valid UTF-8", err)

    def test_parse_error_includes_file_and_line(self):
        path = self.write("table inet f {\n chain input {\n  jump\n }\n}\n")
        code, out, err = run_cli("summary", path)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("fwparse: {}:3:".format(path), err)
        self.assertIn("missing chain name", err)

    def test_parse_error_in_explain(self):
        path = self.write("table inet f {\n chain input {\n  ip saddr nope accept\n }\n}\n")
        code, out, err = run_cli("explain", path, *FLOW_ARGS)
        self.assertEqual(code, 2)
        self.assertIn("fwparse: {}:3:".format(path), err)
        self.assertIn("invalid IPv4 address", err)

    def test_parse_error_in_shadow(self):
        path = self.write("table inet f {\n chain input {\n  tcp dport 99999 accept\n }\n}\n")
        code, out, err = run_cli("shadow", path)
        self.assertEqual(code, 2)
        self.assertIn("out of range", err)


class ShadowCliTests(CliTestCase):
    def test_shadow_findings_exit_1(self):
        path = self.write(HOST)
        code, out, err = run_cli("shadow", path)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "shadowed   input rule 4 (shadowed by rule 3): "
            "ip saddr 203.0.113.0/24 tcp dport 22 accept\n"
            "findings: 1 (shadowed=1, duplicate=0)\n",
        )

    def test_shadow_clean_exit_0(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  tcp dport 22 accept\n"
            "  tcp dport 80 accept\n }\n}\n"
        )
        code, out, err = run_cli("shadow", path)
        self.assertEqual((code, out, err), (0, "findings: 0 (shadowed=0, duplicate=0)\n", ""))

    def test_shadow_duplicate_text_and_json(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  counter tcp dport 80\n"
            "  tcp dport 80 counter\n }\n}\n"
        )
        code, out, err = run_cli("shadow", path)
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "duplicate  input rule 2 (duplicate of rule 1): tcp dport 80 counter\n"
            "findings: 1 (shadowed=0, duplicate=1)\n",
        )
        code, out, err = run_cli("--json", "shadow", path)
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["summary"], {"total": 1, "shadowed": 0, "duplicate": 1})
        finding = data["findings"][0]
        self.assertEqual(finding["code"], "duplicate")
        self.assertEqual(finding["rule"], 2)
        self.assertEqual(finding["duplicate_of"], 1)
        self.assertEqual(finding["table"], ["inet", "f"])
        self.assertEqual(finding["chain"], "input")

    def test_shadow_json_clean(self):
        path = self.write("table inet f {\n chain input {\n  accept\n }\n}\n")
        code, out, err = run_cli("shadow", path, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out),
            {"findings": [], "summary": {"total": 0, "shadowed": 0, "duplicate": 0}},
        )

    def test_shadow_unknown_rule_does_not_fail(self):
        path = self.write(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  limit rate 1/minute accept\n"
            "  tcp dport 22 accept\n }\n}\n"
        )
        code, out, err = run_cli("shadow", path)
        self.assertEqual(code, 0)
        self.assertIn("findings: 0", out)


if __name__ == "__main__":
    unittest.main()
