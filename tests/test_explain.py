"""Flow tracing tests for the explain command."""

from __future__ import annotations

import unittest

from fwparse.explain import explain, match_holds, wildcard_match
from fwparse.parser import parse_ruleset
from tests.support import input_ruleset, make_flow, parse


def explain_text(text: str, hook: str = "input", **flow_overrides: object) -> dict:
    ruleset = parse(text)
    flow = make_flow(hook=hook, **flow_overrides)
    return explain(ruleset, flow, hook=hook)


def input_explain(*rules: str, policy: str = "accept", **flow_overrides: object) -> dict:
    flow = make_flow(**flow_overrides)
    return explain(input_ruleset(*rules, policy=policy), flow, flow.hook)


class WildcardTests(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(wildcard_match("eth0", "eth0"))
        self.assertFalse(wildcard_match("eth0", "eth1"))

    def test_star_prefix_suffix_and_infix(self):
        self.assertTrue(wildcard_match("eth*", "eth0"))
        self.assertTrue(wildcard_match("eth*", "eth"))
        self.assertFalse(wildcard_match("eth*", "lan0"))
        self.assertTrue(wildcard_match("*.100", "eth0.100"))
        self.assertTrue(wildcard_match("eth*1", "eth01"))
        self.assertTrue(wildcard_match("*", "anything"))
        self.assertTrue(wildcard_match("", "anything"))
        self.assertTrue(wildcard_match("e*h*0", "eth0"))
        self.assertFalse(wildcard_match("e*h*0", "eth1"))

    def test_suffix_length_edge(self):
        self.assertTrue(wildcard_match("ab*ab", "abab"))
        self.assertFalse(wildcard_match("ab*ab", "ab"))


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.flow = make_flow()

    def holds(self, rule: str, **overrides: object) -> bool:
        ruleset = input_ruleset(rule)
        rule_obj = ruleset.chains()[0].rules[0]
        flow = make_flow(**overrides)
        return all(match_holds(match, flow) for match in rule_obj.matches)

    def test_interface_exact(self):
        self.assertTrue(self.holds("iif eth0 accept"))
        self.assertFalse(self.holds("iif eth1 accept"))

    def test_interface_missing_in_flow(self):
        self.assertFalse(self.holds("iif eth0 accept", iif=None))
        self.assertFalse(self.holds("iif != eth1 accept", iif=None))

    def test_interface_wildcard(self):
        self.assertTrue(self.holds('iifname "eth*" accept'))
        self.assertTrue(self.holds('iifname "eth*" accept', iif="eth12"))
        self.assertFalse(self.holds('iifname "eth*" accept', iif="lan0"))

    def test_interface_negated(self):
        self.assertTrue(self.holds("iif != eth1 accept"))
        self.assertFalse(self.holds("iif != eth0 accept"))

    def test_oifname(self):
        self.assertTrue(self.holds('oifname "wan*" accept', oif="wan0"))
        self.assertFalse(self.holds('oifname "wan*" accept', oif=None))

    def test_ip_saddr_single_cidr_set_negated(self):
        self.assertTrue(self.holds("ip saddr 203.0.113.10 accept"))
        self.assertFalse(self.holds("ip saddr 203.0.113.11 accept"))
        self.assertTrue(self.holds("ip saddr 203.0.113.0/24 accept"))
        self.assertFalse(self.holds("ip saddr 203.0.114.0/24 accept"))
        self.assertTrue(self.holds("ip saddr { 10.0.0.0/8, 203.0.113.0/24 } accept"))
        self.assertTrue(self.holds("ip saddr != 10.0.0.0/8 accept"))
        self.assertFalse(self.holds("ip saddr != 203.0.113.0/24 accept"))

    def test_ip_daddr(self):
        self.assertTrue(self.holds("ip daddr 198.51.100.5 accept"))
        self.assertFalse(self.holds("ip daddr 198.51.100.6 accept"))

    def test_l4proto(self):
        self.assertTrue(self.holds("ip protocol tcp accept"))
        self.assertFalse(self.holds("ip protocol udp accept"))
        self.assertFalse(self.holds("meta l4proto udp accept"))
        self.assertFalse(self.holds("ip protocol tcp accept", proto="any"))

    def test_ports_tcp_udp(self):
        self.assertTrue(self.holds("tcp dport 22 accept"))
        self.assertFalse(self.holds("tcp dport 23 accept"))
        self.assertTrue(self.holds("tcp dport 20-25 accept"))
        self.assertTrue(self.holds("tcp dport { 80, 22 } accept"))
        self.assertFalse(self.holds("tcp dport 22 accept", proto="udp"))
        self.assertTrue(self.holds("udp dport 22 accept", proto="udp"))
        self.assertTrue(self.holds("tcp sport 41234 accept"))
        self.assertFalse(self.holds("tcp sport 41235 accept"))

    def test_port_absent_in_flow(self):
        self.assertFalse(self.holds("tcp dport 22 accept", dport=None))
        self.assertFalse(self.holds("tcp dport != 23 accept", dport=None))
        self.assertFalse(self.holds("tcp sport 41234 accept", sport=None))

    def test_port_negation(self):
        self.assertTrue(self.holds("tcp dport != 23 accept"))
        self.assertFalse(self.holds("tcp dport != 22 accept"))

    def test_icmp_type(self):
        self.assertTrue(
            self.holds(
                "icmp type echo-request accept", proto="icmp", icmp_type=8, sport=None, dport=None
            )
        )
        self.assertFalse(
            self.holds(
                "icmp type echo-request accept", proto="icmp", icmp_type=0, sport=None, dport=None
            )
        )
        self.assertFalse(
            self.holds(
                "icmp type echo-request accept",
                proto="icmp",
                icmp_type=None,
                sport=None,
                dport=None,
            )
        )
        self.assertTrue(
            self.holds(
                "ip protocol icmp icmp type != echo-request accept", proto="icmp", icmp_type=0
            )
        )

    def test_icmp_rule_does_not_match_tcp(self):
        self.assertFalse(self.holds("icmp type echo-request accept"))

    def test_ct_state(self):
        self.assertTrue(self.holds("ct state established,related accept", ct_state="related"))
        self.assertFalse(self.holds("ct state established,related accept", ct_state="new"))
        self.assertFalse(self.holds("ct state new accept", ct_state=None))
        self.assertTrue(self.holds("ct state != new accept", ct_state="established"))
        self.assertFalse(self.holds("ct state != new accept", ct_state="new"))

    def test_counter_log_comment_do_not_change_match(self):
        self.assertTrue(
            self.holds('counter tcp dport 22 log prefix "in: " level info comment "ssh" accept')
        )


class VerdictTests(unittest.TestCase):
    def test_rule_accept(self):
        report = input_explain("iif eth0 accept")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["kind"], "rule")
        self.assertEqual(report["decided_by"]["chain"], "input")
        self.assertEqual(report["decided_by"]["rule"], 1)
        self.assertEqual(report["decided_by"]["action"], "accept")
        trace = report["trace"]
        self.assertEqual(len(trace), 1)
        self.assertEqual(trace[0]["result"], "match")
        self.assertEqual(trace[0]["effect"], "accept")
        self.assertEqual(trace[0]["text"], "iif eth0 accept")
        self.assertEqual(trace[0]["depth"], 0)

    def test_first_match_wins(self):
        report = input_explain("tcp dport 22 accept", "drop")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(len(report["trace"]), 1)

    def test_no_match_falls_to_policy(self):
        report = input_explain("tcp dport 99 accept", policy="drop")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["kind"], "policy")
        self.assertEqual(report["decided_by"]["action"], "drop")
        self.assertEqual(report["decided_by"]["rule"], None)
        self.assertEqual(report["trace"][0]["result"], "no match")

    def test_policy_accept(self):
        report = input_explain("tcp dport 99 accept", policy="accept")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["kind"], "policy")
        self.assertEqual(report["decided_by"]["action"], "accept")

    def test_rule_drop_and_reject(self):
        dropped = input_explain("drop")
        self.assertEqual(dropped["verdict"], "drop")
        self.assertEqual(dropped["decided_by"]["chain"], "input")
        rejected = input_explain("reject with tcp reset")
        self.assertEqual(rejected["verdict"], "reject")
        self.assertEqual(rejected["decided_by"]["detail"], "with tcp reset")

    def test_counter_log_continue_then_accept(self):
        report = input_explain("counter", 'log prefix "x"', 'comment "note"', "accept")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["rule"], 4)
        self.assertEqual(
            [(entry["result"], entry["effect"]) for entry in report["trace"]],
            [
                ("match", "continue"),
                ("match", "continue"),
                ("match", "continue"),
                ("match", "accept"),
            ],
        )

    def test_explicit_continue_keeps_walking(self):
        report = input_explain("tcp dport 22 continue", "drop")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["rule"], 2)
        self.assertEqual(
            [(entry["result"], entry["effect"]) for entry in report["trace"]],
            [("match", "continue"), ("match", "drop")],
        )

    def test_unknown_rule_is_skipped(self):
        report = input_explain("limit rate 5/second accept", "drop")
        self.assertEqual(report["verdict"], "drop")
        trace = report["trace"]
        self.assertEqual(trace[0]["result"], "unknown")
        self.assertIsNone(trace[0]["effect"])
        self.assertEqual(trace[1]["result"], "match")
        self.assertEqual(trace[1]["rule"], 2)
        codes = [warning["code"] for warning in report["warnings"]]
        self.assertEqual(codes, ["unknown-statement"])


class HookAndPriorityTests(unittest.TestCase):
    def test_hook_selects_matching_chain(self):
        text = """\
table inet f {
    chain input {
        type filter hook input priority filter; policy drop;
        tcp dport 22 accept
    }
    chain output {
        type filter hook output priority filter; policy drop;
        tcp dport 443 accept
    }
}
"""
        output_flow = make_flow(hook="output", dport=443)
        report = explain(parse(text), output_flow, "output")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["chain"], "output")
        input_flow = make_flow(hook="input", dport=443)
        report = explain(parse(text), input_flow, "input")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["kind"], "policy")

    def test_missing_hook_chain_is_implicit_accept(self):
        report = input_explain("drop", hook="forward", iif="eth0")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["kind"], "implicit-policy")
        self.assertEqual(report["trace"], [])
        self.assertEqual(report["warnings"][-1]["code"], "no-filter-chain")

    def test_non_filter_base_chain_ignored(self):
        text = """\
table ip nat {
    chain prerouting {
        type nat hook input priority dstnat; policy accept;
        drop
    }
}
"""
        report = explain_text(text, iif="eth0")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["kind"], "implicit-policy")
        self.assertEqual(report["trace"], [])

    def test_lower_priority_chain_runs_first(self):
        text = """\
table inet f {
    chain later {
        type filter hook input priority 10; policy accept;
        accept
    }
    chain early {
        type filter hook input priority -10; policy drop;
        tcp dport 22 drop
    }
}
"""
        report = explain_text(text)
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["chain"], "early")
        self.assertEqual([entry["chain"] for entry in report["trace"]], ["early"])

    def test_accept_in_one_base_chain_continues_to_next(self):
        text = """\
table inet f {
    chain first {
        type filter hook input priority filter; policy accept;
        tcp dport 22 accept
    }
    chain second {
        type filter hook input priority filter + 10; policy drop;
        tcp dport 99 accept
    }
}
"""
        report = explain_text(text)
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["kind"], "policy")
        self.assertEqual(report["decided_by"]["chain"], "second")
        self.assertEqual(
            [(entry["chain"], entry["rule"], entry["result"]) for entry in report["trace"]],
            [("first", 1, "match"), ("second", 1, "no match")],
        )

    def test_later_accept_chain_sets_final_decision(self):
        text = """\
table inet f {
    chain first {
        type filter hook input priority filter; policy drop;
        tcp dport 22 accept
    }
    chain second {
        type filter hook input priority filter + 10; policy drop;
        tcp dport 22 accept
    }
}
"""
        report = explain_text(text)
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["chain"], "second")
        self.assertEqual(report["decided_by"]["rule"], 1)

    def test_same_priority_uses_declaration_order(self):
        text = """\
table inet f {
    chain first {
        type filter hook input priority filter; policy drop;
        tcp dport 22 drop
    }
    chain second {
        type filter hook input priority filter; policy accept;
    }
}
"""
        report = explain_text(text)
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["chain"], "first")


class JumpTests(unittest.TestCase):
    BASE = """\
table inet f {
    chain input {
        type filter hook input priority filter; policy drop;
        tcp dport 22 jump helper
        tcp dport 22 accept
    }
    chain helper {
        PLACEHOLDER
    }
}
"""

    def run_helper(self, helper_rule: str, **flow_overrides: object) -> dict:
        text = self.BASE.replace("PLACEHOLDER", helper_rule)
        return explain(parse(text), make_flow(**flow_overrides), "input")

    def test_jump_accept_returns_terminal_verdict(self):
        report = self.run_helper("ip saddr 203.0.113.0/24 accept")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["chain"], "helper")
        self.assertEqual(report["decided_by"]["rule"], 1)
        self.assertEqual(
            [
                (entry["chain"], entry["depth"], entry["result"], entry["effect"])
                for entry in report["trace"]
            ],
            [("input", 0, "match", "jump helper"), ("helper", 1, "match", "accept")],
        )

    def test_jump_drop_is_terminal(self):
        report = self.run_helper("drop")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["chain"], "helper")

    def test_jump_return_continues_after_jump(self):
        report = self.run_helper("ip saddr 10.0.0.0/8 drop\nreturn")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["chain"], "input")
        self.assertEqual(report["decided_by"]["rule"], 2)

    def test_jump_chain_without_verdict_returns(self):
        report = self.run_helper("ip saddr 10.0.0.0/8 drop")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["rule"], 2)

    def test_jump_unmatched_rule_continues(self):
        report = self.run_helper("ip saddr 10.0.0.0/8 drop", dport=22)
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["rule"], 2)
        self.assertEqual(
            [(entry["chain"], entry["result"]) for entry in report["trace"]],
            [("input", "match"), ("helper", "no match"), ("input", "match")],
        )

    def test_goto_behaves_like_jump(self):
        text = self.BASE.replace("jump helper", "goto helper").replace("PLACEHOLDER", "return")
        report = explain(parse(text), make_flow(), "input")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["chain"], "input")
        self.assertEqual(report["trace"][0]["effect"], "goto helper")

    def test_unknown_jump_target_warns_and_continues(self):
        report = input_explain("jump nowhere", "tcp dport 22 drop")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["rule"], 2)
        codes = [warning["code"] for warning in report["warnings"]]
        self.assertEqual(codes, ["unknown-jump-target"])
        warning = report["warnings"][0]
        self.assertEqual(warning["rule"], 1)
        self.assertIn("'nowhere'", warning["message"])

    def test_jump_loop_is_detected(self):
        text = """\
table inet f {
    chain input {
        type filter hook input priority filter; policy drop;
        jump helper
    }
    chain helper {
        jump input
        tcp dport 22 accept
    }
}
"""
        report = explain(parse(text), make_flow(), "input")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["decided_by"]["chain"], "helper")
        self.assertEqual([warning["code"] for warning in report["warnings"]], ["jump-loop"])
        self.assertIn("'input'", report["warnings"][0]["message"])

    def test_return_in_base_chain_uses_policy(self):
        report = input_explain("tcp dport 22 return", "drop", policy="drop")
        self.assertEqual(report["verdict"], "drop")
        self.assertEqual(report["decided_by"]["kind"], "policy")
        self.assertEqual(report["decided_by"]["chain"], "input")

    def test_regular_chain_return_not_affecting_base_policy(self):
        text = """\
table inet f {
    chain input {
        type filter hook input priority filter; policy drop;
        jump helper
        tcp dport 22 accept
    }
    chain helper {
        tcp dport 22 return
    }
}
"""
        report = explain(parse(text), make_flow(), "input")
        self.assertEqual(report["verdict"], "accept")
        self.assertEqual(report["trace"][1]["effect"], "return")


class TraceTests(unittest.TestCase):
    def test_flow_is_recorded(self):
        report = input_explain("accept")
        self.assertEqual(
            report["flow"],
            {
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
            },
        )
        self.assertEqual(report["hook"], "input")

    def test_warnings_are_copied_not_shared(self):
        ruleset = parse_ruleset(
            "table inet f {\n chain input {\n"
            "  type filter hook input priority filter; policy accept;\n"
            "  limit rate 1/second accept\n }\n}\n"
        )
        first = explain(ruleset, make_flow(), "input")
        count = len(first["warnings"])
        first["warnings"].append({"line": 0, "code": "x", "message": "y"})
        second = explain(ruleset, make_flow(), "input")
        self.assertEqual(len(ruleset.warnings) + 0, len(second["warnings"]))
        self.assertEqual(len(ruleset.warnings), count)
        self.assertEqual(second["warnings"][0]["code"], "unknown-statement")

    def test_trace_entries_have_all_fields(self):
        report = input_explain("drop")
        entry = report["trace"][0]
        self.assertEqual(
            sorted(entry), ["chain", "depth", "effect", "result", "rule", "table", "text"]
        )
        self.assertEqual(entry["table"], ["inet", "filter"])
        self.assertEqual(entry["chain"], "input")


if __name__ == "__main__":
    unittest.main()
