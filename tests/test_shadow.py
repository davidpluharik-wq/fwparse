"""Shadow and duplicate rule detection tests."""

from __future__ import annotations

import unittest

from fwparse.shadow import analyze_ruleset, rule_constraints, rule_signature
from tests.support import input_ruleset, parse


def analyze(*rules: str, policy: str = "accept") -> dict:
    return analyze_ruleset(input_ruleset(*rules, policy=policy))


def codes(report: dict):
    return [
        (finding["code"], finding["rule"], finding["shadowed_by"]) for finding in report["findings"]
    ]


class BasicShadowTests(unittest.TestCase):
    def test_unconditional_accept_shadows_later_rules(self):
        report = analyze("accept", "tcp dport 22 accept", "drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])
        first = report["findings"][0]
        self.assertEqual(first["chain"], "input")
        self.assertEqual(first["table"], ["inet", "filter"])
        self.assertEqual(first["text"], "tcp dport 22 accept")
        self.assertIn("rule 2 is shadowed by earlier rule 1", first["message"])
        self.assertIsNone(first["duplicate_of"])

    def test_unconditional_drop_shadows_later(self):
        report = analyze("drop", "tcp dport 22 accept")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_unrelated_rule_not_shadowed(self):
        report = analyze("tcp dport 22 accept", "tcp dport 80 accept")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"], {"total": 0, "shadowed": 0, "duplicate": 0})

    def test_policy_does_not_shadow(self):
        report = analyze("tcp dport 80 accept", policy="drop")
        self.assertEqual(report["findings"], [])

    def test_zero_rules(self):
        report = analyze(policy="drop")
        self.assertEqual(report["findings"], [])

    def test_counter_comment_before_verdict_does_not_change_shadowing(self):
        report = analyze("accept", 'counter comment "never" drop')
        self.assertEqual(codes(report), [("shadowed", 2, 1)])


class AddressTests(unittest.TestCase):
    def test_cidr_containment(self):
        report = analyze(
            "ip saddr 10.0.0.0/8 accept",
            "ip saddr 10.1.0.0/16 accept",
            "ip saddr 10.1.2.3 accept",
            "ip saddr 11.0.0.0/8 accept",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])

    def test_narrower_rule_does_not_shadow_wider(self):
        report = analyze("ip saddr 10.1.0.0/16 accept", "ip saddr 10.0.0.0/8 accept")
        self.assertEqual(report["findings"], [])

    def test_destination_and_source_are_different_dimensions(self):
        report = analyze("ip saddr 10.0.0.0/8 accept", "ip daddr 10.0.0.0/8 accept")
        self.assertEqual(report["findings"], [])

    def test_daddr_containment(self):
        report = analyze("ip daddr 192.168.0.0/16 drop", "ip daddr 192.168.1.0/24 accept")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_address_set_containment(self):
        report = analyze(
            "ip saddr { 10.0.0.0/8, 192.168.0.0/16 } accept",
            "ip saddr 10.1.0.0/16 accept",
            "ip saddr 172.16.0.0/12 accept",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_negated_address(self):
        covered = analyze("ip saddr != 10.0.0.0/8 accept", "ip saddr 192.168.0.0/16 accept")
        self.assertEqual(codes(covered), [("shadowed", 2, 1)])
        not_covered = analyze("ip saddr != 10.0.0.0/8 accept", "ip saddr 10.1.0.0/16 accept")
        self.assertEqual(not_covered["findings"], [])

    def test_positive_universe_covers_negated(self):
        report = analyze("ip saddr 0.0.0.0/0 accept", "ip saddr != 10.0.0.0/8 drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_positive_specific_does_not_cover_negated(self):
        report = analyze("ip saddr 10.0.0.0/8 accept", "ip saddr != 10.0.0.0/8 drop")
        self.assertEqual(report["findings"], [])

    def test_both_negated_complement_containment(self):
        # An earlier rule that excludes a larger block allows a smaller set.
        covered = analyze("ip saddr != 10.0.0.0/16 accept", "ip saddr != 10.0.0.0/8 drop")
        self.assertEqual(codes(covered), [("shadowed", 2, 1)])
        not_covered = analyze("ip saddr != 10.0.0.0/8 accept", "ip saddr != 10.0.0.0/16 drop")
        self.assertEqual(not_covered["findings"], [])


class PortTests(unittest.TestCase):
    def test_range_covers_single_and_subrange(self):
        report = analyze(
            "tcp dport 1000-2000 accept",
            "tcp dport 1500 accept",
            "tcp dport 1200-1300 accept",
            "tcp dport 2001 accept",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])

    def test_single_does_not_cover_range(self):
        report = analyze("tcp dport 1500 accept", "tcp dport 1000-2000 accept")
        self.assertEqual(report["findings"], [])

    def test_port_set_containment(self):
        report = analyze(
            "tcp dport { 22, 80, 443, 8000-8100 } accept",
            "tcp dport 443 accept",
            "tcp dport 8050 accept",
            "tcp dport 22-23 accept",
            "tcp dport 9000 accept",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])

    def test_sport_and_dport_are_different_dimensions(self):
        report = analyze("tcp dport 22 accept", "tcp sport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_protocol_mismatch_does_not_shadow(self):
        report = analyze("tcp dport 22 accept", "udp dport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_l4proto_rule_shadows_port_rule(self):
        report = analyze("ip protocol tcp accept", "tcp dport 22 accept")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_port_rule_does_not_shadow_l4proto_rule(self):
        report = analyze("tcp dport 22 accept", "ip protocol tcp accept")
        self.assertEqual(report["findings"], [])

    def test_negated_port_covers_specific_port(self):
        report = analyze("tcp dport != 22 accept", "tcp dport 23 accept")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_negated_port_does_not_cover_excluded(self):
        report = analyze("tcp dport != 22 accept", "tcp dport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_negated_range_and_single(self):
        report = analyze("tcp dport != 25 accept", "tcp dport != 20-30 drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])
        reverse = analyze("tcp dport != 20-30 accept", "tcp dport != 25 drop")
        self.assertEqual(reverse["findings"], [])

    def test_negated_port_covers_negated_range_only_when_complement_subset(self):
        report = analyze("tcp dport != 20-30 accept", "tcp dport { 23, 24 } drop")
        self.assertEqual(report["findings"], [])


class ProtocolAndStateTests(unittest.TestCase):
    def test_ct_state_superset(self):
        report = analyze(
            "ct state established,related accept",
            "ct state established drop",
            "ct state new drop",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_ct_state_negation(self):
        covered = analyze("ct state != new accept", "ct state established drop")
        self.assertEqual(codes(covered), [("shadowed", 2, 1)])
        not_covered = analyze("ct state != new accept", "ct state new drop")
        self.assertEqual(not_covered["findings"], [])

    def test_ct_state_positive_does_not_cover_negation(self):
        report = analyze("ct state new accept", "ct state != established drop")
        self.assertEqual(report["findings"], [])

    def test_meta_l4proto_and_ip_protocol_share_constraint(self):
        report = analyze("meta l4proto tcp accept", "ip protocol tcp drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_icmp_type_containment(self):
        report = analyze(
            "icmp type { echo-request, echo-reply } accept",
            "icmp type echo-request drop",
            "icmp type time-exceeded drop",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_negated_icmp_type(self):
        report = analyze("icmp type != echo-request accept", "icmp type echo-reply drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_icmp_rule_does_not_shadow_tcp_rule(self):
        report = analyze("icmp type echo-request accept", "tcp dport 22 accept")
        self.assertEqual(report["findings"], [])


class InterfaceTests(unittest.TestCase):
    def test_wildcard_covers_specific(self):
        report = analyze(
            'iifname "eth*" accept',
            "iif eth0 drop",
            'iifname "eth1*" drop',
            'iifname "lan*" drop',
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])

    def test_specific_does_not_cover_wildcard(self):
        report = analyze("iif eth0 accept", 'iifname "eth*" drop')
        self.assertEqual(report["findings"], [])

    def test_universal_wildcard(self):
        report = analyze('iifname "*" accept', "iif eth0 drop", 'iifname "eth*" drop')
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])

    def test_exact_repeated(self):
        report = analyze("oif eth1 accept", "oif eth1 drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_in_and_out_are_different_dimensions(self):
        report = analyze("iif eth0 accept", "oif eth0 drop")
        self.assertEqual(report["findings"], [])

    def test_negated_interfaces_conservative(self):
        identical = analyze('iifname != "eth0" accept', 'iif != "eth0" drop')
        self.assertEqual(codes(identical), [("shadowed", 2, 1)])
        conservative = analyze('iifname != "eth0" accept', "iif eth1 drop")
        self.assertEqual(conservative["findings"], [])
        universal = analyze('iifname "*" accept', 'iifname != "eth0" drop')
        self.assertEqual(codes(universal), [("shadowed", 2, 1)])


class CombinedTests(unittest.TestCase):
    def test_extra_dimensions(self):
        report = analyze(
            "ip saddr 10.0.0.0/8 tcp dport 22 accept",
            "tcp dport 22 drop",
            "ip saddr 10.1.0.0/16 tcp dport 22 drop",
            "ip saddr 10.1.0.0/16 tcp dport 80 drop",
            "udp dport 22 drop",
        )
        self.assertEqual(codes(report), [("shadowed", 3, 1)])

    def test_candidate_missing_dimension_not_covered(self):
        report = analyze(
            "ip saddr 10.0.0.0/8 tcp dport 22 accept",
            "tcp dport 22 drop",
        )
        self.assertEqual(report["findings"], [])

    def test_candidate_with_extra_dimension_is_covered(self):
        report = analyze(
            "tcp dport 22 accept",
            "ip saddr 10.0.0.0/8 tcp dport 22 drop",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_all_five_dimensions(self):
        report = analyze(
            "ip saddr 10.0.0.0/8 ip daddr 192.168.0.0/16 tcp dport 443 "
            'ct state new iifname "eth*" accept',
            "iif eth0 ip saddr 10.1.2.3 ip daddr 192.168.1.5 tcp dport 443 ct state new drop",
        )
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_l4proto_plus_port_negation(self):
        report = analyze(
            "tcp dport != 22 accept",
            "tcp dport != 22 udp dport 53 drop",
        )
        self.assertEqual(report["findings"], [])


class DuplicateAndNonTerminalTests(unittest.TestCase):
    def test_duplicate_non_terminal_rules(self):
        report = analyze("counter tcp dport 80", "tcp dport 80 counter")
        self.assertEqual(codes(report), [("duplicate", 2, None)])
        finding = report["findings"][0]
        self.assertEqual(finding["duplicate_of"], 1)
        self.assertIn("rule 2 duplicates earlier rule 1", finding["message"])

    def test_duplicate_return_and_jump(self):
        report = analyze("return", "return", "jump helper", "jump helper")
        self.assertEqual(codes(report), [("duplicate", 2, None), ("duplicate", 4, None)])
        self.assertEqual(report["findings"][1]["duplicate_of"], 3)

    def test_terminal_duplicates_are_reported_as_shadowed(self):
        report = analyze("tcp dport 22 accept", "tcp dport 22 accept")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_same_matches_different_verdict_is_shadowed(self):
        report = analyze("tcp dport 22 accept", "tcp dport 22 drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1)])

    def test_jump_does_not_shadow(self):
        report = analyze("jump helper", "tcp dport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_goto_does_not_shadow(self):
        report = analyze("goto helper", "tcp dport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_return_does_not_shadow(self):
        report = analyze("return", "tcp dport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_continue_does_not_shadow(self):
        report = analyze("continue", "tcp dport 22 accept")
        self.assertEqual(report["findings"], [])

    def test_unknown_rules_are_never_flagged(self):
        report = analyze(
            "limit rate 5/second accept",
            "limit rate 5/second accept",
            "tcp dport 22 accept",
        )
        self.assertEqual(codes(report), [])

    def test_shadowed_rule_still_shadows_later_rules(self):
        report = analyze("drop", "tcp dport 22 accept", "tcp dport 22 drop")
        self.assertEqual(codes(report), [("shadowed", 2, 1), ("shadowed", 3, 1)])

    def test_duplicate_detection_respects_protocol(self):
        report = analyze("tcp dport 22", "udp dport 22")
        self.assertEqual(report["findings"], [])

    def test_duplicate_detection_respects_negation(self):
        report = analyze("tcp dport 22", "tcp dport != 22")
        self.assertEqual(report["findings"], [])


class StructureTests(unittest.TestCase):
    def test_chain_isolation(self):
        ruleset = parse(
            """\
table inet f {
    chain input {
        type filter hook input priority filter; policy accept;
        accept
    }
    chain output {
        type filter hook output priority filter; policy accept;
        tcp dport 22 drop
    }
}
"""
        )
        report = analyze_ruleset(ruleset)
        self.assertEqual(report["findings"], [])

    def test_regular_chains_are_checked(self):
        ruleset = parse(
            """\
table inet f {
    chain input {
        type filter hook input priority filter; policy accept;
        jump helper
    }
    chain helper {
        ip saddr 10.0.0.0/8 accept
        ip saddr 10.1.0.0/16 drop
    }
}
"""
        )
        report = analyze_ruleset(ruleset)
        self.assertEqual(
            [(f["chain"], f["code"], f["rule"], f["shadowed_by"]) for f in report["findings"]],
            [("helper", "shadowed", 2, 1)],
        )

    def test_table_isolation_and_table_name_in_finding(self):
        ruleset = parse(
            """\
table ip one {
    chain input {
        type filter hook input priority filter; policy accept;
        accept
        tcp dport 22 drop
    }
}
table inet two {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 22 drop
    }
}
"""
        )
        report = analyze_ruleset(ruleset)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["table"], ["ip", "one"])
        self.assertEqual(report["summary"], {"total": 1, "shadowed": 1, "duplicate": 0})

    def test_summary_counts(self):
        report = analyze("jump helper", "jump helper", "return", "return", "accept", "drop")
        self.assertEqual(report["summary"], {"total": 3, "shadowed": 1, "duplicate": 2})

    def test_independent_chains_findings_in_declaration_order(self):
        ruleset = parse(
            """\
table inet f {
    chain b {
        tcp dport 22 accept
        tcp dport 22 accept
    }
    chain a {
        drop
        accept
    }
}
"""
        )
        report = analyze_ruleset(ruleset)
        self.assertEqual(
            [(f["chain"], f["rule"]) for f in report["findings"]], [("b", 2), ("a", 2)]
        )

    def test_rule_constraints_rejects_unknown_and_duplicate_dimensions(self):
        ruleset = input_ruleset(
            "limit rate 1/minute accept",
            "ip saddr 10.0.0.1 ip saddr 10.0.0.2 accept",
            "ip saddr 10.0.0.1 tcp dport 22 accept",
        )
        rules = ruleset.chains()[0].rules
        self.assertIsNone(rule_constraints(rules[0]))
        self.assertIsNone(rule_constraints(rules[1]))
        self.assertEqual(sorted(rule_constraints(rules[2])), ["dport", "l4proto", "saddr"])

    def test_rule_signature(self):
        ruleset = input_ruleset("tcp dport 22 accept", "udp dport 22 accept")
        first, second = ruleset.chains()[0].rules
        self.assertNotEqual(rule_signature(first), rule_signature(second))
        self.assertEqual(rule_signature(first), rule_signature(first))
        unknown_rules = input_ruleset("limit rate 1/minute accept")
        self.assertIsNone(rule_signature(unknown_rules.chains()[0].rules[0]))


if __name__ == "__main__":
    unittest.main()
