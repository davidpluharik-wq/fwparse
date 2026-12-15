"""Parser tests for nftables ruleset text."""

from __future__ import annotations

import unittest

from fwparse.errors import ParseError
from fwparse.model import IntervalSet, IpSet
from fwparse.parser import format_raw, parse_ruleset, tokenize
from tests.support import input_chain, input_ruleset, only_chain, parse

SIMPLE = """\
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif lo accept
    }
}
"""


class TokenizerTests(unittest.TestCase):
    def test_words_and_punctuation(self):
        tokens = tokenize('iif "eth 0" != lo { 80, 443 } # trailing\n')
        texts = [token.text for token in tokens]
        self.assertEqual(texts, ["iif", "eth 0", "!=", "lo", "{", "80", ",", "443", "}", "\n"])
        self.assertTrue(tokens[1].quoted)
        self.assertFalse(tokens[0].quoted)

    def test_comment_and_blank_line(self):
        tokens = tokenize("# only a comment\n\n")
        self.assertEqual([token.text for token in tokens], ["\n", "\n"])

    def test_unterminated_quote_is_parse_error(self):
        with self.assertRaises(ParseError) as ctx:
            tokenize('iif "eth0\n', source="x.nft")
        self.assertIn("unterminated quoted string", str(ctx.exception))
        self.assertEqual(ctx.exception.line, 1)

    def test_escaped_quote_inside_string(self):
        tokens = tokenize('log prefix "say \\"hi\\"" accept\n')
        self.assertEqual(tokens[2].text, 'say "hi"')
        self.assertTrue(tokens[2].quoted)

    def test_format_raw_quotes_and_commas(self):
        tokens = tokenize('tcp dport { 80, 443 } log prefix "web" accept\n')
        tokens = [token for token in tokens if token.text != "\n"]
        self.assertEqual(format_raw(tokens), 'tcp dport { 80, 443 } log prefix "web" accept')

    def test_format_raw_quotes_strings_with_spaces(self):
        tokens = [token for token in tokenize('iifname "eth 0" accept\n') if token.text != "\n"]
        self.assertEqual(format_raw(tokens), 'iifname "eth 0" accept')


class StructureTests(unittest.TestCase):
    def test_simple_ruleset(self):
        ruleset = parse(SIMPLE)
        self.assertEqual(len(ruleset.tables), 1)
        table = ruleset.tables[0]
        self.assertEqual((table.family, table.name, table.line), ("inet", "filter", 1))
        chain = only_chain(ruleset)
        self.assertEqual(chain.name, "input")
        self.assertEqual(chain.type, "filter")
        self.assertEqual(chain.hook, "input")
        self.assertEqual(chain.priority, 0)
        self.assertEqual(chain.policy, "drop")
        self.assertEqual(len(chain.rules), 1)
        rule = chain.rules[0]
        self.assertEqual(rule.index, 1)
        self.assertEqual(rule.raw, "iif lo accept")
        self.assertEqual(rule.verdict, "accept")
        self.assertEqual(rule.line, 4)
        self.assertEqual(ruleset.warnings, [])

    def test_empty_input(self):
        ruleset = parse("")
        self.assertEqual(ruleset.tables, [])

    def test_empty_table(self):
        ruleset = parse("table inet filter {\n}\n")
        self.assertEqual(len(ruleset.tables), 1)
        self.assertEqual(ruleset.tables[0].chains, [])

    def test_multiple_tables_and_chains(self):
        ruleset = parse(
            """\
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
    }
}
table inet filter {
    chain input {
        type filter hook input priority 0; policy accept;
    }
    chain output {
        type filter hook output priority 0; policy accept;
    }
}
"""
        )
        self.assertEqual(
            [(table.family, table.name) for table in ruleset.tables],
            [("ip", "nat"), ("inet", "filter")],
        )
        self.assertEqual(
            [chain.name for chain in ruleset.chains()],
            ["postrouting", "input", "output"],
        )
        self.assertEqual(ruleset.chains()[0].type, "nat")
        self.assertEqual(ruleset.chains()[0].priority, 100)

    def test_priority_symbols(self):
        for symbol, expected in (
            ("raw", -300),
            ("mangle", -150),
            ("dstnat", -100),
            ("filter", 0),
            ("security", 50),
            ("srcnat", 100),
        ):
            ruleset = parse(
                "table inet f {\n chain c {\n  type filter hook input priority SPEC;\n }\n}\n".replace(
                    "SPEC", symbol
                )
            )
            self.assertEqual(only_chain(ruleset).priority, expected)

    def test_priority_numeric_and_offsets(self):
        cases = [("10", 10), ("-150", -150), ("filter + 10", 10), ("mangle - 5", -155)]
        for text, expected in cases:
            ruleset = parse(
                "table inet f {\n chain c {\n  type filter hook input priority SPEC;\n }\n}\n".replace(
                    "SPEC", text
                )
            )
            self.assertEqual(only_chain(ruleset).priority, expected, text)

    def test_regular_chain_without_type(self):
        ruleset = parse("table inet f {\n chain helper {\n  tcp dport 22 accept\n  return\n }\n}\n")
        chain = only_chain(ruleset)
        self.assertIsNone(chain.type)
        self.assertIsNone(chain.hook)
        self.assertIsNone(chain.policy)
        self.assertEqual(len(chain.rules), 2)
        self.assertEqual(chain.rules[1].verdict, "return")

    def test_type_and_policy_on_separate_statements(self):
        ruleset = parse(
            "table inet f {\n chain c {\n"
            "  type filter hook forward priority filter;\n"
            "  policy drop;\n"
            "  accept\n }\n}\n"
        )
        chain = only_chain(ruleset)
        self.assertEqual(chain.type, "filter")
        self.assertEqual(chain.hook, "forward")
        self.assertEqual(chain.policy, "drop")
        self.assertEqual(len(chain.rules), 1)

    def test_rule_split_across_lines_with_set(self):
        ruleset = parse(
            """\
table inet f {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport {
            80,
            443
        } accept
    }
}
"""
        )
        rule = only_chain(ruleset).rules[0]
        self.assertEqual(rule.raw, "tcp dport { 80, 443 } accept")
        self.assertEqual(rule.verdict, "accept")


class ErrorTests(unittest.TestCase):
    def test_missing_table_keyword(self):
        with self.assertRaises(ParseError) as ctx:
            parse("chain input {\n}\n")
        self.assertIn("expected 'table'", str(ctx.exception))
        self.assertIn("test.nft:1:", str(ctx.exception))

    def test_unterminated_table(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n chain input {\n }\n")
        self.assertIn("unterminated table", str(ctx.exception))

    def test_unterminated_chain(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n chain input {\n accept\n")
        self.assertIn("unterminated chain", str(ctx.exception))

    def test_unexpected_table_statement(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n map m {\n }\n}\n")
        self.assertIn("unexpected 'map'", str(ctx.exception))

    def test_missing_brace_after_table_name(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f\n")
        self.assertIn("expected '{'", str(ctx.exception))

    def test_bad_policy(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n chain c {\n  policy reject;\n }\n}\n")
        self.assertIn("policy accept", str(ctx.exception))

    def test_chain_type_missing_hook(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n chain c {\n  type filter priority 0;\n }\n}\n")
        self.assertIn("hook", str(ctx.exception))

    def test_chain_type_missing_priority(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n chain c {\n  type filter hook input;\n }\n}\n")
        self.assertIn("priority", str(ctx.exception))

    def test_bad_priority(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n chain c {\n  type filter hook input priority soon;\n }\n}\n")
        self.assertIn("unsupported priority", str(ctx.exception))

    def test_token_after_accept(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("accept extra")
        self.assertIn("after verdict", str(ctx.exception))

    def test_jump_without_target(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("jump")
        self.assertIn("missing chain name", str(ctx.exception))

    def test_jump_with_extra_tokens(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("jump helper extra")
        self.assertIn("unexpected tokens", str(ctx.exception))

    def test_invalid_ip(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ip saddr 999.0.0.1 accept")
        self.assertIn("invalid IPv4 address", str(ctx.exception))

    def test_invalid_cidr_prefix(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ip saddr 10.0.0.0/33 accept")
        self.assertIn("prefix length", str(ctx.exception))

    def test_invalid_port(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("tcp dport 70000 accept")
        self.assertIn("out of range", str(ctx.exception))

    def test_named_service_port_rejected(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("tcp dport http accept")
        self.assertIn("numeric ports only", str(ctx.exception))

    def test_reversed_port_range(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("tcp dport 100-50 accept")
        self.assertIn("reversed", str(ctx.exception))

    def test_unsupported_protocol(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ip protocol gre accept")
        self.assertIn("unsupported ip protocol", str(ctx.exception))

    def test_unsupported_ct_state(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ct state bogus accept")
        self.assertIn("unsupported ct state", str(ctx.exception))

    def test_unterminated_set_in_rule(self):
        from fwparse.parser import read_values

        tokens = tokenize("tcp dport { 80, 443\n")
        tokens = [token for token in tokens if token.text != "\n"]
        with self.assertRaises(ParseError) as ctx:
            read_values(tokens, 2, 4, "test.nft")
        self.assertIn("unterminated set", str(ctx.exception))

    def test_empty_set_in_rule(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("tcp dport { } accept")
        self.assertIn("empty set", str(ctx.exception))

    def test_missing_value_after_comma(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ct state new,")
        self.assertIn("missing value after ','", str(ctx.exception))

    def test_incomplete_ip_statement(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ip")
        self.assertIn("incomplete 'ip' statement", str(ctx.exception))

    def test_missing_interface(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("iif")
        self.assertIn("missing interface name", str(ctx.exception))

    def test_missing_port_after_dport(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("tcp dport")
        self.assertIn("missing port", str(ctx.exception))

    def test_unterminated_quoted_string_in_ruleset(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset('comment "oops')
        self.assertIn("unterminated quoted string", str(ctx.exception))


class MatchTests(unittest.TestCase):
    def rule(self, text: str):
        return input_ruleset(text).chains()[0].rules[0]

    def test_interface_exact_and_negated(self):
        rule = self.rule('iifname != "eth0" accept')
        self.assertEqual(rule.verdict, "accept")
        self.assertEqual(len(rule.matches), 1)
        match = rule.matches[0]
        self.assertEqual((match.kind, match.negated, match.value), ("iifname", True, "eth0"))
        self.assertEqual(rule.raw, 'iifname != "eth0" accept')

    def test_short_interface_keywords(self):
        rule = self.rule("iif lo oif eth1 accept")
        self.assertEqual(
            [(m.kind, m.value) for m in rule.matches], [("iifname", "lo"), ("oifname", "eth1")]
        )
        self.assertEqual(rule.raw, "iif lo oif eth1 accept")

    def test_ip_single_and_cidr(self):
        rule = self.rule("ip saddr 10.0.0.1 ip daddr 192.168.1.0/24 accept")
        saddr, daddr = rule.matches
        self.assertEqual((saddr.kind, saddr.value.texts), ("saddr", ["10.0.0.1"]))
        self.assertEqual(saddr.value.intervals, [(0x0A000001, 0x0A000001)])
        self.assertEqual(daddr.kind, "daddr")
        self.assertEqual(daddr.value.intervals, [(0xC0A80100, 0xC0A801FF)])

    def test_ip_set_and_negation(self):
        rule = self.rule("ip saddr { 10.0.0.0/8, 192.168.0.0/16 } accept")
        match = rule.matches[0]
        self.assertFalse(match.negated)
        self.assertTrue(match.value.contains(0x0A010203))
        self.assertTrue(match.value.contains(0xC0A80101))
        self.assertFalse(match.value.contains(0x08080808))
        negated = self.rule("ip saddr != 10.0.0.0/8 accept")
        self.assertTrue(negated.matches[0].negated)
        self.assertTrue(negated.matches[0].value.contains(0x0A010203))

    def test_interface_wildcard_kept_verbatim(self):
        rule = self.rule('iifname "eth*" accept')
        self.assertEqual(rule.matches[0].value, "eth*")
        self.assertEqual(rule.raw, 'iifname "eth*" accept')

    def test_ip_protocol(self):
        rule = self.rule("ip protocol udp accept")
        self.assertEqual((rule.matches[0].kind, rule.matches[0].value), ("l4proto", "udp"))
        negated = self.rule("ip protocol != icmp accept")
        self.assertTrue(negated.matches[0].negated)

    def test_meta_l4proto(self):
        rule = self.rule("meta l4proto tcp accept")
        self.assertEqual((rule.matches[0].kind, rule.matches[0].value), ("l4proto", "tcp"))

    def test_tcp_dport_single_adds_proto(self):
        rule = self.rule("tcp dport 443 accept")
        self.assertEqual(
            [
                (m.kind, m.value if not isinstance(m.value, IntervalSet) else m.value.texts)
                for m in rule.matches
            ],
            [("l4proto", "tcp"), ("dport", ["443"])],
        )
        self.assertEqual(rule.matches[1].value.intervals, [(443, 443)])

    def test_udp_sport_range(self):
        rule = self.rule("udp sport 53-55 accept")
        self.assertEqual(rule.matches[0].value, "udp")
        self.assertEqual(rule.matches[1].kind, "sport")
        self.assertEqual(rule.matches[1].value.intervals, [(53, 55)])

    def test_port_set_with_mixed_range(self):
        rule = self.rule("tcp dport { 80, 443, 8000-8100 } accept")
        portset = rule.matches[1].value
        self.assertTrue(portset.contains(80))
        self.assertTrue(portset.contains(443))
        self.assertTrue(portset.contains(8050))
        self.assertFalse(portset.contains(81))

    def test_negated_port(self):
        rule = self.rule("tcp dport != 22 accept")
        self.assertTrue(rule.matches[1].negated)
        self.assertEqual(rule.raw, "tcp dport != 22 accept")

    def test_icmp_type_name_and_number(self):
        rule = self.rule("icmp type echo-request accept")
        self.assertEqual([m.kind for m in rule.matches], ["l4proto", "icmp_type"])
        self.assertEqual(rule.matches[0].value, "icmp")
        self.assertTrue(rule.matches[1].value.contains(8))
        numeric = self.rule("icmp type { 0, 8, 11 } accept")
        self.assertEqual(numeric.matches[1].value.intervals, [(0, 0), (8, 8), (11, 11)])

    def test_ip_protocol_icmp_plus_icmp_type_no_duplicate_proto(self):
        rule = self.rule("ip protocol icmp icmp type echo-request accept")
        self.assertEqual([m.kind for m in rule.matches], ["l4proto", "icmp_type"])

    def test_ct_state_comma_list(self):
        rule = self.rule("ct state established,related accept")
        match = rule.matches[0]
        self.assertEqual(match.kind, "ct_state")
        self.assertEqual(match.value, frozenset({"established", "related"}))
        self.assertFalse(match.negated)
        self.assertEqual(rule.raw, "ct state established, related accept")

    def test_ct_state_braces_and_negation(self):
        rule = self.rule("ct state != { new, invalid } accept")
        self.assertTrue(rule.matches[0].negated)
        self.assertEqual(rule.matches[0].value, frozenset({"new", "invalid"}))

    def test_counter_with_packets_and_bytes(self):
        rule = self.rule("tcp dport 80 counter packets 12 bytes 345 accept")
        self.assertEqual(rule.verdict, "accept")
        self.assertEqual(rule.matches[1].value.texts, ["80"])
        self.assertTrue(rule.raw.endswith("accept"))

    def test_log_options_and_comment(self):
        rule = self.rule('tcp dport 22 log prefix "in: " level info comment "ssh" accept')
        self.assertEqual(rule.verdict, "accept")
        self.assertEqual(len(rule.matches), 2)

    def test_reject_with_detail(self):
        rule = self.rule("tcp dport 23 reject with icmpx type admin-prohibited")
        self.assertEqual(rule.verdict, "reject")
        self.assertEqual(rule.detail, "with icmpx type admin-prohibited")
        plain = self.rule("drop")
        self.assertEqual((plain.verdict, plain.detail), ("drop", None))

    def test_return_continue_accept_drop(self):
        ruleset = input_ruleset("return", "continue", "accept", "drop")
        self.assertEqual(
            [rule.verdict for rule in ruleset.chains()[0].rules],
            ["return", "continue", "accept", "drop"],
        )

    def test_jump_and_goto(self):
        ruleset = input_ruleset("jump helper", "goto helper")
        jump, goto = ruleset.chains()[0].rules
        self.assertEqual((jump.verdict, jump.target), ("jump", "helper"))
        self.assertEqual((goto.verdict, goto.target), ("goto", "helper"))

    def test_unknown_statement_absorbs_rest_with_warning(self):
        ruleset = input_ruleset("limit rate 5/second accept")
        rule = ruleset.chains()[0].rules[0]
        self.assertTrue(rule.has_unknown)
        self.assertEqual(rule.verdict, "continue")
        self.assertEqual(rule.matches[0].kind, "unknown")
        self.assertEqual(len(ruleset.warnings), 1)
        warning = ruleset.warnings[0]
        self.assertEqual(warning["code"], "unknown-statement")
        self.assertEqual(warning["chain"], "input")
        self.assertEqual(warning["rule"], 1)
        self.assertIn("limit rate 5/second accept", warning["message"])

    def test_unknown_substatement_of_ip(self):
        ruleset = input_ruleset("ip ttl 1 accept")
        rule = ruleset.chains()[0].rules[0]
        self.assertTrue(rule.has_unknown)
        self.assertEqual(rule.matches[0].value, "ip ttl 1 accept")

    def test_unknown_after_clean_matches(self):
        ruleset = input_ruleset("tcp dport 80 limit rate 5/minute accept")
        rule = ruleset.chains()[0].rules[0]
        self.assertEqual([m.kind for m in rule.matches], ["l4proto", "dport", "unknown"])
        self.assertEqual(rule.verdict, "continue")

    def test_unknown_tcp_substatement(self):
        ruleset = input_ruleset("tcp flags syn accept")
        rule = ruleset.chains()[0].rules[0]
        self.assertTrue(rule.has_unknown)
        self.assertEqual(rule.matches[0].value, "tcp flags syn accept")


class SetTests(unittest.TestCase):
    def test_named_ip_set(self):
        ruleset = parse(
            """\
table inet f {
    set trusted {
        type ipv4_addr
        elements = { 10.0.0.1, 10.0.0.2 }
    }
    chain input {
        type filter hook input priority filter; policy accept;
        ip saddr @trusted accept
    }
}
"""
        )
        match = only_chain(ruleset).rules[0].matches[0]
        self.assertIsInstance(match.value, IpSet)
        self.assertTrue(match.value.contains(0x0A000001))
        self.assertFalse(match.value.contains(0x0A000003))

    def test_named_port_set(self):
        ruleset = parse(
            """\
table inet f {
    set web_ports {
        type inet_service
        flags interval
        elements = { 80, 443, 8000-8100 }
    }
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport @web_ports accept
    }
}
"""
        )
        match = only_chain(ruleset).rules[0].matches[1]
        self.assertEqual(match.value.intervals, [(80, 80), (443, 443), (8000, 8100)])
        self.assertEqual(ruleset.warnings, [])

    def test_unknown_set_reference(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ip saddr @missing accept")
        self.assertIn("unknown set", str(ctx.exception))

    def test_wrong_set_type_for_address(self):
        ruleset_text = """\
table inet f {
    set ports {
        type inet_service
        elements = { 80 }
    }
    chain input {
        type filter hook input priority filter; policy accept;
        ip saddr @ports accept
    }
}
"""
        with self.assertRaises(ParseError) as ctx:
            parse(ruleset_text)
        self.assertIn("not an ipv4_addr set", str(ctx.exception))

    def test_wrong_set_type_for_port(self):
        ruleset_text = """\
table inet f {
    set hosts {
        type ipv4_addr
        elements = { 10.0.0.1 }
    }
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport @hosts accept
    }
}
"""
        with self.assertRaises(ParseError) as ctx:
            parse(ruleset_text)
        self.assertIn("not an inet_service set", str(ctx.exception))

    def test_unsupported_set_type_warns(self):
        ruleset = parse(
            """\
table inet f {
    set macs {
        type ether_addr
        elements = { 00:11:22:33:44:55 }
    }
}
"""
        )
        self.assertEqual([w["code"] for w in ruleset.warnings], ["unsupported-set-type"])
        self.assertEqual(ruleset.tables[0].chains, [])

    def test_unsupported_set_statement_warns(self):
        ruleset = parse(
            """\
table inet f {
    set hosts {
        type ipv4_addr
        timeout 1h
        elements = { 10.0.0.1 }
    }
}
"""
        )
        self.assertEqual([w["code"] for w in ruleset.warnings], ["unsupported-set-statement"])
        self.assertIn("timeout 1h", ruleset.warnings[0]["message"])

    def test_set_without_type_is_error(self):
        with self.assertRaises(ParseError) as ctx:
            parse("table inet f {\n set hosts {\n  elements = { 10.0.0.1 }\n }\n}\n")
        self.assertIn("has no type", str(ctx.exception))

    def test_set_without_elements_is_error(self):
        with self.assertRaises(ParseError) as ctx:
            input_ruleset("ip saddr @empty accept")
        # The reference check fires first; now define an empty set explicitly.
        self.assertIn("unknown set", str(ctx.exception))
        with self.assertRaises(ParseError) as ctx:
            parse(
                "table inet f {\n set empty {\n  type ipv4_addr\n }\n"
                " chain input {\n  type filter hook input priority filter; policy accept;\n"
                "  ip saddr @empty accept\n }\n}\n"
            )
        self.assertIn("is empty", str(ctx.exception))

    def test_set_interval_element_unsupported_for_ip(self):
        with self.assertRaises(ParseError) as ctx:
            parse(
                "table inet f {\n set lan {\n  type ipv4_addr\n"
                "  elements = { 10.0.0.0-10.0.0.255 }\n }\n"
                " chain input {\n  type filter hook input priority filter; policy accept;\n"
                "  ip saddr @lan accept\n }\n}\n"
            )
        self.assertIn("invalid", str(ctx.exception))


class StringRoundTripTests(unittest.TestCase):
    def test_rule_lines_are_format_stable(self):
        rules = [
            "iif lo accept",
            "ct state established, related accept",
            "ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport 8080 accept",
            'iifname != "eth0" drop',
            'counter comment "fall through" drop',
            "jump helper",
        ]
        chain = input_chain(input_ruleset(*rules))
        self.assertEqual([rule.raw for rule in chain.rules], rules)

    def test_parse_ruleset_source_in_errors(self):
        with self.assertRaises(ParseError) as ctx:
            parse_ruleset("table inet f {\n chain c {\n  jump\n }\n}\n", source="rules.nft")
        self.assertIn("rules.nft:3:", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
