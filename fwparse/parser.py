"""Parse ``nft list ruleset`` text into a small, conservative model."""

from __future__ import annotations

from typing import Dict, List, NamedTuple, Optional, Tuple

from fwparse.errors import ParseError
from fwparse.model import (
    CT_STATES,
    PRIORITY_NAMES,
    PROTOCOLS,
    Chain,
    IntervalSet,
    IpSet,
    Match,
    Rule,
    Ruleset,
    Table,
)

ICMP_TYPES = {
    "echo-reply": 0,
    "destination-unreachable": 3,
    "source-quench": 4,
    "redirect": 5,
    "echo-request": 8,
    "router-advertisement": 9,
    "router-solicitation": 10,
    "time-exceeded": 11,
    "parameter-problem": 12,
    "timestamp-request": 13,
    "timestamp-reply": 14,
    "address-mask-request": 17,
    "address-mask-reply": 18,
}

SET_TYPES = ("ipv4_addr", "inet_service")


class Token(NamedTuple):
    text: str
    line: int
    quoted: bool = False


def tokenize(text: str, source: str = "") -> List[Token]:
    tokens: List[Token] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        i = 0
        while i < len(line):
            ch = line[i]
            if ch in " \t\r":
                i += 1
            elif ch == "#":
                break
            elif ch in "{};,":
                tokens.append(Token(ch, lineno))
                i += 1
            elif ch == '"':
                j = i + 1
                buf: List[str] = []
                while j < len(line) and line[j] != '"':
                    if line[j] == "\\" and j + 1 < len(line):
                        buf.append(line[j + 1])
                        j += 2
                    else:
                        buf.append(line[j])
                        j += 1
                if j >= len(line):
                    raise ParseError(lineno, "unterminated quoted string", source)
                tokens.append(Token("".join(buf), lineno, True))
                i = j + 1
            else:
                j = i
                while j < len(line) and line[j] not in ' \t\r{};,"#':
                    j += 1
                tokens.append(Token(line[i:j], lineno))
                i = j
        tokens.append(Token("\n", lineno))
    return tokens


def format_raw(tokens: List[Token]) -> str:
    parts: List[str] = []
    for token in tokens:
        if token.text == "\n":
            continue
        text = '"{}"'.format(token.text) if token.quoted else token.text
        if not parts:
            parts.append(text)
        elif token.text == ",":
            parts[-1] += ","
        else:
            parts.append(text)
    return " ".join(parts)


def parse_port(word: str, line: int) -> int:
    if not word.isdigit():
        raise ParseError(line, "unsupported port value {!r} (numeric ports only)".format(word))
    value = int(word)
    if not 0 <= value <= 65535:
        raise ParseError(line, "port {!r} is out of range".format(word))
    return value


def parse_port_word(word: str, line: int) -> Tuple[int, int]:
    if "-" in word:
        lo_text, hi_text = word.split("-", 1)
        lo = parse_port(lo_text, line)
        hi = parse_port(hi_text, line)
        if lo > hi:
            raise ParseError(line, "port range {!r} is reversed".format(word))
        return lo, hi
    value = parse_port(word, line)
    return value, value


def parse_icmp_type(word: str, line: int) -> int:
    if word in ICMP_TYPES:
        return ICMP_TYPES[word]
    if not word.isdigit():
        raise ParseError(line, "unsupported icmp type {!r}".format(word))
    value = int(word)
    if not 0 <= value <= 255:
        raise ParseError(line, "icmp type {!r} is out of range".format(word))
    return value


class Parser:
    def __init__(self, tokens: List[Token], source: str):
        self.tokens = tokens
        self.pos = 0
        self.source = source
        self.ruleset = Ruleset()

    # -- token helpers -------------------------------------------------
    def peek(self, offset: int = 0) -> Optional[Token]:
        index = self.pos + offset
        if 0 <= index < len(self.tokens):
            return self.tokens[index]
        return None

    def advance(self) -> Token:
        token = self.peek()
        if token is None:
            last_line = self.tokens[-1].line if self.tokens else 1
            raise ParseError(last_line, "unexpected end of input", self.source)
        self.pos += 1
        return token

    def error(self, token: Token, message: str) -> ParseError:
        return ParseError(token.line, message, self.source)

    def expect_literal(self, text: str, context: str) -> Token:
        token = self.advance()
        if token.text != text:
            raise self.error(token, "expected {!r} {}, got {!r}".format(text, context, token.text))
        return token

    def expect_word(self, context: str) -> Token:
        token = self.advance()
        if token.text in ("\n", "{", "}", ",", ";"):
            raise self.error(token, "expected {} , got {!r}".format(context, token.text))
        return token

    def skip_separators(self) -> None:
        while True:
            token = self.peek()
            if token is not None and token.text in ("\n", ";"):
                self.pos += 1
            else:
                return

    def warn(self, line: int, code: str, message: str, **extra: object) -> None:
        entry: Dict[str, object] = {"line": line, "code": code, "message": message}
        entry.update(extra)
        self.ruleset.warnings.append(entry)

    # -- grammar -------------------------------------------------------
    def parse(self) -> Ruleset:
        self.skip_separators()
        while self.peek() is not None:
            token = self.advance()
            if token.text != "table":
                raise self.error(token, "expected 'table', got {!r}".format(token.text))
            self.parse_table(token)
            self.skip_separators()
        return self.ruleset

    def parse_table(self, start: Token) -> None:
        family = self.expect_word("table family")
        name = self.expect_word("table name")
        self.expect_literal("{", "after table name")
        table = Table(family=family.text, name=name.text, line=start.line)
        self.ruleset.tables.append(table)
        sets: Dict[str, Tuple[str, List[str]]] = {}
        while True:
            self.skip_separators()
            token = self.peek()
            if token is None:
                raise ParseError(
                    start.line, "unterminated table {!r}".format(table.name), self.source
                )
            if token.text == "}":
                self.advance()
                return
            head = self.advance()
            if head.text == "chain":
                self.parse_chain(table, sets)
            elif head.text == "set":
                self.parse_set(sets)
            else:
                raise self.error(
                    head,
                    "unexpected {!r} in table (only chain and set blocks are supported)".format(
                        head.text
                    ),
                )

    def parse_set(self, sets: Dict[str, Tuple[str, List[str]]]) -> None:
        name_token = self.expect_word("set name")
        open_token = self.expect_literal("{", "after set name")
        statements: List[List[Token]] = []
        pending: List[Token] = []
        depth = 0
        while True:
            token = self.advance()
            if depth == 0 and token.text == "}":
                if pending:
                    statements.append(pending)
                break
            if token.text == "{":
                depth += 1
                pending.append(token)
                continue
            if token.text == "}":
                depth -= 1
                pending.append(token)
                continue
            if depth == 0 and token.text in ("\n", ";"):
                if pending:
                    statements.append(pending)
                    pending = []
                continue
            if token.text == "\n":
                continue
            pending.append(token)
        kind: Optional[str] = None
        elements: List[str] = []
        for statement in statements:
            head = statement[0].text
            if head == "type":
                if len(statement) < 2:
                    raise self.error(statement[0], "set type is missing")
                kind = statement[1].text
                if kind not in SET_TYPES:
                    self.warn(
                        statement[0].line,
                        "unsupported-set-type",
                        "set {!r} has unsupported type {!r}".format(name_token.text, kind),
                    )
            elif head == "elements":
                rest = statement[1:]
                if rest and rest[0].text == "=":
                    rest = rest[1:]
                if not rest or rest[0].text != "{":
                    raise self.error(
                        statement[0], "malformed elements in set {!r}".format(name_token.text)
                    )
                inner = rest[1:]
                closing = None
                for position, item in enumerate(inner):
                    if item.text == "}":
                        closing = position
                        break
                if closing is None:
                    raise self.error(
                        statement[0], "unterminated elements in set {!r}".format(name_token.text)
                    )
                elements = [item.text for item in inner[:closing] if item.text != ","]
            elif head == "flags":
                continue
            else:
                self.warn(
                    statement[0].line,
                    "unsupported-set-statement",
                    "set {!r}: unsupported statement {!r}".format(
                        name_token.text, format_raw(statement)
                    ),
                )
        if kind is None:
            raise self.error(open_token, "set {!r} has no type".format(name_token.text))
        sets[name_token.text] = (kind, elements)

    def parse_chain(self, table: Table, sets: Dict[str, Tuple[str, List[str]]]) -> None:
        name_token = self.expect_word("chain name")
        self.expect_literal("{", "after chain name")
        chain = Chain(
            name=name_token.text,
            table_family=table.family,
            table_name=table.name,
            line=name_token.line,
        )
        table.chains.append(chain)
        pending: List[Token] = []
        depth = 0

        def flush() -> None:
            if not pending:
                return
            statement = list(pending)
            del pending[:]
            self.chain_statement(chain, statement, sets)

        while True:
            token = self.peek()
            if token is None:
                raise ParseError(
                    chain.line, "unterminated chain {!r}".format(chain.name), self.source
                )
            self.pos += 1
            if depth == 0 and token.text == "}":
                flush()
                return
            if token.text == "{":
                depth += 1
                pending.append(token)
                continue
            if token.text == "}":
                depth -= 1
                pending.append(token)
                continue
            if depth == 0 and token.text in ("\n", ";"):
                flush()
                continue
            if token.text == "\n":
                continue
            pending.append(token)

    def chain_statement(
        self, chain: Chain, statement: List[Token], sets: Dict[str, Tuple[str, List[str]]]
    ) -> None:
        head = statement[0].text
        if head == "type":
            self.parse_chain_type(chain, statement)
        elif head == "policy":
            if len(statement) != 2 or statement[1].text not in ("accept", "drop"):
                raise self.error(
                    statement[0],
                    "expected 'policy accept' or 'policy drop', got {!r}".format(
                        format_raw(statement)
                    ),
                )
            chain.policy = statement[1].text
        else:
            index = len(chain.rules) + 1
            rule = self.parse_rule(statement, index, chain.name, sets)
            chain.rules.append(rule)

    def parse_chain_type(self, chain: Chain, statement: List[Token]) -> None:
        if len(statement) < 3 or statement[2].text != "hook":
            raise self.error(
                statement[0],
                "expected 'type <type> hook <hook> priority <priority>', got {!r}".format(
                    format_raw(statement)
                ),
            )
        chain.type = statement[1].text
        if len(statement) < 4:
            raise self.error(statement[0], "chain hook is missing")
        chain.hook = statement[3].text
        if len(statement) < 6 or statement[4].text != "priority":
            raise self.error(statement[0], "expected 'priority <value>'")
        rest = statement[5:]
        chain.priority = parse_priority(rest, statement[0].line, self.source)
        if len(rest) != 1 and not (len(rest) == 3 and rest[1].text in ("+", "-")):
            raise self.error(
                statement[0], "unsupported priority expression {!r}".format(format_raw(rest))
            )

    # -- rule parsing --------------------------------------------------
    def parse_rule(
        self,
        tokens: List[Token],
        index: int,
        chain_name: str,
        sets: Dict[str, Tuple[str, List[str]]],
    ) -> Rule:
        line = tokens[0].line
        raw = format_raw(tokens)
        matches: List[Match] = []

        def add_l4proto(proto: str) -> None:
            if not any(match.kind == "l4proto" for match in matches):
                matches.append(Match("l4proto", False, proto, proto))

        verdict = "continue"
        target: Optional[str] = None
        detail: Optional[str] = None
        i = 0

        def unknown_from(position: int, context: str) -> None:
            text = format_raw(tokens[position:])
            matches.append(Match("unknown", False, text, text))
            self.warn(
                tokens[position].line,
                "unknown-statement",
                "{} rule {}: unsupported statement {!r} (rule treated as never matching)".format(
                    chain_name, index, text
                ),
                chain=chain_name,
                rule=index,
            )

        while i < len(tokens):
            word = tokens[i].text
            if word in ("accept", "drop", "return", "continue"):
                verdict = word
                i += 1
                if i < len(tokens):
                    raise ParseError(
                        tokens[i].line,
                        "unexpected token {!r} after verdict (put counter/log/comment before the verdict)".format(
                            tokens[i].text
                        ),
                        self.source,
                    )
                break
            if word == "reject":
                verdict = "reject"
                if i + 1 < len(tokens):
                    detail = format_raw(tokens[i + 1 :])
                i = len(tokens)
                break
            if word in ("jump", "goto"):
                if i + 1 >= len(tokens):
                    raise ParseError(
                        line, "missing chain name after {!r}".format(word), self.source
                    )
                verdict = word
                target = tokens[i + 1].text
                if i + 2 < len(tokens):
                    raise ParseError(
                        line, "unexpected tokens after {} target".format(word), self.source
                    )
                i = len(tokens)
                break
            if word in ("iifname", "oifname", "iif", "oif"):
                kind = "iifname" if word in ("iifname", "iif") else "oifname"
                i += 1
                negated = False
                if i < len(tokens) and tokens[i].text == "!=":
                    negated = True
                    i += 1
                if i >= len(tokens):
                    raise ParseError(
                        line, "missing interface name after {!r}".format(word), self.source
                    )
                value = tokens[i].text
                i += 1
                matches.append(
                    Match(
                        kind,
                        negated,
                        value,
                        "{} {} {}".format(word, "!= " if negated else "", value),
                    )
                )
                continue
            if word == "ip":
                if i + 1 >= len(tokens):
                    raise ParseError(line, "incomplete 'ip' statement", self.source)
                sub = tokens[i + 1].text
                if sub in ("saddr", "daddr"):
                    kind = "saddr" if sub == "saddr" else "daddr"
                    i += 2
                    negated = False
                    if i < len(tokens) and tokens[i].text == "!=":
                        negated = True
                        i += 1
                    if i >= len(tokens):
                        raise ParseError(
                            line, "missing address after ip {}".format(sub), self.source
                        )
                    words, i = read_values(tokens, i, line, self.source)
                    values = resolve_ip_values(words, sets, line, self.source)
                    matches.append(
                        Match(
                            kind,
                            negated,
                            values,
                            "ip {} {}{}".format(
                                sub, "!= " if negated else "", " ".join(format_raw(words))
                            ),
                        )
                    )
                    continue
                if sub == "protocol":
                    i += 2
                    negated = False
                    if i < len(tokens) and tokens[i].text == "!=":
                        negated = True
                        i += 1
                    if i >= len(tokens):
                        raise ParseError(line, "missing protocol after ip protocol", self.source)
                    proto = tokens[i].text
                    if proto not in PROTOCOLS:
                        raise ParseError(
                            line,
                            "unsupported ip protocol {!r} (supported: {})".format(
                                proto, ", ".join(PROTOCOLS)
                            ),
                            self.source,
                        )
                    i += 1
                    matches.append(
                        Match(
                            "l4proto",
                            negated,
                            proto,
                            "ip protocol {} {}".format("!= " if negated else "", proto).strip(),
                        )
                    )
                    continue
                unknown_from(i, "ip")
                break
            if word == "meta":
                if i + 1 < len(tokens) and tokens[i + 1].text == "l4proto":
                    i += 2
                    negated = False
                    if i < len(tokens) and tokens[i].text == "!=":
                        negated = True
                        i += 1
                    if i >= len(tokens):
                        raise ParseError(line, "missing protocol after meta l4proto", self.source)
                    proto = tokens[i].text
                    if proto not in PROTOCOLS:
                        raise ParseError(
                            line,
                            "unsupported meta l4proto {!r} (supported: {})".format(
                                proto, ", ".join(PROTOCOLS)
                            ),
                            self.source,
                        )
                    i += 1
                    matches.append(
                        Match(
                            "l4proto",
                            negated,
                            proto,
                            "meta l4proto {} {}".format("!= " if negated else "", proto).strip(),
                        )
                    )
                    continue
                unknown_from(i, "meta")
                break
            if word in ("tcp", "udp"):
                if i + 1 < len(tokens) and tokens[i + 1].text in ("sport", "dport"):
                    kind = "sport" if tokens[i + 1].text == "sport" else "dport"
                    i += 2
                    negated = False
                    if i < len(tokens) and tokens[i].text == "!=":
                        negated = True
                        i += 1
                    if i >= len(tokens):
                        raise ParseError(
                            line, "missing port after {} {}".format(word, kind), self.source
                        )
                    words, i = read_values(tokens, i, line, self.source)
                    values = resolve_port_values(words, sets, line, self.source)
                    add_l4proto(word)
                    matches.append(
                        Match(
                            kind,
                            negated,
                            values,
                            "{} {} {}{}".format(
                                word, kind, "!= " if negated else "", " ".join(format_raw(words))
                            ),
                        )
                    )
                    continue
                unknown_from(i, word)
                break
            if word == "icmp":
                if i + 1 < len(tokens) and tokens[i + 1].text == "type":
                    i += 2
                    negated = False
                    if i < len(tokens) and tokens[i].text == "!=":
                        negated = True
                        i += 1
                    if i >= len(tokens):
                        raise ParseError(line, "missing icmp type", self.source)
                    words, i = read_values(tokens, i, line, self.source)
                    intervals = [
                        (parse_icmp_type(t.text, line), parse_icmp_type(t.text, line))
                        for t in words
                    ]
                    add_l4proto("icmp")
                    matches.append(
                        Match(
                            "icmp_type",
                            negated,
                            IntervalSet(intervals, [t.text for t in words]),
                            "icmp type {} {}".format(
                                "!= " if negated else "", " ".join(format_raw(words))
                            ).strip(),
                        )
                    )
                    continue
                unknown_from(i, word)
                break
            if word == "ct":
                if i + 1 < len(tokens) and tokens[i + 1].text == "state":
                    i += 2
                    negated = False
                    if i < len(tokens) and tokens[i].text == "!=":
                        negated = True
                        i += 1
                    if i >= len(tokens):
                        raise ParseError(line, "missing ct state value", self.source)
                    words, i = read_values(tokens, i, line, self.source)
                    states = [t.text.lower() for t in words]
                    for state in states:
                        if state not in CT_STATES:
                            raise ParseError(
                                line,
                                "unsupported ct state {!r} (supported: {})".format(
                                    state, ", ".join(CT_STATES)
                                ),
                                self.source,
                            )
                    matches.append(
                        Match(
                            "ct_state",
                            negated,
                            frozenset(states),
                            "ct state {} {}".format(
                                "!= " if negated else "", ",".join(states)
                            ).strip(),
                        )
                    )
                    continue
                unknown_from(i, word)
                break
            if word == "counter":
                i += 1
                if (
                    i + 1 < len(tokens)
                    and tokens[i].text == "packets"
                    and tokens[i + 1].text.isdigit()
                ):
                    i += 2
                    if (
                        i + 1 < len(tokens)
                        and tokens[i].text == "bytes"
                        and tokens[i + 1].text.isdigit()
                    ):
                        i += 2
                continue
            if word == "log":
                i += 1
                while i < len(tokens) and tokens[i].text in (
                    "prefix",
                    "level",
                    "flags",
                    "group",
                    "snaplen",
                ):
                    option = tokens[i].text
                    i += 1
                    if i >= len(tokens):
                        raise ParseError(
                            line, "missing value after log {}".format(option), self.source
                        )
                    i += 1
                continue
            if word == "comment":
                i += 1
                if i < len(tokens):
                    i += 1
                continue
            unknown_from(i, word)
            break

        return Rule(
            index=index,
            raw=raw,
            line=line,
            matches=matches,
            verdict=verdict,
            target=target,
            detail=detail,
        )


def parse_priority(tokens: List[Token], line: int, source: str) -> int:
    if not tokens:
        raise ParseError(line, "priority value is missing", source)
    if len(tokens) == 1:
        word = tokens[0].text
        if word in PRIORITY_NAMES:
            return PRIORITY_NAMES[word]
        try:
            return int(word)
        except ValueError:
            raise ParseError(line, "unsupported priority {!r}".format(word), source) from None
    if len(tokens) == 3 and tokens[1].text in ("+", "-") and tokens[2].text.isdigit():
        base_text = tokens[0].text
        if base_text in PRIORITY_NAMES:
            base = PRIORITY_NAMES[base_text]
        else:
            try:
                base = int(base_text)
            except ValueError:
                raise ParseError(
                    line, "unsupported priority {!r}".format(base_text), source
                ) from None
        offset = int(tokens[2].text)
        return base + offset if tokens[1].text == "+" else base - offset
    raise ParseError(
        line, "unsupported priority expression {!r}".format(format_raw(tokens)), source
    )


def read_values(tokens: List[Token], index: int, line: int, source: str) -> Tuple[List[Token], int]:
    token = tokens[index]
    if token.text == "{":
        items: List[Token] = []
        j = index + 1
        while j < len(tokens) and tokens[j].text != "}":
            if tokens[j].text == ",":
                j += 1
                continue
            items.append(tokens[j])
            j += 1
        if j >= len(tokens):
            raise ParseError(line, "unterminated set in rule", source)
        if not items:
            raise ParseError(line, "empty set in rule", source)
        return items, j + 1
    if token.text in ("}", ","):
        raise ParseError(line, "unexpected {!r} while reading a value".format(token.text), source)
    items = [token]
    j = index + 1
    while j < len(tokens) and tokens[j].text == ",":
        if j + 1 >= len(tokens) or tokens[j + 1].text in ("}", ","):
            raise ParseError(line, "missing value after ','", source)
        items.append(tokens[j + 1])
        j += 2
    return items, j


def resolve_ip_values(
    words: List[Token],
    sets: Dict[str, Tuple[str, List[str]]],
    line: int,
    source: str,
) -> IpSet:
    texts = [token.text for token in words]
    if len(texts) == 1 and texts[0].startswith("@"):
        name = texts[0][1:]
        if name not in sets:
            raise ParseError(line, "unknown set {!r}".format(texts[0]), source)
        kind, elements = sets[name]
        if kind != "ipv4_addr":
            raise ParseError(line, "set {!r} is not an ipv4_addr set".format(name), source)
        texts = elements
        if not texts:
            raise ParseError(line, "set {!r} is empty".format(name), source)
    try:
        return IpSet.from_cidrs(texts)
    except ValueError as exc:
        raise ParseError(line, str(exc), source) from exc


def resolve_port_values(
    words: List[Token],
    sets: Dict[str, Tuple[str, List[str]]],
    line: int,
    source: str,
) -> IntervalSet:
    texts = [token.text for token in words]
    if len(texts) == 1 and texts[0].startswith("@"):
        name = texts[0][1:]
        if name not in sets:
            raise ParseError(line, "unknown set {!r}".format(texts[0]), source)
        kind, elements = sets[name]
        if kind != "inet_service":
            raise ParseError(line, "set {!r} is not an inet_service set".format(name), source)
        texts = elements
        if not texts:
            raise ParseError(line, "set {!r} is empty".format(name), source)
    intervals = [parse_port_word(text, line) for text in texts]
    return IntervalSet(intervals, texts)


def parse_ruleset(text: str, source: str = "") -> Ruleset:
    tokens = tokenize(text, source)
    return Parser(tokens, source).parse()
