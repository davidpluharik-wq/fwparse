# fwparse

[![CI](https://github.com/davidpluharik-wq/fwparse/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/fwparse/actions/workflows/ci.yml)

Explain an nftables ruleset offline: trace which rule decides a flow, flag shadowed or
unreachable rules, and summarize tables, chains and hooks. Python 3.9+, zero runtime
dependencies, standard library only.

Firewall debugging usually means guessing why a packet was dropped. `fwparse` reads the
text produced by `nft list ruleset` (saved from a host, a backup or a config repository)
and answers concrete questions without touching a kernel or the network:

- **Which rule accepts or drops this flow?** `fwparse explain` walks the filter chains in
  priority order and prints every rule it evaluates, the deciding rule and the verdict.
- **Which rules can never match?** `fwparse shadow` finds rules covered by an earlier
  terminal rule and rules that duplicate an earlier rule.
- **What is in this ruleset?** `fwparse summary` lists tables, chains, hooks, priorities,
  policies and rule counts, plus warnings for statements outside the supported subset.

## What it does

- **Parses `nft list ruleset` output** — tables (`inet`, `ip`, `ip6`, `bridge`, `netdev`),
  chains with `type`/`hook`/`priority`/`policy`, regular chains, rules, comments, quoted
  strings, anonymous sets, ranges, negations, `counter` values, `log` options and named
  `ipv4_addr`/`inet_service` sets.
- **Traces a flow** — protocol, source and destination address, optional ports, input and
  output interface, conntrack state and ICMP type, against the filter chains attached to
  the selected hook (`input` by default, or `output`/`forward`).
- **Follows chain flow** — first matching rule wins; `jump` and `goto` evaluate a target
  chain and continue after the call when it returns without a verdict; `return` leaves
  the current chain; base chains apply their policy when rules end; accepted packets in
  one base chain still pass through later base chains, so a later policy drop can still
  drop the packet.
- **Finds dead rules conservatively** — a rule is reported `shadowed` only when an earlier
  terminal rule's match set is provably a superset of the candidate's, using interval
  arithmetic for IPv4 CIDRs and port/ICMP ranges, set containment for protocols, states
  and interfaces, and proper negation handling. Identical earlier rules that are not
  terminal are reported as `duplicate`.
- **Stays honest about the unsupported parts of the language** — statements outside the
  supported subset are kept in the rule text, produce an `unknown-statement` warning, and
  are treated as never matching (so `explain` never invents a match for a condition it
  does not understand, and `shadow` never claims to prove anything about such a rule).

## Quick start

The two synthetic example files in `examples/` are checked by `tools/make_demo.py --check`:

```console
$ fwparse summary examples/host.nft
table inet filter: 3 chains, 11 rules
  chain input: type filter hook input priority filter (0), policy drop, 8 rules
  chain helper: regular chain, 2 rules
  chain forward: type filter hook forward priority filter (0), policy accept, 1 rule
warnings: 1
  line 16: unknown-statement: input rule 7: unsupported statement 'limit rate 5/second accept' (rule treated as never matching)
```

An SSH connection from an allowed management network is accepted by rule 3:

```console
$ fwparse explain examples/host.nft --proto tcp --src 203.0.113.10 --sport 41234 --dst 198.51.100.5 --dport 22 --iif eth0
flow: tcp 203.0.113.10:41234 -> 198.51.100.5:22 iif eth0 oif - ct-state - icmp-type - hook input
table inet filter chain input:
  1. no match iif lo accept
  2. no match ct state established, related accept
  3. match    ip saddr 203.0.113.0/24 tcp dport 22 accept => accept
verdict: accept
decided by: table inet filter chain input rule 3 'ip saddr 203.0.113.0/24 tcp dport 22 accept'
warnings: 1
  line 16: unknown-statement: input rule 7: unsupported statement 'limit rate 5/second accept' (rule treated as never matching)
```

A packet to port 23 falls through to the final `drop` rule, so the command exits 1:

```console
$ fwparse explain examples/host.nft --proto tcp --src 198.51.100.7 --sport 40000 --dst 198.51.100.5 --dport 23 --iif eth0
flow: tcp 198.51.100.7:40000 -> 198.51.100.5:23 iif eth0 oif - ct-state - icmp-type - hook input
table inet filter chain input:
  1. no match iif lo accept
  2. no match ct state established, related accept
  3. no match ip saddr 203.0.113.0/24 tcp dport 22 accept
  4. no match ip saddr 203.0.113.0/24 tcp dport 22 accept
  5. no match tcp dport @web_ports accept
  6. no match ip protocol icmp icmp type echo-request accept
  7. unknown  limit rate 5/second accept
  8. match    counter comment "fall through" drop => drop
verdict: drop
decided by: table inet filter chain input rule 8 'counter comment "fall through" drop'
warnings: 1
  line 16: unknown-statement: input rule 7: unsupported statement 'limit rate 5/second accept' (rule treated as never matching)
```

Rule 4 repeats rule 3, so `shadow` flags it and exits 1:

```console
$ fwparse shadow examples/host.nft
shadowed   input rule 4 (shadowed by rule 3): ip saddr 203.0.113.0/24 tcp dport 22 accept
findings: 1 (shadowed=1, duplicate=0)
```

## Install

Requires Python 3.9 or newer. No third-party runtime dependencies.

```sh
python -m pip install .
fwparse --version   # fwparse 0.1.0
```

Or run from a checkout without installing:

```sh
python -m fwparse --version
```

## Supported nftables subset

`fwparse` is a deliberate subset parser, not a validator of the full nft grammar.

### Structure

- `table <family> <name> { ... }` blocks with `chain <name> { ... }` and `set <name> { ... }`.
- Chain declarations: `type <type> hook <hook> priority <priority>; policy accept|drop;`.
  Symbolic priorities `raw` (-300), `mangle` (-150), `dstnat` (-100), `filter` (0),
  `security` (50) and `srcnat` (100) are understood, as are integers and
  `symbol + N` / `symbol - N` offsets.
- Regular chains (no `type` line), and chains whose type is not `filter`, are parsed and
  included in `summary` and `shadow`; `explain` only walks `filter` base chains attached
  to the requested hook.
- Comments (`# ...`), quoted strings with backslash escapes, and rules split over several
  lines while inside a brace set.

### Match conditions

| Condition | Accepted forms |
| --- | --- |
| Interfaces | `iif` / `oif` / `iifname` / `oifname`, exact or quoted wildcard with `*`, optional `!=` before the value |
| IPv4 addresses | `ip saddr` / `ip daddr`: single address, CIDR, `{ a, b, ... }`, `@named_set`, optional `!=` |
| Protocol | `ip protocol tcp\|udp\|icmp`, `meta l4proto tcp\|udp\|icmp`, optional `!=` |
| TCP/UDP ports | `tcp\|udp sport\|dport`: single port, `lo-hi` range, `{ ... }`, `@named_set`, optional `!=`; also constrains the protocol to `tcp` or `udp` |
| ICMP | `icmp type` as a number, a common name (`echo-request`, `echo-reply`, `destination-unreachable`, `time-exceeded`, ...) or a set, optional `!=`; also constrains the protocol to `icmp` |
| Conntrack | `ct state` from `invalid`, `established`, `related`, `new`, `untracked`, as `a,b` or `{ a, b }`, optional `!=` |
| No-op clauses | `counter [packets N bytes N]`, `log [prefix S] [level S] [flags S] ...`, `comment S` |
| Verdicts | `accept`, `drop`, `reject [with ...]`, `jump CHAIN`, `goto CHAIN`, `return`, `continue` |

Named sets support `type ipv4_addr` and `type inet_service` with simple elements (no
intervals for IPv4 sets). `flags ...` statements in a set are accepted; other set
statements produce an `unsupported-set-statement` warning.

### Unknown statements

Any other statement (`limit`, `tcp flags`, `meta mark set`, NAT `dnat`/`snat`, maps,
flowtables, `ip6 ...` matches, and so on) makes the whole rule carry an
`unknown-statement` marker and warning. Such a rule is **never matched** by `explain` and
is **never used or reported** by `shadow`. This conservative behavior is visible in the
output (the rule shows `unknown` in the trace and in `summary` warnings) instead of
silently guessing.

### Matching semantics

- A rule matches when all of its conditions hold (logical AND). A rule with no match
  conditions matches every flow.
- A condition is only decided when the flow supplies the value it needs. For example, a
  rule with `tcp dport 22` or `tcp dport != 22` does not match a flow that has no
  destination port, and `--proto any` never matches a protocol or port condition.
- An unmatched rule with a non-terminal verdict (`continue`, `counter`, `log`, ...) moves
  on to the next rule; a matched `jump`/`goto` evaluates the target chain; `return` ends
  the current chain, and a base chain then applies its policy (default `accept` when no
  policy is printed).
- Base chains for the hook run in ascending priority order (declaration order breaks
  ties). `accept` from a rule or policy lets the packet continue to later base chains;
  `drop` and `reject` stop evaluation immediately. The final verdict is the first
  `drop`/`reject`, otherwise `accept`. When no filter chain is attached to the hook,
  `explain` reports an implicit accept and adds a `no-filter-chain` warning. A `jump`/
  `goto` to a chain that does not exist adds an `unknown-jump-target` warning and
  continues with the next rule; a chain that is already being evaluated adds a
  `jump-loop` warning and stops the recursion.
- `goto` is evaluated like `jump` in this version: a non-terminal end or `return` from
  the target resumes after the `goto` rule, and an unconditional end of a target in a
  base chain falls back to that base chain's policy.

## Commands

### `fwparse summary FILE [--json]`

Prints every table, its chains with type/hook/priority/policy and rule counts, and any
parser warnings. Always exits 0 after a successful parse.

### `fwparse explain FILE --proto PROTO --src IP --dst IP [options] [--json]`

| Option | Meaning |
| --- | --- |
| `--proto tcp\|udp\|icmp\|any` | Flow protocol (required) |
| `--src IP`, `--dst IP` | Plain IPv4 addresses (required) |
| `--sport PORT`, `--dport PORT` | TCP/UDP ports, 0–65535 |
| `--iif NAME`, `--oif NAME` | Interface names |
| `--ct-state STATE` | One of `invalid`, `established`, `related`, `new`, `untracked` |
| `--icmp-type TYPE` | ICMP type number or common name |
| `--hook input\|output\|forward` | Hook to evaluate (default `input`) |

Exits 0 when the verdict is `accept` and 1 when it is `drop` or `reject`.

### `fwparse shadow FILE [--json]`

Walks every chain in declaration order. Each rule is checked against earlier terminal
(`accept`/`drop`/`reject`) rules in the same chain:

- `shadowed` — an earlier terminal rule's match set provably contains the candidate's, so
  the candidate can never be reached. `shadowed_by` is the earlier rule index.
- `duplicate` — the rule has the same match conditions and verdict as an earlier rule
  that is not terminal (for example two identical `counter ...` rules, `return` rules or
  `jump` rules). `duplicate_of` is the earlier rule index.

Shadow reasoning is conservative: rules with unknown statements, repeated match
dimensions, or negated interfaces in mixed positions are never used to prove another
rule shadowed, and are not reported themselves. Exits 1 if any finding was produced,
otherwise 0.

## JSON output

`--json` is accepted before or after the subcommand.

- `summary`: `{"summary": {"tables", "chains", "rules", "warnings"}, "tables": [...],
  "warnings": [...]}` where each chain includes its rules with `index`, `line`, `text`,
  `verdict`, `target`, `unknown` and normalized `matches` (`kind`, `negated`, `text`).
- `explain`: `{"flow": {...}, "hook", "verdict", "decided_by": {"kind": "rule"|"policy"|
  "implicit-policy", "action", "table", "chain", "rule", "text", "detail"?}, "trace":
  [{"depth", "table", "chain", "rule", "text", "result": "match"|"no match"|"unknown",
  "effect"}], "warnings": [...]}`.
- `shadow`: `{"findings": [{"code": "shadowed"|"duplicate", "table", "chain", "rule",
  "shadowed_by", "duplicate_of", "text", "message"}], "summary": {"total", "shadowed",
  "duplicate"}}`.

## Exit codes and errors

| Code | Meaning |
| --- | --- |
| 0 | Command succeeded; for `explain`, final verdict is accept; for `shadow`, no findings |
| 1 | `explain` verdict is drop or reject; `shadow` found shadowed or duplicate rules |
| 2 | Usage error, missing/unreadable file, invalid UTF-8 or parse error |

Errors are printed to stderr as `fwparse: <message>`; parse errors include the file and
line (`fwparse: rules.nft:12: ...`).

## Security note

`fwparse` only reads text files. It never connects to a kernel, applies rules, validates
a ruleset against the real nft parser, or checks whether a rule does what its author
intended. Rules with statements outside the supported subset are skipped with a warning
instead of being evaluated. Treat `explain` output as a reading aid for a saved ruleset,
not as proof that a live firewall behaves the same way — especially when warnings are
present.

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests -t .
python scripts/check_readme.py
python tools/make_demo.py --check
```

Formatting and linting use ruff 0.17.7 with the configuration in `pyproject.toml`
(`line-length = 100`, target `py39`, rules `E`, `F`, `I`, `B`, ignoring `E501`).

The test suite covers the tokenizer and parser, every match condition, verdict and chain
control flow, shadow and duplicate reasoning, CLI text/JSON output and exit codes, and
keeps the examples and the four README console blocks in sync.

## Limitations

- **Subset parser.** The full nft grammar is not implemented: no maps, verdict maps,
  concatenations (`ip saddr . tcp dport`), dynamic sets, flowtables, quotas, `limit`,
  `tcp flags`, `meta mark`, NAT statements or `ip6` match expressions. A rule containing
  an unsupported statement becomes an `unknown` rule and is never matched or reasoned
  about.
- **IPv4 flows only.** `ip6` tables are parsed for `summary` but `explain` only accepts
  IPv4 source and destination addresses. IPv4 named sets do not support interval
  elements.
- **Shadow detection is pairwise and conservative.** It proves a rule shadowed when an
  earlier terminal rule's constraints individually cover it; it does not combine several
  earlier rules to cover a candidate, does not reason across chains or jumps, and skips
  negated-interface combinations and rules with repeated match dimensions.
- **Unknown statements change results by design.** A rule like
  `limit rate 5/second accept` is treated as never matching, so a flow that a real kernel
  would accept at that rule falls through to later rules in `fwparse`. The warning and
  `unknown` trace entry make this visible.
- **Simplified `goto`.** `goto` behaves like `jump`; return semantics do not distinguish
  the depth of the caller.
- **Single host wall-clock-free, stateless analysis.** No stateful tracking, connection
  rates, counters, NAT translation, routing, or interface existence checks are modelled.
  `ct state new` is only matched when `--ct-state new` is supplied.

## License

MIT — Copyright (c) 2026 David Pluhařík. See [LICENSE](LICENSE).
