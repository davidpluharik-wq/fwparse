# Changelog

## 0.1.0

First release.

- Parse `nft list ruleset` text offline: tables, chains with type/hook/priority/policy,
  regular chains, named `ipv4_addr` and `inet_service` sets, IPv4 CIDRs, port and ICMP
  ranges/sets, interface wildcards, `ct state`, `counter`/`log`/`comment` clauses and
  verdicts (`accept`, `drop`, `reject`, `jump`, `goto`, `return`, `continue`).
- `fwparse summary FILE`: tables, chains, hooks, priorities, policies and rule counts with
  parser warnings; `--json` output.
- `fwparse explain FILE`: trace a concrete IPv4 flow through filter base chains in
  priority order with jump/return evaluation, deciding rule and verdict; exit 0 for accept
  and 1 for drop/reject; `--json` output.
- `fwparse shadow FILE`: conservative superset analysis flags rules shadowed by an earlier
  terminal rule and duplicate non-terminal rules; exit 1 when findings exist; `--json`
  output.
- Unsupported statements are reported as `unknown-statement` warnings and treated as never
  matching, never guessed at.
- Deterministic synthetic examples, `tools/make_demo.py --check`, README drift check and
  Python 3.9 compatibility guard.
- 260 unit tests; MIT licensed.
