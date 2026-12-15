#!/usr/bin/env python3
"""Write the synthetic fwparse example rulesets deterministically.

Usage:
    python tools/make_demo.py           # write examples/
    python tools/make_demo.py --check   # fail if examples/ differs from the generator
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"

HOST_NFT = """\
# Synthetic host firewall used by the fwparse examples.
table inet filter {
    set web_ports {
        type inet_service
        elements = { 80, 443 }
    }

    chain input {
        type filter hook input priority filter; policy drop;
        iif lo accept
        ct state established,related accept
        ip saddr 203.0.113.0/24 tcp dport 22 accept
        ip saddr 203.0.113.0/24 tcp dport 22 accept
        tcp dport @web_ports accept
        ip protocol icmp icmp type echo-request accept
        limit rate 5/second accept
        counter comment "fall through" drop
    }

    chain helper {
        ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport 8080 accept
        return
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "eth*" oifname "eth*" accept
    }
}
"""

EMPTY_NFT = """\
# Empty ruleset (for example, a host with nftables installed but no tables).
"""


def generated() -> Dict[str, bytes]:
    return {
        "host.nft": HOST_NFT.encode("utf-8"),
        "empty.nft": EMPTY_NFT.encode("utf-8"),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output directory")
    args = parser.parse_args(argv)
    out = Path(args.out)
    files = generated()
    if args.check:
        differences = []
        for name, data in sorted(files.items()):
            path = out / name
            if not path.is_file() or path.read_bytes() != data:
                differences.append(name)
        if differences:
            for name in differences:
                print("out of date: {}".format(out / name), file=sys.stderr)
            return 1
        print("{} is up to date ({} files)".format(out, len(files)))
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(files.items()):
        (out / name).write_bytes(data)
    print("wrote {} files to {}".format(len(files), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
