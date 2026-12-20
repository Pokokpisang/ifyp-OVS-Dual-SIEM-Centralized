#!/usr/bin/env python3
"""
nftables block-set summary -> OVS netsec feed (for Phase 3+ when blocking is on).

Logging every dropped packet would flood the feed during an attack. Instead,
run this every 60 s (see ovs-netsec-nft-summary.timer): it reads the
`ovs_ddos_block` set and writes one `block_summary` line per banned IP with
its drop counter and remaining TTL.

If the set does not exist yet (Phases 0-2, alert-only) it exits quietly.

Env:
    OVS_NFT_FAMILY  (default inet)
    OVS_NFT_TABLE   (default ovs)
    OVS_NFT_SET     (default ovs_ddos_block)
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netsec_emit import emit  # noqa: E402

FAMILY = os.environ.get("OVS_NFT_FAMILY", "inet")
TABLE = os.environ.get("OVS_NFT_TABLE", "ovs")
SET = os.environ.get("OVS_NFT_SET", "ovs_ddos_block")


def parse_set(doc: dict) -> list:
    """Return [{"ip", "packets", "ttl"}] from `nft -j list set` output."""
    out = []
    for item in doc.get("nftables", []):
        s = item.get("set")
        if not s:
            continue
        for e in s.get("elem", []):
            if isinstance(e, str):
                out.append({"ip": e, "packets": None, "ttl": None})
                continue
            inner = e.get("elem", e) if isinstance(e, dict) else {}
            val = inner.get("val")
            if isinstance(val, dict):  # prefix elements: {"prefix": {"addr", "len"}}
                p = val.get("prefix", {})
                val = p.get("addr")
            counter = inner.get("counter") or {}
            out.append({
                "ip": val,
                "packets": counter.get("packets"),
                "ttl": inner.get("expires", inner.get("timeout")),
            })
    return out


def main() -> int:
    try:
        res = subprocess.run(
            ["nft", "-j", "list", "set", FAMILY, TABLE, SET],
            capture_output=True, text=True, timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return 0
    if res.returncode != 0:
        return 0  # set not created yet: nothing to report
    for el in parse_set(json.loads(res.stdout or "{}")):
        if not el["ip"]:
            continue
        emit({
            "detector": "nftables",
            "event_type": "block_summary",
            "source_ip": el["ip"],
            "metric": "packets",
            "value": el["packets"],
            "action": "ban",
            "mode": "enforce",  # an element in the set IS an active block
            "ttl": el["ttl"],
        })
    return 0


if __name__ == "__main__":
    sys.exit(main())
