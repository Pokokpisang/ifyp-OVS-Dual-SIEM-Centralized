#!/usr/bin/env python3
"""
OVS traffic baseline sampler -> netsec feed (Phase 0-2, count only).

Reads the count-only nftables sets from ovs-stats.nft every SAMPLE_SECONDS,
turns counter deltas into per-second rates, and every WINDOW_SECONDS appends
one `traffic_sample` line to the netsec feed:

  - per game IP + protocol + port: average and peak pps/bps
  - per game IP (all ports):       average and peak pps/bps
  - node sources: most active sources at once, and the busiest single source
    (peak pps, and its IP) — what a per-source limit would have to allow

The SIEM's Baseline page turns 1-2 weeks of these into p50/p95/p99 and
suggested thresholds. Nothing here drops or rate-limits traffic.

Run as a service (ovs-netsec-traffic-sampler.service). Env:
    OVS_GAME_IPS        comma-separated IPv4s to watch (default: this host's
                        global IPv4 addresses, from `ip -j -4 addr`)
    OVS_SAMPLE_SECONDS  default 10
    OVS_WINDOW_SECONDS  default 300
    OVS_STATS_NFT       default /opt/ovs/netsec/ovs-stats.nft
"""
import ipaddress
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netsec_emit import emit  # noqa: E402

TABLE = ("inet", "ovs_stats")
NFT_FILE = os.environ.get("OVS_STATS_NFT", "/opt/ovs/netsec/ovs-stats.nft")
SAMPLE_SECONDS = int(os.environ.get("OVS_SAMPLE_SECONDS", "10"))
WINDOW_SECONDS = int(os.environ.get("OVS_WINDOW_SECONDS", "300"))
MAX_PORT_ENTRIES = 400


# ---------------------------------------------------------------------------
# nftables I/O
# ---------------------------------------------------------------------------

def _nft(*args, stdin=None) -> str:
    res = subprocess.run(["nft", *args], input=stdin, capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        raise RuntimeError(f"nft {' '.join(args)}: {res.stderr.strip()}")
    return res.stdout


def host_public_ipv4() -> list:
    out = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=10).stdout
    ips = []
    for link in json.loads(out or "[]"):
        for a in link.get("addr_info", []):
            ip = a.get("local")
            if ip and ipaddress.ip_address(ip).is_global:
                ips.append(ip)
    return ips


def setup(game_ips: list) -> None:
    _nft("-f", NFT_FILE)
    if game_ips:
        _nft("add", "element", *TABLE, "game_ips4", "{ " + ", ".join(game_ips) + " }")


def read_set(name: str) -> dict:
    """{key: (packets, bytes)} for a set. Keys: str IP, or (ip, proto, port)."""
    doc = json.loads(_nft("-j", "list", "set", *TABLE, name) or "{}")
    return parse_set_counters(doc)


def parse_set_counters(doc: dict) -> dict:
    out = {}
    for item in doc.get("nftables", []):
        s = item.get("set")
        if not s:
            continue
        for e in s.get("elem", []):
            inner = e.get("elem", {}) if isinstance(e, dict) else {}
            val = inner.get("val")
            counter = inner.get("counter")
            if val is None or not counter:
                continue
            key = tuple(val["concat"]) if isinstance(val, dict) and "concat" in val else val
            out[key] = (int(counter.get("packets", 0)), int(counter.get("bytes", 0)))
    return out


# ---------------------------------------------------------------------------
# Rates and windows (pure; unit-tested)
# ---------------------------------------------------------------------------

def deltas(prev: dict, cur: dict) -> dict:
    """Counter deltas per key. New keys count from zero; a counter that went
    backwards (element expired and was re-created) counts from zero too."""
    out = {}
    for k, (p, b) in cur.items():
        pp, pb = prev.get(k, (0, 0))
        if p < pp or b < pb:
            pp, pb = 0, 0
        if p - pp or b - pb:
            out[k] = (p - pp, b - pb)
    return out


class Window:
    """Accumulates per-tick rates over one reporting window."""

    def __init__(self):
        self.seconds = 0.0
        self.ports = {}    # (ip, proto, port) -> [pkts, bytes, peak_pps, peak_bps]
        self.ips = {}      # ip -> same
        self.src_active_max = 0
        self.src_top = (None, 0.0)  # (ip, peak pps)

    @staticmethod
    def _add(acc, key, pkts, byts, dt):
        a = acc.setdefault(key, [0, 0, 0.0, 0.0])
        a[0] += pkts
        a[1] += byts
        a[2] = max(a[2], pkts / dt)
        a[3] = max(a[3], byts * 8 / dt)

    def add_tick(self, port_d: dict, src_d: dict, dt: float) -> None:
        if dt <= 0:
            return
        self.seconds += dt
        per_ip = {}
        for (ip, proto, port), (p, b) in port_d.items():
            self._add(self.ports, (ip, proto, int(port)), p, b, dt)
            t = per_ip.setdefault(ip, [0, 0])
            t[0] += p
            t[1] += b
        for ip, (p, b) in per_ip.items():
            self._add(self.ips, ip, p, b, dt)
        self.src_active_max = max(self.src_active_max, len(src_d))
        for ip, (p, _b) in src_d.items():
            if p / dt > self.src_top[1]:
                self.src_top = (ip, p / dt)

    def to_event(self) -> dict:
        secs = self.seconds or 1.0

        def row(a):
            return {"pps": round(a[0] / secs, 1), "pps_max": round(a[2], 1),
                    "bps": round(a[1] * 8 / secs, 1), "bps_max": round(a[3], 1)}

        ports = sorted(self.ports.items(), key=lambda kv: -kv[1][2])[:MAX_PORT_ENTRIES]
        return {
            "detector": "nftables",
            "event_type": "traffic_sample",
            "window": int(round(self.seconds)),
            "ips": [{"dest_ip": ip, **row(a)} for ip, a in sorted(self.ips.items())],
            "ports": [{"dest_ip": ip, "protocol": proto, "dest_port": port, **row(a)}
                      for (ip, proto, port), a in ports],
            "sources": {
                "active_max": self.src_active_max,
                "top_ip": self.src_top[0],
                "top_pps": round(self.src_top[1], 1),
            },
        }


# ---------------------------------------------------------------------------

def main() -> int:
    env_ips = [i.strip() for i in os.environ.get("OVS_GAME_IPS", "").split(",") if i.strip()]
    game_ips = env_ips or host_public_ipv4()
    if not game_ips:
        print("ovs traffic sampler: no game IPs found; set OVS_GAME_IPS", file=sys.stderr)
        return 1
    setup(game_ips)
    print(f"ovs traffic sampler: watching {', '.join(game_ips)}", flush=True)

    prev_ports, prev_src = read_set("dport4"), read_set("src4")
    last = time.monotonic()
    window, window_start = Window(), last
    while True:
        time.sleep(SAMPLE_SECONDS)
        try:
            ports, src = read_set("dport4"), read_set("src4")
        except Exception as exc:  # table removed or nft hiccup: rebuild next tick
            print(f"ovs traffic sampler: read failed: {exc}", file=sys.stderr, flush=True)
            try:
                setup(game_ips)
            except Exception:
                pass
            prev_ports, prev_src, last = {}, {}, time.monotonic()
            continue
        now = time.monotonic()
        window.add_tick(deltas(prev_ports, ports), deltas(prev_src, src), now - last)
        prev_ports, prev_src, last = ports, src, now
        if now - window_start >= WINDOW_SECONDS:
            try:
                emit(window.to_event())
            except Exception as exc:
                print(f"ovs traffic sampler: emit failed: {exc}", file=sys.stderr, flush=True)
            window, window_start = Window(), now


if __name__ == "__main__":
    sys.exit(main())
