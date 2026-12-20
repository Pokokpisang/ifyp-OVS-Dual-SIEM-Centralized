"""
attack_service — turn FastNetMon start/end events into attack incidents.

FastNetMon calls the notify hook twice per attack: "ban" when a host crosses
its threshold (with a text report on stdin) and "unban" when the flag is
lifted. scripts/netsec/fastnetmon_notify.py stores them as `attack_start`
(report kept in `raw`) and `attack_end`. This module pairs the two into one
incident and parses the report into structured fields:

    IP: 139.99.71.14
    Attack type: udp_flood
    Initial attack power: 48211 packets per second
    Peak attack power: 48211 packets per second
    Attack direction: incoming
    Attack protocol: udp
    Total incoming traffic: 212 mbps
    ...
    Incoming udp pps: 47900 packets per second
    ...
    Attack traffic dump

    2026-12-20 11:24:11.402 203.0.113.9:53 > 139.99.71.14:27015 protocol: udp frag: 0  packets: 1 size: 1200 bytes ttl: 52 sample ratio: 1

Read-only: nothing here blocks or talks to a node.
"""
import ipaddress
import re
from collections import Counter
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from .. import models

# An attack_start with no attack_end yet is "ongoing" for at most this long;
# past it the end was probably lost (node rebooted, feed gap) and the
# incident is shown as "no end reported" instead of running forever.
ONGOING_MAX = timedelta(hours=24)

# FastNetMon's report lines for the protocol breakdown, in display order.
_BREAKDOWN = [
    ("total", "All traffic", "Total incoming traffic", "Total outgoing traffic",
     "Total incoming pps", "Total outgoing pps"),
    ("tcp", "TCP", "Incoming tcp traffic", "Outgoing tcp traffic",
     "Incoming tcp pps", "Outgoing tcp pps"),
    ("syn", "TCP SYN", "Incoming syn tcp traffic", "Outgoing syn tcp traffic",
     "Incoming syn tcp pps", "Outgoing syn tcp pps"),
    ("udp", "UDP", "Incoming udp traffic", "Outgoing udp traffic",
     "Incoming udp pps", "Outgoing udp pps"),
    ("icmp", "ICMP", "Incoming icmp traffic", "Outgoing icmp traffic",
     "Incoming icmp pps", "Outgoing icmp pps"),
    ("frag", "IP fragments", "Incoming ip fragmented traffic", "Outgoing ip fragmented traffic",
     "Incoming ip fragmented pps", "Outgoing ip fragmented pps"),
    ("dropped", "Dropped", "Incoming dropped traffic", "Outgoing dropped traffic",
     "Incoming dropped pps", "Outgoing dropped pps"),
]

_FIELD = re.compile(r"^([A-Za-z][A-Za-z ]*?):\s*(.*?)\s*$")
_NUM = re.compile(r"-?\d+(?:\.\d+)?")
# "<date> <time> <src>:<sport> > <dst>:<dport> protocol: udp [flags: ..] frag: 0  packets: 1 size: 60 bytes ttl: 52 sample ratio: 1"
_PACKET = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?)\s+"
    r"(?P<src>\S+):(?P<sport>\d+)\s+>\s+(?P<dst>\S+):(?P<dport>\d+)\s+"
    r"protocol:\s*(?P<proto>\S+)"
    r"(?:\s+flags:\s*(?P<flags>\S*))?"
    r"(?:\s+frag:\s*(?P<frag>\d+))?"
    r"(?:\s+packets:\s*(?P<packets>\d+))?"
    r"(?:\s+size:\s*(?P<size>\d+)\s*bytes)?"
    r"(?:\s+ttl:\s*(?P<ttl>\d+))?"
    r"(?:\s+sample ratio:\s*(?P<ratio>\d+))?"
)
PACKETS_SHOWN = 50
TOP_SHOWN = 10


def _num(text: Optional[str]) -> Optional[float]:
    if not text:
        return None
    m = _NUM.search(text)
    return float(m.group()) if m else None


def _ip(text: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return None


def parse_fastnetmon_report(raw: Optional[str]) -> Optional[dict]:
    """Parse FastNetMon's notify-script report. Returns None when *raw* is
    empty or does not look like a FastNetMon report (e.g. a JSON payload
    from another detector). Unknown lines are ignored, so newer FastNetMon
    versions with extra fields still parse."""
    if not raw or not isinstance(raw, str):
        return None
    head, _, rest = raw.partition("Attack traffic dump")
    dump, _, flows = rest.partition("Flow dump")

    fields: dict = {}
    for line in head.splitlines():
        m = _FIELD.match(line.strip())
        if m:
            fields[m.group(1).strip()] = m.group(2)
    if "Attack type" not in fields and "Initial attack power" not in fields:
        return None

    breakdown = []
    for key, label, in_mbps, out_mbps, in_pps, out_pps in _BREAKDOWN:
        row = {
            "key": key, "label": label,
            "in_mbps": _num(fields.get(in_mbps)), "out_mbps": _num(fields.get(out_mbps)),
            "in_pps": _num(fields.get(in_pps)), "out_pps": _num(fields.get(out_pps)),
        }
        if any(row[k] is not None for k in ("in_mbps", "out_mbps", "in_pps", "out_pps")):
            breakdown.append(row)

    packets = []
    for line in dump.splitlines():
        m = _PACKET.match(line.strip())
        if not m:
            continue
        src, dst = _ip(m.group("src")), _ip(m.group("dst"))
        if not src or not dst:
            continue
        packets.append({
            "time": m.group("ts"),
            "src": src, "sport": int(m.group("sport")),
            "dst": dst, "dport": int(m.group("dport")),
            "protocol": m.group("proto").lower(),
            "flags": m.group("flags") or None,
            "fragmented": m.group("frag") == "1",
            "packets": int(m.group("packets") or 1),
            "size": int(m.group("size")) if m.group("size") else None,
            "ttl": int(m.group("ttl")) if m.group("ttl") else None,
            "sample_ratio": int(m.group("ratio")) if m.group("ratio") else None,
        })

    def _top(key_fn):
        c: Counter = Counter()
        for p in packets:
            c[key_fn(p)] += p["packets"]
        total = sum(c.values()) or 1
        return [{"key": k, "packets": n, "share": n / total} for k, n in c.most_common(TOP_SHOWN)]

    sizes = [p["size"] for p in packets if p["size"]]
    attack_type = (fields.get("Attack type") or "").strip()
    return {
        "target_ip": _ip(fields.get("IP", "")),
        "attack_type": attack_type if attack_type and attack_type != "unknown" else None,
        "direction": (fields.get("Attack direction") or "").strip() or None,
        "protocol": (fields.get("Attack protocol") or "").strip() or None,
        "initial_pps": _num(fields.get("Initial attack power")),
        "peak_pps": _num(fields.get("Peak attack power")),
        "in_mbps": _num(fields.get("Total incoming traffic")),
        "out_mbps": _num(fields.get("Total outgoing traffic")),
        "in_pps": _num(fields.get("Total incoming pps")),
        "out_pps": _num(fields.get("Total outgoing pps")),
        "in_flows": _num(fields.get("Total incoming flows")),
        "out_flows": _num(fields.get("Total outgoing flows")),
        "breakdown": breakdown,
        "packets": packets[:PACKETS_SHOWN],
        "packets_total": len(packets),
        "top_sources": _top(lambda p: p["src"]),
        "top_ports": _top(lambda p: f"{p['protocol']}/{p['dport']}"),
        "top_source_ports": _top(lambda p: f"{p['protocol']}/{p['sport']}"),
        "avg_packet_size": (sum(sizes) / len(sizes)) if sizes else None,
        "flow_dump": flows.strip() or None,
    }


_ACRONYMS = {"udp", "tcp", "syn", "icmp", "ip", "dns", "ntp", "gre", "ack", "rst"}


def attack_label(attack_type: Optional[str], scenario: Optional[str]) -> str:
    """Readable name: "udp_flood" -> "UDP flood", "incoming_flood" -> "Incoming flood"."""
    words = (attack_type or scenario or "attack").replace("_", " ").split()
    words = [w.upper() if w.lower() in _ACRONYMS else w.lower() for w in words]
    text = " ".join(words)
    return text[:1].upper() + text[1:]


def _target(ev: models.NetworkEvent) -> Optional[str]:
    return ev.dest_ip or ev.source_ip


def _direction(ev: models.NetworkEvent) -> str:
    sc = (ev.scenario or "").lower()
    if sc.startswith("outgoing"):
        return "outgoing"
    if sc.startswith("incoming"):
        return "incoming"
    return "outgoing" if (ev.source_ip and not ev.dest_ip) else "incoming"


def _incident(start: models.NetworkEvent, end: Optional[models.NetworkEvent],
              now: datetime, with_report: bool) -> dict:
    report = parse_fastnetmon_report(start.raw) if start.detector == "fastnetmon" else None
    ongoing = end is None and (now - start.timestamp) <= ONGOING_MAX
    until = end.timestamp if end else (now if ongoing else None)
    inc = {
        "id": start.id,
        "node": start.node,
        "agent_id": start.agent_id,
        "detector": start.detector,
        "target": _target(start),
        "dest_port": start.dest_port,
        "direction": _direction(start),
        "scenario": start.scenario,
        "start": start.timestamp,
        "end": end.timestamp if end else None,
        "end_id": end.id if end else None,
        "ongoing": ongoing,
        "until": until,
        "duration_s": (until - start.timestamp).total_seconds() if until else None,
        "trigger_pps": start.value if start.metric == "pps" else None,
        "metric": start.metric,
        "value": start.value,
        "threshold": start.threshold,
        "mode": start.mode,
        "action": start.action,
        "has_report": report is not None,
        "attack_type": (report or {}).get("attack_type"),
        "protocol": (report or {}).get("protocol") or start.protocol,
        "peak_pps": (report or {}).get("peak_pps") or (start.value if start.metric == "pps" else None),
        "in_mbps": (report or {}).get("in_mbps"),
        "top_source": ((report or {}).get("top_sources") or [{}])[0].get("key") or start.source_ip,
    }
    inc["label"] = attack_label(inc["attack_type"], start.scenario)
    if with_report:
        inc["report"] = report
        inc["raw"] = start.raw
    return inc


def _pair(starts, ends):
    """Match each start to the first later end for the same agent, detector
    and target. Ends are consumed once, so back-to-back attacks on one IP
    stay separate."""
    pool: dict = {}
    for e in ends:
        pool.setdefault((e.agent_id, e.detector, _target(e)), []).append(e)
    pairs = []
    for s in starts:
        cand = pool.get((s.agent_id, s.detector, _target(s)), [])
        match = next((e for e in cand if e.timestamp >= s.timestamp), None)
        if match is not None:
            cand.remove(match)
        pairs.append((s, match))
    return pairs


def list_attacks(db: Session, *, hours: int = 24, node: Optional[str] = None,
                 detector: Optional[str] = None, limit: int = 50) -> list:
    """Attack incidents that started in, or were still running during, the
    last *hours*; newest first."""
    now = datetime.utcnow()
    since = now - timedelta(hours=hours)
    E = models.NetworkEvent
    # Look back one extra day for starts, so an attack that began before the
    # range but was still running inside it is shown too.
    q = db.query(E).filter(E.event_type.in_(("attack_start", "attack_end")),
                           E.timestamp >= since - ONGOING_MAX)
    if node:
        q = q.filter(E.node == node)
    if detector:
        q = q.filter(E.detector == detector)
    rows = q.order_by(E.timestamp.asc(), E.id.asc()).all()
    starts = [r for r in rows if r.event_type == "attack_start"]
    ends = [r for r in rows if r.event_type == "attack_end"]
    out = []
    for s, e in _pair(starts, ends):
        inc = _incident(s, e, now, with_report=False)
        if inc["start"] >= since or (inc["until"] and inc["until"] >= since):
            out.append(inc)
    out.sort(key=lambda i: (i["start"], i["id"]), reverse=True)
    return out[:limit]


def get_attack(db: Session, event_id: int) -> Optional[dict]:
    """One incident (by its attack_start event id) with the parsed report."""
    E = models.NetworkEvent
    start = db.query(E).filter(E.id == event_id, E.event_type == "attack_start").first()
    if start is None:
        return None
    later_starts = (
        db.query(E).filter(E.event_type == "attack_start", E.agent_id == start.agent_id,
                           E.detector == start.detector, E.timestamp >= start.timestamp,
                           E.timestamp <= start.timestamp + ONGOING_MAX)
        .order_by(E.timestamp.asc(), E.id.asc()).all()
    )
    ends = (
        db.query(E).filter(E.event_type == "attack_end", E.agent_id == start.agent_id,
                           E.detector == start.detector, E.timestamp >= start.timestamp,
                           E.timestamp <= start.timestamp + ONGOING_MAX)
        .order_by(E.timestamp.asc(), E.id.asc()).all()
    )
    end = dict((s.id, e) for s, e in _pair(later_starts, ends)).get(start.id)
    return _incident(start, end, datetime.utcnow(), with_report=True)


def window_traffic(db: Session, incident: dict) -> dict:
    """What the node's own traffic sampler saw around an attack: per-IP chart
    series for a window padded around it, plus the target's peaks and the
    busiest ports and source during the attack. Empty when the node has no
    sampler."""
    from . import netsec_service

    start = incident["start"]
    until = incident["until"] or (start + timedelta(minutes=10))
    pad = max(timedelta(minutes=30), (until - start) / 2)
    w_start, w_end = start - pad, min(until + pad, datetime.utcnow())
    traffic = netsec_service.build_traffic(db, node=incident["node"], start=w_start, end=w_end)

    S = models.TrafficSample
    # Sample rows are stamped at the END of their 5-minute window.
    in_attack = [S.node == incident["node"], S.timestamp >= start, S.timestamp <= until + timedelta(minutes=5)]
    target = incident["target"]
    peak = None
    if target:
        row = (
            db.query(S.pps_avg, S.pps_max, S.bps_avg, S.bps_max)
            .filter(S.scope == "ip", S.dest_ip == target, *in_attack).all()
        )
        if row:
            peak = {
                "pps_avg": max(r[0] or 0 for r in row), "pps_max": max(r[1] or 0 for r in row),
                "mbps_avg": max(r[2] or 0 for r in row) / 1e6, "mbps_max": max(r[3] or 0 for r in row) / 1e6,
                "windows": len(row),
            }
    port_rows = (
        db.query(S.dest_ip, S.protocol, S.dest_port, S.pps_avg, S.pps_max, S.bps_avg)
        .filter(S.scope == "port", *in_attack).all()
    )
    ports: dict = {}
    for ip, proto, port, pps, pps_max, bps in port_rows:
        p = ports.setdefault((ip, proto, port), {"ip": ip, "protocol": proto, "port": port,
                                                  "pps": 0.0, "peak_pps": 0.0, "mbps": 0.0})
        p["pps"] = max(p["pps"], pps or 0.0)
        p["peak_pps"] = max(p["peak_pps"], pps_max or 0.0)
        p["mbps"] = max(p["mbps"], (bps or 0.0) / 1e6)
    top_ports = sorted(ports.values(), key=lambda p: -p["pps"])[:TOP_SHOWN]
    src_rows = (
        db.query(S.timestamp, S.src_top_ip, S.src_top_pps, S.src_active_max)
        .filter(S.scope == "node", *in_attack).all()
    )
    busiest = max((r for r in src_rows if r[1]), key=lambda r: r[2] or 0, default=None)
    return {
        "series": traffic["ip_series"],
        "bucket_seconds": traffic["bucket_seconds"],
        "start": w_start,
        "end": w_end,
        "has_out": traffic["has_out"],
        "target_peak": peak,
        "ports": top_ports,
        "busiest_source": {"ip": busiest[1], "pps": busiest[2], "at": busiest[0]} if busiest else None,
        "active_sources_max": max((r[3] or 0 for r in src_rows), default=None) if src_rows else None,
    }
