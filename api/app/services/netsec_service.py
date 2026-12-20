"""
netsec_service — ingest and summarise network-security events.

Nodes run their own detectors (FastNetMon for L3/L4 floods, CrowdSec for L7,
nftables for drops). Local hook scripts append one JSON object per line to
/var/log/ovs/netsec.jsonl; the OVS agent tails that file and ships each line
to POST /ingest/log as log_type="netsec". This module validates those lines
and stores them in `network_events`.

The SIEM is deliberately read-only for this feed: nothing here blocks, bans or
calls back to a node. Detection and blocking stay on the node, so a SIEM
outage never weakens a node's defences.

Line format (see scripts/netsec/README.md):

    {"timestamp": "2026-12-20T08:00:00Z", "detector": "fastnetmon",
     "event_type": "attack_start", "source_ip": "203.0.113.9",
     "dest_ip": "139.99.36.18", "dest_port": 25565, "protocol": "udp",
     "metric": "pps", "value": 48000, "threshold": 20000,
     "action": "alert", "mode": "alert_only", "ttl": null,
     "scenario": "udp_flood", "raw": {...}}

`node`/`host`/`agent_id` are always taken from the authenticated agent, never
from the line.
"""
import calendar
import ipaddress
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import models

logger = logging.getLogger("services.netsec")

LOG_TYPE = "netsec"

# Cap on the stored copy of the detector's original payload.
RAW_MAX_CHARS = 8000
# Events claiming to be further in the future than this are clamped to
# receive time (a node with a broken clock must not hide at the top of lists).
MAX_FUTURE_SKEW = timedelta(minutes=5)


class NetsecEvent(BaseModel):
    """One validated line from netsec.jsonl."""
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    timestamp: Optional[datetime] = None
    detector: Literal["fastnetmon", "crowdsec", "nftables"]
    event_type: Literal["attack_start", "attack_end", "decision", "block_summary"]
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = Field(default=None, max_length=16)
    metric: Optional[Literal["pps", "bps", "flows", "conns", "requests", "packets"]] = None
    value: Optional[float] = Field(default=None, ge=0)
    threshold: Optional[float] = Field(default=None, ge=0)
    action: Literal["alert", "ban", "unban"] = "alert"
    mode: Literal["alert_only", "enforce"] = "alert_only"
    ttl: Optional[int] = Field(default=None, ge=0, le=7 * 24 * 3600)
    scenario: Optional[str] = Field(default=None, max_length=200)
    raw: Optional[Any] = None

    @field_validator("source_ip", "dest_ip", mode="before")
    @classmethod
    def _valid_ip(cls, v):
        if v in (None, ""):
            return None
        return str(ipaddress.ip_address(str(v).strip()))

    @field_validator("protocol", mode="before")
    @classmethod
    def _lower_protocol(cls, v):
        return str(v).lower() if v not in (None, "") else None


# ---------------------------------------------------------------------------
# Traffic baseline samples (scripts/netsec/traffic_sampler.py)
# ---------------------------------------------------------------------------

MAX_SAMPLE_ENTRIES = 1000


class _Rates(BaseModel):
    model_config = ConfigDict(extra="ignore")
    pps: float = Field(ge=0)
    pps_max: float = Field(ge=0)
    bps: float = Field(ge=0)
    bps_max: float = Field(ge=0)


class _IpRates(_Rates):
    dest_ip: str
    # Outbound from this IP (or port). Absent from older samplers.
    out_pps: Optional[float] = Field(default=None, ge=0)
    out_pps_max: Optional[float] = Field(default=None, ge=0)
    out_bps: Optional[float] = Field(default=None, ge=0)
    out_bps_max: Optional[float] = Field(default=None, ge=0)

    @field_validator("dest_ip", mode="before")
    @classmethod
    def _valid_ip(cls, v):
        return str(ipaddress.ip_address(str(v).strip()))


class _PortRates(_IpRates):
    protocol: Literal["tcp", "udp"]
    dest_port: int = Field(ge=0, le=65535)


class _Sources(BaseModel):
    model_config = ConfigDict(extra="ignore")
    active_max: int = Field(default=0, ge=0)
    top_ip: Optional[str] = None
    top_pps: float = Field(default=0, ge=0)

    @field_validator("top_ip", mode="before")
    @classmethod
    def _valid_ip(cls, v):
        if v in (None, ""):
            return None
        return str(ipaddress.ip_address(str(v).strip()))


class TrafficSampleBatch(BaseModel):
    """One reporting window of normal-traffic counters from a node."""
    model_config = ConfigDict(extra="ignore")

    timestamp: Optional[datetime] = None
    detector: Literal["nftables"]
    event_type: Literal["traffic_sample"]
    window: int = Field(gt=0, le=3600)
    ips: list[_IpRates] = Field(default_factory=list, max_length=MAX_SAMPLE_ENTRIES)
    ports: list[_PortRates] = Field(default_factory=list, max_length=MAX_SAMPLE_ENTRIES)
    sources: _Sources = Field(default_factory=_Sources)


def parse_line(message: str):
    """Parse one netsec JSONL line into a NetsecEvent or TrafficSampleBatch.
    Returns None if it is not valid."""
    try:
        data = json.loads(message)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    model = TrafficSampleBatch if data.get("event_type") == "traffic_sample" else NetsecEvent
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        logger.warning("[NETSEC] Rejected %s: %s", model.__name__, exc.errors()[:3])
        return None


def store(db: Session, parsed, agent_meta: dict):
    """Persist whatever parse_line returned."""
    if isinstance(parsed, TrafficSampleBatch):
        return store_samples(db, parsed, agent_meta)
    return store_event(db, parsed, agent_meta)


def store_samples(db: Session, batch: TrafficSampleBatch, agent_meta: dict) -> int:
    now = datetime.utcnow()
    ts = _to_naive_utc(batch.timestamp, now)
    common = {
        "timestamp": ts,
        "window_seconds": batch.window,
        "agent_id": agent_meta.get("agent_id"),
        "node": agent_meta.get("agent_name") or agent_meta.get("hostname"),
    }
    def _out(r):
        return {"out_pps_avg": r.out_pps, "out_pps_max": r.out_pps_max,
                "out_bps_avg": r.out_bps, "out_bps_max": r.out_bps_max}

    rows = [
        models.TrafficSample(**common, scope="ip", dest_ip=r.dest_ip,
                             pps_avg=r.pps, pps_max=r.pps_max, bps_avg=r.bps, bps_max=r.bps_max,
                             **_out(r))
        for r in batch.ips
    ]
    rows += [
        models.TrafficSample(**common, scope="port", dest_ip=r.dest_ip, protocol=r.protocol,
                             dest_port=r.dest_port, pps_avg=r.pps, pps_max=r.pps_max,
                             bps_avg=r.bps, bps_max=r.bps_max, **_out(r))
        for r in batch.ports
    ]
    rows.append(models.TrafficSample(
        **common, scope="node", src_active_max=batch.sources.active_max,
        src_top_ip=batch.sources.top_ip, src_top_pps=batch.sources.top_pps,
    ))
    db.add_all(rows)
    db.commit()
    return len(rows)


def _to_naive_utc(ts: Optional[datetime], now: datetime) -> datetime:
    if ts is None:
        return now
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    if ts > now + MAX_FUTURE_SKEW:
        return now
    return ts


def store_event(db: Session, event: NetsecEvent, agent_meta: dict) -> models.NetworkEvent:
    """Persist a validated event, attributed to the authenticated agent."""
    now = datetime.utcnow()
    raw = None
    if event.raw is not None:
        raw = event.raw if isinstance(event.raw, str) else json.dumps(event.raw, default=str)
        raw = raw[:RAW_MAX_CHARS]
    row = models.NetworkEvent(
        timestamp=_to_naive_utc(event.timestamp, now),
        received_at=now,
        agent_id=agent_meta.get("agent_id"),
        host=agent_meta.get("hostname"),
        node=agent_meta.get("agent_name") or agent_meta.get("hostname"),
        detector=event.detector,
        event_type=event.event_type,
        source_ip=event.source_ip,
        dest_ip=event.dest_ip,
        dest_port=event.dest_port,
        protocol=event.protocol,
        metric=event.metric,
        value=event.value,
        threshold=event.threshold,
        action=event.action,
        mode=event.mode,
        ttl_seconds=event.ttl,
        scenario=event.scenario,
        raw=raw,
    )
    db.add(row)
    db.commit()
    return row


# ---------------------------------------------------------------------------
# Read side (Network page)
# ---------------------------------------------------------------------------

RISK_ORDER = ["low", "medium", "high", "critical"]


def node_risk(events_1h: int, attacks_1h: int, bans_1h: int, events_24h: int) -> str:
    """Risk level for one node from its recent netsec activity.

    critical: 3+ attack starts in the last hour
    high:     any attack start or ban in the last hour
    medium:   any netsec event in the last 24h
    low:      quiet
    """
    if attacks_1h >= 3:
        return "critical"
    if attacks_1h or bans_1h:
        return "high"
    if events_24h or events_1h:
        return "medium"
    return "low"


def _per_agent_counts(db: Session, since: datetime, *extra_filters) -> dict:
    q = (
        db.query(models.NetworkEvent.agent_id, func.count(models.NetworkEvent.id))
        .filter(models.NetworkEvent.timestamp >= since, *extra_filters)
        .group_by(models.NetworkEvent.agent_id)
    )
    return {agent_id: n for agent_id, n in q.all()}


def build_summary(db: Session, *, hours: int = 24, node: Optional[str] = None,
                  detector: Optional[str] = None, limit: int = 100) -> dict:
    """Aggregates for the Network page over the last *hours*."""
    now = datetime.utcnow()
    since = now - timedelta(hours=hours)
    E = models.NetworkEvent

    base = db.query(E).filter(E.timestamp >= since)
    if node:
        base = base.filter(E.node == node)
    if detector:
        base = base.filter(E.detector == detector)

    recent = base.order_by(E.timestamp.desc(), E.id.desc()).limit(limit).all()
    total = base.count()

    def _count(*filters):
        return base.filter(*filters).count()

    attacks = _count(E.event_type == "attack_start")
    bans = _count(E.action == "ban")
    enforce = _count(E.mode == "enforce")
    unique_sources = (
        base.filter(E.source_ip.isnot(None))
        .with_entities(func.count(func.distinct(E.source_ip))).scalar() or 0
    )
    peak_pps = (
        base.filter(E.metric == "pps").with_entities(func.max(E.value)).scalar()
    )

    top_sources = (
        base.filter(E.source_ip.isnot(None))
        .with_entities(E.source_ip, func.count(E.id).label("n"),
                       func.max(E.timestamp).label("last"))
        .group_by(E.source_ip)
        .order_by(func.count(E.id).desc())
        .limit(10).all()
    )
    top_ports = (
        base.filter(E.dest_port.isnot(None))
        .with_entities(E.dest_ip, E.dest_port, E.protocol, func.count(E.id).label("n"))
        .group_by(E.dest_ip, E.dest_port, E.protocol)
        .order_by(func.count(E.id).desc())
        .limit(10).all()
    )

    nodes = [r[0] for r in db.query(E.node).distinct().all() if r[0]]

    return {
        "hours": hours,
        "node": node,
        "detector": detector,
        "nodes": sorted(nodes),
        "total": total,
        "attacks": attacks,
        "bans": bans,
        # Phases 0-2 run alert-only; show that plainly unless a node reports enforce.
        "enforcing": enforce > 0,
        "unique_sources": unique_sources,
        "peak_pps": peak_pps,
        "events": recent,
        "top_sources": [{"ip": ip, "count": n, "last": last} for ip, n, last in top_sources],
        "top_ports": [{"dest_ip": ip, "port": p, "protocol": proto, "count": n}
                      for ip, p, proto, n in top_ports],
    }


def per_agent_activity(db: Session) -> dict:
    """{agent_id: {"events_24h", "attacks_1h", "bans_1h", "last_event", "risk"}}."""
    now = datetime.utcnow()
    h1, h24 = now - timedelta(hours=1), now - timedelta(hours=24)
    E = models.NetworkEvent

    ev24 = _per_agent_counts(db, h24)
    ev1 = _per_agent_counts(db, h1)
    att1 = _per_agent_counts(db, h1, E.event_type == "attack_start")
    ban1 = _per_agent_counts(db, h1, E.action == "ban")
    last = dict(
        db.query(E.agent_id, func.max(E.timestamp)).group_by(E.agent_id).all()
    )

    out = {}
    for agent_id in set(ev24) | set(last):
        out[agent_id] = {
            "events_24h": ev24.get(agent_id, 0),
            "attacks_1h": att1.get(agent_id, 0),
            "bans_1h": ban1.get(agent_id, 0),
            "last_event": last.get(agent_id),
            "risk": node_risk(ev1.get(agent_id, 0), att1.get(agent_id, 0),
                              ban1.get(agent_id, 0), ev24.get(agent_id, 0)),
        }
    return out


# ---------------------------------------------------------------------------
# Traffic (from the count-only sampler) for the Network page
# ---------------------------------------------------------------------------

# A node whose newest sample is older than this is shown as "no recent sample"
# rather than with stale numbers (the sampler writes every 5 minutes).
TRAFFIC_FRESH_SECONDS = 15 * 60
# Chart resolution cap per node, so 7 days of 5-minute samples stay light.
TRAFFIC_MAX_POINTS = 288


def build_traffic(db: Session, *, hours: int = 24, node: Optional[str] = None,
                  start: Optional[datetime] = None, end: Optional[datetime] = None) -> dict:
    """Traffic to and from the watched (game) IPs, from `traffic_samples`.

    One sample window holds one `ip`-scope row per watched IP (inbound, plus
    outbound from samplers that count it); a node's total for that window is
    the sum over its IPs. Returns per-node latest values with a per-IP and
    per-port breakdown, range peaks, and bucketed time series for the chart
    (per node; per IP too when *node* is set). Everything is measured on the
    node by nftables counters; nothing here is estimated.

    *start*/*end* (naive UTC) pick an explicit window instead of the last
    *hours*, e.g. the minutes around one attack.
    """
    now = datetime.utcnow()
    since = start or (now - timedelta(hours=hours))
    until = end or now
    hours = max((until - since).total_seconds() / 3600, 1 / 12)
    S = models.TrafficSample

    q = db.query(S.node, S.agent_id, S.timestamp, S.dest_ip, S.pps_avg, S.pps_max,
                 S.bps_avg, S.bps_max, S.out_pps_avg, S.out_bps_avg).filter(
        S.scope == "ip", S.timestamp >= since, S.timestamp <= until)
    if node:
        q = q.filter(S.node == node)

    windows: dict = {}   # (node, ts) -> aggregate for one sample window
    for n, agent_id, ts, ip, pps, pps_max, bps, bps_max, out_pps, out_bps in q.all():
        w = windows.setdefault((n, ts), {"agent_id": agent_id, "pps": 0.0, "bps": 0.0,
                                         "pps_max": 0.0, "bps_max": 0.0,
                                         "out_pps": None, "out_bps": None, "ips": {}})
        w["pps"] += pps or 0.0
        w["bps"] += bps or 0.0
        w["pps_max"] = max(w["pps_max"], pps_max or 0.0)
        w["bps_max"] = max(w["bps_max"], bps_max or 0.0)
        if out_pps is not None or out_bps is not None:
            w["out_pps"] = (w["out_pps"] or 0.0) + (out_pps or 0.0)
            w["out_bps"] = (w["out_bps"] or 0.0) + (out_bps or 0.0)
        if ip:
            w["ips"][ip] = {"pps": pps or 0.0, "bps": bps or 0.0, "pps_max": pps_max or 0.0,
                            "out_pps": out_pps, "out_bps": out_bps}

    # Source-side context (busiest single source) from the node-scope rows.
    src_q = db.query(S.node, S.timestamp, S.src_active_max, S.src_top_ip, S.src_top_pps).filter(
        S.scope == "node", S.timestamp >= since, S.timestamp <= until)
    if node:
        src_q = src_q.filter(S.node == node)
    sources = {(n, ts): (active, top_ip, top_pps) for n, ts, active, top_ip, top_pps in src_q.all()}

    per_node: dict = {}
    for (n, ts), w in sorted(windows.items(), key=lambda kv: kv[0][1]):
        per_node.setdefault(n, []).append((ts, w))

    bucket_s = max(300, int(hours * 3600 / TRAFFIC_MAX_POINTS))

    def _bucketed(rows, pick):
        """[(ts, {pps, bps, out_pps, out_bps})] -> chart points (bucket means)."""
        buckets: dict = {}
        for ts, v in rows:
            key = calendar.timegm(ts.utctimetuple()) // bucket_s * bucket_s  # naive = UTC
            b = buckets.setdefault(key, [0.0, 0.0, 0.0, 0.0, 0, 0])
            b[0] += v["pps"]
            b[1] += v["bps"]
            b[4] += 1
            if v["out_pps"] is not None:
                b[2] += v["out_pps"]
                b[3] += v["out_bps"] or 0.0
                b[5] += 1
        return [
            {"t": datetime.fromtimestamp(k, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "pps": round(b[0] / b[4], 1), "mbps": round(b[1] / b[4] / 1e6, 3),
             "out_pps": round(b[2] / b[5], 1) if b[5] else None,
             "out_mbps": round(b[3] / b[5] / 1e6, 3) if b[5] else None}
            for k, b in sorted(buckets.items())
        ]

    nodes_out = {}
    series = []
    ip_series = []
    peak = None
    for n in sorted(per_node):
        rows = per_node[n]
        last_ts, last_w = rows[-1]
        age = (now - last_ts).total_seconds()
        active, top_ip, top_pps = sources.get((n, last_ts), (None, None, None))
        # Two different peaks, kept apart so they are never compared:
        # the highest 5-minute total for the node, and the highest 10-second
        # rate any single IP hit (what a flood threshold is checked against).
        node_peak_total = max(w["pps"] for _, w in rows)
        node_peak_pps = max(w["pps_max"] for _, w in rows)
        node_peak_bps = max(w["bps_max"] for _, w in rows)
        ip_peaks: dict = {}
        for _, w in rows:
            for ip, v in w["ips"].items():
                ip_peaks[ip] = max(ip_peaks.get(ip, 0.0), v["pps_max"])
        ips_detail = [
            {"ip": ip, "pps": v["pps"], "mbps": v["bps"] / 1e6,
             "out_pps": v["out_pps"],
             "out_mbps": (v["out_bps"] / 1e6) if v["out_bps"] is not None else None,
             "peak_pps": ip_peaks.get(ip, 0.0)}
            for ip, v in sorted(last_w["ips"].items(), key=lambda kv: -kv[1]["pps"])
        ]
        nodes_out[n] = {
            "agent_id": last_w["agent_id"],
            "last_sample": last_ts,
            "fresh": age <= TRAFFIC_FRESH_SECONDS,
            "pps": last_w["pps"],
            "mbps": last_w["bps"] / 1e6,
            "out_pps": last_w["out_pps"],
            "out_mbps": (last_w["out_bps"] / 1e6) if last_w["out_bps"] is not None else None,
            "ips": sorted(last_w["ips"]),
            "ips_detail": ips_detail,
            "ports": _latest_ports(db, n, last_ts),
            "peak_total_pps": node_peak_total,
            "peak_pps": node_peak_pps,
            "peak_mbps": node_peak_bps / 1e6,
            "src_active": active,
            "src_top_ip": top_ip,
            "src_top_pps": top_pps,
        }
        if peak is None or node_peak_pps > peak["pps"]:
            peak = {"pps": node_peak_pps, "node": n}

        series.append({"node": n, "points": _bucketed(rows, None)})

        if node:
            # One line per IP of the selected node (busiest first). Past four
            # lines the rest fold into "other IPs" so colours stay distinct.
            totals: dict = {}
            for _, w in rows:
                for ip, v in w["ips"].items():
                    totals[ip] = totals.get(ip, 0.0) + v["pps"]
            ranked = sorted(totals, key=lambda ip: -totals[ip])
            keep = ranked if len(ranked) <= 4 else ranked[:3]
            for ip in keep:
                pts = [(ts, w["ips"][ip]) for ts, w in rows if ip in w["ips"]]
                ip_series.append({"node": ip, "points": _bucketed(pts, None)})
            rest = [ip for ip in ranked if ip not in keep]
            if rest:
                pts = []
                for ts, w in rows:
                    vals = [w["ips"][ip] for ip in rest if ip in w["ips"]]
                    if vals:
                        outs = [v for v in vals if v["out_pps"] is not None]
                        pts.append((ts, {
                            "pps": sum(v["pps"] for v in vals), "bps": sum(v["bps"] for v in vals),
                            "out_pps": sum(v["out_pps"] for v in outs) if outs else None,
                            "out_bps": sum(v["out_bps"] or 0.0 for v in outs) if outs else None,
                        }))
                ip_series.append({"node": f"{len(rest)} other IPs", "points": _bucketed(pts, None)})

    fresh = [v for v in nodes_out.values() if v["fresh"]]
    fresh_out = [v for v in fresh if v["out_mbps"] is not None]
    return {
        "nodes": nodes_out,
        "series": series,
        "ip_series": ip_series,
        "has_out": any(v["out_mbps"] is not None for v in nodes_out.values()),
        "peak": peak,
        "bucket_seconds": bucket_s,
        "now_pps": sum(v["pps"] for v in fresh) if fresh else None,
        "now_mbps": sum(v["mbps"] for v in fresh) if fresh else None,
        "now_out_mbps": sum(v["out_mbps"] for v in fresh_out) if fresh_out else None,
        "fresh_nodes": len(fresh),
    }


TRAFFIC_PORTS_SHOWN = 10


def _latest_ports(db: Session, node_name: str, ts: datetime) -> list:
    """Busiest game ports (by inbound pps) in a node's newest sample window."""
    S = models.TrafficSample
    rows = (
        db.query(S.dest_ip, S.protocol, S.dest_port, S.pps_avg, S.pps_max, S.bps_avg,
                 S.out_pps_avg, S.out_bps_avg)
        .filter(S.scope == "port", S.node == node_name, S.timestamp == ts)
        .order_by(S.pps_avg.desc())
        .limit(TRAFFIC_PORTS_SHOWN)
        .all()
    )
    return [
        {"ip": ip, "protocol": proto, "port": port, "pps": pps or 0.0, "peak_pps": pps_max or 0.0,
         "mbps": (bps or 0.0) / 1e6, "out_pps": out_pps,
         "out_mbps": (out_bps / 1e6) if out_bps is not None else None}
        for ip, proto, port, pps, pps_max, bps, out_pps, out_bps in rows
    ]
