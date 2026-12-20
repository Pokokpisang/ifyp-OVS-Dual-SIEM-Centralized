"""
baseline_service — Phase 2 tuning: normal-traffic baselines and suggested
thresholds from `traffic_samples`.

Read-only and advisory: the suggestions are numbers for an operator to copy
into FastNetMon / CrowdSec / nftables on the node. Nothing here changes a
node.

How a suggestion is made (per game IP, and per node for single sources):

    suggested = round_up( max(p99_of_window_peaks * PEAK_MULTIPLIER,
                              highest_peak        * MAX_MULTIPLIER), step )

i.e. comfortably above both the busiest 1% of normal windows and the single
busiest moment seen. No suggestion is offered until MIN_COVERAGE_DAYS of
samples exist, because a threshold set from a quiet weekday will ban a busy
Saturday.

Percentiles use linear interpolation (same as Postgres percentile_cont). On
Postgres the aggregation runs in SQL; elsewhere (tests, SQLite) in Python.
"""
import math
import os
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import models

PEAK_MULTIPLIER = 2.0
MAX_MULTIPLIER = 1.25
DEFAULT_DAYS = 14


def min_coverage_days() -> float:
    try:
        return max(0.0, float(os.getenv("BASELINE_MIN_COVERAGE_DAYS", "7")))
    except ValueError:
        return 7.0


def percentile(values: list, q: float) -> Optional[float]:
    """Linear-interpolated percentile, q in [0, 1]."""
    if not values:
        return None
    v = sorted(values)
    pos = (len(v) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return v[lo] + (v[hi] - v[lo]) * (pos - lo)


def round_up(x: float, step: float) -> float:
    return math.ceil(x / step) * step if x > 0 else step


def suggest(p99_peak: Optional[float], highest: Optional[float], coverage_days: float,
            step: float) -> Optional[float]:
    if p99_peak is None or highest is None or coverage_days < min_coverage_days():
        return None
    return round_up(max(p99_peak * PEAK_MULTIPLIER, highest * MAX_MULTIPLIER), step)


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

_STAT_COLS = ("pps_avg", "pps_max", "bps_max")


def _aggregate_python(rows: Iterable, key_fn, value_cols) -> dict:
    groups = defaultdict(lambda: {"n": 0, "first": None, "last": None, "vals": defaultdict(list),
                                  "hours": defaultdict(list)})
    for r in rows:
        g = groups[key_fn(r)]
        g["n"] += 1
        g["first"] = r.timestamp if g["first"] is None else min(g["first"], r.timestamp)
        g["last"] = r.timestamp if g["last"] is None else max(g["last"], r.timestamp)
        for c in value_cols:
            val = getattr(r, c)
            if val is not None:
                g["vals"][c].append(val)
        first_col = value_cols[0]
        if getattr(r, first_col) is not None:
            g["hours"][r.timestamp.hour].append(getattr(r, first_col))
    out = {}
    for k, g in groups.items():
        stats = {"samples": g["n"], "first": g["first"], "last": g["last"]}
        for c in value_cols:
            vals = g["vals"][c]
            stats[f"{c}_p50"] = percentile(vals, 0.50)
            stats[f"{c}_p95"] = percentile(vals, 0.95)
            stats[f"{c}_p99"] = percentile(vals, 0.99)
            stats[f"{c}_top"] = max(vals) if vals else None
        hours = {h: sum(v) / len(v) for h, v in g["hours"].items() if v}
        stats["peak_hour"] = max(hours, key=hours.get) if hours else None
        out[k] = stats
    return out


def _aggregate_postgres(db: Session, base, key_cols, value_cols) -> dict:
    T = models.TrafficSample
    sel = list(key_cols) + [func.count(T.id), func.min(T.timestamp), func.max(T.timestamp)]
    for c in value_cols:
        col = getattr(T, c)
        sel += [
            func.percentile_cont(0.50).within_group(col),
            func.percentile_cont(0.95).within_group(col),
            func.percentile_cont(0.99).within_group(col),
            func.max(col),
        ]
    out = {}
    for row in base.with_entities(*sel).group_by(*key_cols).all():
        k = tuple(row[: len(key_cols)])
        k = k[0] if len(k) == 1 else k
        i = len(key_cols)
        stats = {"samples": row[i], "first": row[i + 1], "last": row[i + 2]}
        i += 3
        for c in value_cols:
            stats[f"{c}_p50"], stats[f"{c}_p95"], stats[f"{c}_p99"], stats[f"{c}_top"] = row[i:i + 4]
            i += 4
        out[k] = stats

    # Busiest hour of day (UTC) by mean of the first value column.
    hour = func.extract("hour", T.timestamp)
    first = getattr(T, value_cols[0])
    best = {}
    for row in base.with_entities(*key_cols, hour, func.avg(first)).group_by(*key_cols, hour).all():
        k = tuple(row[: len(key_cols)])
        k = k[0] if len(k) == 1 else k
        h, avg = int(row[len(key_cols)]), row[len(key_cols) + 1]
        if avg is not None and (k not in best or avg > best[k][1]):
            best[k] = (h, avg)
    for k, stats in out.items():
        stats["peak_hour"] = best.get(k, (None, None))[0]
    return out


def _aggregate(db: Session, scope: str, since: datetime, node: Optional[str], key_attrs, value_cols):
    T = models.TrafficSample
    base = db.query(T).filter(T.scope == scope, T.timestamp >= since)
    if node:
        base = base.filter(T.node == node)
    if db.get_bind().dialect.name == "postgresql":
        return _aggregate_postgres(db, base, [getattr(T, a) for a in key_attrs], value_cols)

    def key_fn(r):
        k = tuple(getattr(r, a) for a in key_attrs)
        return k[0] if len(k) == 1 else k

    return _aggregate_python(base.all(), key_fn, value_cols)


def _mbps(bps: Optional[float]) -> Optional[float]:
    return bps / 1e6 if bps else None


def _coverage_days(stats: dict) -> float:
    if not stats.get("first") or not stats.get("last"):
        return 0.0
    return (stats["last"] - stats["first"]).total_seconds() / 86400


def build_baseline_view(db: Session, *, days: int = DEFAULT_DAYS, node: Optional[str] = None,
                        port_limit: int = 50) -> dict:
    since = datetime.utcnow() - timedelta(days=days)
    T = models.TrafficSample

    ip_stats = _aggregate(db, "ip", since, node, ("node", "dest_ip"), _STAT_COLS)
    port_stats = _aggregate(db, "port", since, node, ("node", "dest_ip", "protocol", "dest_port"), _STAT_COLS)
    src_stats = _aggregate(db, "node", since, node, ("node",), ("src_top_pps", "src_active_max"))

    ips = []
    for (n, ip), st in ip_stats.items():
        cov = _coverage_days(st)
        ips.append({
            "node": n, "dest_ip": ip, **st, "coverage_days": cov,
            "suggested_pps": suggest(st["pps_max_p99"], st["pps_max_top"], cov, 1000),
            "suggested_mbps": _mbps(suggest(st["bps_max_p99"], st["bps_max_top"], cov, 10e6)),
        })
    ips.sort(key=lambda r: (-(r["pps_max_p99"] or 0)))

    ports = []
    for (n, ip, proto, port), st in port_stats.items():
        ports.append({"node": n, "dest_ip": ip, "protocol": proto, "dest_port": port, **st,
                      "coverage_days": _coverage_days(st)})
    ports.sort(key=lambda r: (-(r["pps_max_p99"] or 0)))
    ports_total = len(ports)
    ports = ports[:port_limit]

    sources = []
    for n, st in src_stats.items():
        cov = _coverage_days(st)
        sources.append({
            "node": n, **st, "coverage_days": cov,
            "suggested_src_pps": suggest(st["src_top_pps_p99"], st["src_top_pps_top"], cov, 100),
        })
    sources.sort(key=lambda r: r["node"] or "")

    nodes = [r[0] for r in db.query(T.node).distinct().all() if r[0]]
    return {
        "days": days,
        "node": node,
        "nodes": sorted(nodes),
        "min_coverage_days": min_coverage_days(),
        "peak_multiplier": PEAK_MULTIPLIER,
        "max_multiplier": MAX_MULTIPLIER,
        "ips": ips,
        "ports": ports,
        "ports_total": ports_total,
        "sources": sources,
        "has_data": bool(ips or ports or sources),
    }
