"""
test_traffic_baseline.py — Phase 2 traffic baselines.

Covers: traffic_sample line validation and storage (ip/port/node rows,
attribution to the agent), percentile + suggestion maths, the minimum
coverage gate, baseline view aggregation (SQLite/Python path, and the
Postgres percentile_cont path when OVS_TEST_PG_URL is set), and the
baseline template rendering.
"""
import json
import os
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.models import Base
from app.services import baseline_service, netsec_service

_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                        poolclass=StaticPool)
Base.metadata.create_all(_engine)
_Session = sessionmaker(bind=_engine)

_META = {"agent_id": "agent-sg3", "hostname": "srvovssg3", "agent_name": "SG3"}

_LINE = {
    "timestamp": "2026-12-20T08:05:00Z",
    "detector": "nftables",
    "event_type": "traffic_sample",
    "window": 300,
    "ips": [{"dest_ip": "139.99.36.18", "pps": 1400, "pps_max": 2200, "bps": 1.4e6, "bps_max": 2.2e6}],
    "ports": [
        {"dest_ip": "139.99.36.18", "protocol": "udp", "dest_port": 25702,
         "pps": 1290, "pps_max": 1990, "bps": 1.3e6, "bps_max": 2.0e6},
        {"dest_ip": "139.99.36.18", "protocol": "tcp", "dest_port": 1544,
         "pps": 120, "pps_max": 200, "bps": 8e4, "bps_max": 1.2e5},
    ],
    "sources": {"active_max": 42, "top_ip": "203.0.113.9", "top_pps": 310},
}


def _clean(s):
    s.query(models.TrafficSample).delete()
    s.commit()


# ---------------------------------------------------------------------------
# Parsing and storage
# ---------------------------------------------------------------------------

def test_parse_and_store_traffic_sample():
    s = _Session()
    _clean(s)
    parsed = netsec_service.parse_line(json.dumps(_LINE))
    assert isinstance(parsed, netsec_service.TrafficSampleBatch)
    n = netsec_service.store(s, parsed, _META)
    assert n == 4  # 1 ip + 2 ports + 1 node
    rows = s.query(models.TrafficSample).all()
    assert {r.scope for r in rows} == {"ip", "port", "node"}
    assert all(r.node == "SG3" and r.agent_id == "agent-sg3" for r in rows)
    node_row = next(r for r in rows if r.scope == "node")
    assert node_row.src_active_max == 42 and node_row.src_top_ip == "203.0.113.9"
    s.close()


def test_traffic_sample_out_fields_stored_and_optional():
    s = _Session()
    _clean(s)
    line = json.loads(json.dumps(_LINE))
    line["ips"][0].update(out_pps=1457, out_pps_max=2000, out_bps=11e6, out_bps_max=14e6)
    netsec_service.store(s, netsec_service.parse_line(json.dumps(line)), _META)
    ip_row = s.query(models.TrafficSample).filter_by(scope="ip").one()
    assert ip_row.out_pps_avg == 1457 and ip_row.out_bps_avg == 11e6
    port_row = s.query(models.TrafficSample).filter_by(scope="port").first()
    assert port_row.out_pps_avg is None          # old-shape port rows still accepted
    bad = json.loads(json.dumps(_LINE))
    bad["ips"][0]["out_pps"] = -5
    assert netsec_service.parse_line(json.dumps(bad)) is None
    s.close()


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(window=0),
    lambda d: d["ports"][0].update(protocol="icmp"),
    lambda d: d["ports"][0].update(dest_port=99999),
    lambda d: d["ips"][0].update(pps=-1),
    lambda d: d["ips"][0].update(dest_ip="not-an-ip"),
    lambda d: d.update(detector="fastnetmon"),
    lambda d: d.update(ports=[_LINE["ports"][0]] * (netsec_service.MAX_SAMPLE_ENTRIES + 1)),
])
def test_invalid_traffic_samples_rejected(mutate):
    d = json.loads(json.dumps(_LINE))
    mutate(d)
    assert netsec_service.parse_line(json.dumps(d)) is None


# ---------------------------------------------------------------------------
# Maths
# ---------------------------------------------------------------------------

def test_percentile_matches_linear_interpolation():
    vals = list(range(1, 101))  # 1..100
    assert baseline_service.percentile(vals, 0.5) == pytest.approx(50.5)
    assert baseline_service.percentile(vals, 0.99) == pytest.approx(99.01)
    assert baseline_service.percentile([], 0.5) is None


def test_suggest_needs_coverage_and_takes_the_higher_bound(monkeypatch):
    monkeypatch.setenv("BASELINE_MIN_COVERAGE_DAYS", "7")
    assert baseline_service.suggest(10_000, 12_000, 3.0, 1000) is None  # still collecting
    # p99*2 = 20,000 beats max*1.25 = 15,000 -> 20,000
    assert baseline_service.suggest(10_000, 12_000, 8.0, 1000) == 20_000
    # one huge spike: max*1.25 = 62,500 -> rounded up to 63,000
    assert baseline_service.suggest(10_000, 50_000, 8.0, 1000) == 63_000


# ---------------------------------------------------------------------------
# View aggregation
# ---------------------------------------------------------------------------

def _seed(s, *, days=8, per_day=24):
    """Hourly samples for `days` days; traffic peaks at 13:00 UTC."""
    now = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    for i in range(days * per_day):
        ts = now - timedelta(hours=i)
        busy = 3.0 if ts.hour == 13 else 1.0
        common = dict(timestamp=ts, window_seconds=300, agent_id="agent-sg3", node="SG3")
        s.add(models.TrafficSample(**common, scope="ip", dest_ip="139.99.36.18",
                                   pps_avg=1000 * busy, pps_max=1500 * busy,
                                   bps_avg=1e6 * busy, bps_max=1.5e6 * busy))
        s.add(models.TrafficSample(**common, scope="port", dest_ip="139.99.36.18", protocol="udp",
                                   dest_port=25702, pps_avg=900 * busy, pps_max=1400 * busy,
                                   bps_avg=9e5 * busy, bps_max=1.4e6 * busy))
        s.add(models.TrafficSample(**common, scope="node", src_active_max=40,
                                   src_top_ip="203.0.113.9", src_top_pps=200 * busy))
    s.commit()


def _check_view(ctx):
    ip = ctx["ips"][0]
    assert ip["node"] == "SG3" and ip["dest_ip"] == "139.99.36.18"
    assert ip["pps_max_top"] == 4500 and ip["peak_hour"] == 13
    assert ip["coverage_days"] > 7
    # p99 of peaks is 4500 (8 of 192 samples are busy) -> max(9000, 5625) = 9000
    assert ip["suggested_pps"] == 9000
    assert ip["suggested_mbps"] == pytest.approx(10.0)  # max(9.0, 5.625) Mbps -> 10
    port = ctx["ports"][0]
    assert port["dest_port"] == 25702 and port["protocol"] == "udp"
    src = ctx["sources"][0]
    assert src["src_top_pps_top"] == 600 and src["suggested_src_pps"] == 1200
    assert ctx["has_data"] and ctx["nodes"] == ["SG3"]


def test_baseline_view_python_path(monkeypatch):
    monkeypatch.setenv("BASELINE_MIN_COVERAGE_DAYS", "7")
    s = _Session()
    _clean(s)
    _seed(s)
    _check_view(baseline_service.build_baseline_view(s, days=14))
    s.close()


def test_baseline_withholds_suggestion_until_coverage(monkeypatch):
    monkeypatch.setenv("BASELINE_MIN_COVERAGE_DAYS", "7")
    s = _Session()
    _clean(s)
    _seed(s, days=2)
    ctx = baseline_service.build_baseline_view(s, days=14)
    assert ctx["ips"][0]["suggested_pps"] is None
    assert ctx["sources"][0]["suggested_src_pps"] is None
    s.close()


@pytest.mark.skipif(not os.getenv("OVS_TEST_PG_URL"), reason="set OVS_TEST_PG_URL to test the Postgres path")
def test_baseline_view_postgres_path(monkeypatch):
    monkeypatch.setenv("BASELINE_MIN_COVERAGE_DAYS", "7")
    eng = create_engine(os.environ["OVS_TEST_PG_URL"])
    models.TrafficSample.__table__.drop(eng, checkfirst=True)
    models.TrafficSample.__table__.create(eng)
    s = sessionmaker(bind=eng)()
    try:
        _seed(s)
        _check_view(baseline_service.build_baseline_view(s, days=14))
    finally:
        s.close()
        models.TrafficSample.__table__.drop(eng, checkfirst=True)


def test_baseline_template_renders(monkeypatch):
    monkeypatch.setenv("BASELINE_MIN_COVERAGE_DAYS", "7")
    from fastapi.templating import Jinja2Templates
    s = _Session()
    _clean(s)
    _seed(s)
    ctx = baseline_service.build_baseline_view(s, days=14)
    tpl = Jinja2Templates(directory="templates").get_template("network_baseline.html")
    request = SimpleNamespace(url=SimpleNamespace(path="/network/baseline"), state=SimpleNamespace(
        user={"username": "a", "role": "admin"}), cookies={}, headers={})
    html = tpl.render(request=request, **ctx)
    assert "139.99.36.18" in html and "9,000" in html and "13:00" in html
    _clean(s)
    empty = tpl.render(request=request, **baseline_service.build_baseline_view(s, days=14))
    assert "No traffic samples yet" in empty
    s.close()
