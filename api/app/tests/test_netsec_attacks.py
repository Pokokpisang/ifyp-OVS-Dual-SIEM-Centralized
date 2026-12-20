"""
test_netsec_attacks.py — DDoS attack incidents and the attack details page.

Covers: parsing FastNetMon's notify-script report (fields, protocol
breakdown, packet dump incl. IPv6, top sources/ports, non-report input),
pairing attack_start/attack_end into incidents (back-to-back attacks,
ongoing, lost end), the sampler window around an attack, the end-to-end
path from fastnetmon_notify.build_event through ingest, and rendering of
the attack page and the Network page attacks table (escaping, links, the
time-zone markup).
"""
import json
import os
import sys
from datetime import datetime, timedelta
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.models import Base
from app.services import attack_service, dashboard_service, netsec_service

_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                        poolclass=StaticPool)
Base.metadata.create_all(_engine)
_Session = sessionmaker(bind=_engine)

_META = {"agent_id": "agent-sg4", "hostname": "srvovssg4", "agent_name": "SG4"}

REPORT = """IP: 139.99.71.14
Attack type: udp_flood
Initial attack power: 48211 packets per second
Peak attack power: 50102 packets per second
Attack direction: incoming
Attack protocol: udp
Total incoming traffic: 183 mbps
Total outgoing traffic: 2 mbps
Total incoming pps: 48211 packets per second
Total outgoing pps: 1320 packets per second
Total incoming flows: 0 flows per second
Total outgoing flows: 0 flows per second
Incoming ip fragmented traffic: 4 mbps
Outgoing ip fragmented traffic: 0 mbps
Incoming ip fragmented pps: 812 packets per second
Outgoing ip fragmented pps: 0 packets per second
Incoming tcp traffic: 0 mbps
Outgoing tcp traffic: 1 mbps
Incoming tcp pps: 112 packets per second
Outgoing tcp pps: 930 packets per second
Incoming udp traffic: 182 mbps
Outgoing udp traffic: 1 mbps
Incoming udp pps: 48021 packets per second
Outgoing udp pps: 388 packets per second


Attack traffic dump

2026-12-20 11:24:11.402100 45.83.64.17:53 > 139.99.71.14:27015 protocol: udp frag: 0  packets: 1 size: 1240 bytes ttl: 54 sample ratio: 1 
2026-12-20 11:24:11.439100 45.83.64.17:53 > 139.99.71.14:27015 protocol: udp frag: 0  packets: 1 size: 468 bytes ttl: 52 sample ratio: 1 
2026-12-20 11:24:11.476100 185.220.101.33:123 > 139.99.71.14:27015 protocol: udp frag: 1  packets: 1 size: 512 bytes ttl: 48 sample ratio: 1 
2026-12-20 11:24:11.500000 2001:db8::7:443 > 139.99.71.14:25565 protocol: tcp flags: syn frag: 0  packets: 1 size: 60 bytes ttl: 50 sample ratio: 1 
garbage line that is not a packet


Flow dump

"""


def _clean(s):
    s.query(models.NetworkEvent).delete()
    s.query(models.TrafficSample).delete()
    s.query(models.AgentRecord).delete()
    s.commit()


def _ev(s, ts, event_type, ip="139.99.71.14", raw=None, agent="agent-sg4", node="SG4", **kw):
    row = models.NetworkEvent(timestamp=ts, agent_id=agent, node=node, detector="fastnetmon",
                              event_type=event_type, dest_ip=ip, metric="pps", value=48211,
                              threshold=20000, scenario="incoming_flood", raw=raw, **kw)
    s.add(row)
    s.commit()
    return row


# ---------------------------------------------------------------------------
# Report parsing
# ---------------------------------------------------------------------------

def test_parse_report_fields_and_breakdown():
    r = attack_service.parse_fastnetmon_report(REPORT)
    assert r["target_ip"] == "139.99.71.14"
    assert r["attack_type"] == "udp_flood" and r["protocol"] == "udp" and r["direction"] == "incoming"
    assert r["initial_pps"] == 48211 and r["peak_pps"] == 50102
    assert r["in_mbps"] == 183 and r["out_pps"] == 1320
    rows = {b["key"]: b for b in r["breakdown"]}
    assert rows["udp"]["in_pps"] == 48021 and rows["frag"]["in_pps"] == 812
    assert "syn" not in rows and "icmp" not in rows   # absent lines are not invented


def test_parse_report_packets_and_tops():
    r = attack_service.parse_fastnetmon_report(REPORT)
    assert r["packets_total"] == 4                     # the garbage line is skipped
    first = r["packets"][0]
    assert (first["src"], first["sport"], first["dst"], first["dport"]) == ("45.83.64.17", 53, "139.99.71.14", 27015)
    assert first["size"] == 1240 and first["ttl"] == 54 and first["fragmented"] is False
    assert r["packets"][2]["fragmented"] is True
    v6 = r["packets"][3]
    assert v6["src"] == "2001:db8::7" and v6["sport"] == 443 and v6["flags"] == "syn"
    assert r["top_sources"][0] == {"key": "45.83.64.17", "packets": 2, "share": 0.5}
    assert r["top_ports"][0]["key"] == "udp/27015"
    assert {p["key"] for p in r["top_source_ports"]} == {"udp/53", "udp/123", "tcp/443"}
    assert r["avg_packet_size"] == (1240 + 468 + 512 + 60) / 4


def test_parse_report_rejects_non_reports():
    assert attack_service.parse_fastnetmon_report(None) is None
    assert attack_service.parse_fastnetmon_report("") is None
    assert attack_service.parse_fastnetmon_report('{"decisions": []}') is None
    # "unknown" attack type is shown as unclassified, not as a name
    r = attack_service.parse_fastnetmon_report("IP: 10.0.0.1\nAttack type: unknown\nInitial attack power: 5 packets per second\n")
    assert r["attack_type"] is None and r["packets"] == [] and r["initial_pps"] == 5


def test_attack_label():
    assert attack_service.attack_label("udp_flood", None) == "UDP flood"
    assert attack_service.attack_label("syn_flood", "x") == "SYN flood"
    assert attack_service.attack_label(None, "incoming_flood") == "Incoming flood"
    assert attack_service.attack_label(None, None) == "Attack"


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

def test_pairs_back_to_back_attacks_and_flags_ongoing():
    s = _Session()
    _clean(s)
    now = datetime.utcnow()
    a1 = _ev(s, now - timedelta(hours=3), "attack_start", raw=REPORT)
    _ev(s, now - timedelta(hours=2, minutes=28), "attack_end")
    a2 = _ev(s, now - timedelta(hours=2), "attack_start")
    _ev(s, now - timedelta(hours=1, minutes=30), "attack_end")
    other = _ev(s, now - timedelta(minutes=10), "attack_start", ip="139.99.4.216")  # no end yet
    lost = _ev(s, now - timedelta(hours=30), "attack_start", ip="15.235.204.21")   # end never came

    incs = {i["id"]: i for i in attack_service.list_attacks(s, hours=24)}
    assert set(incs) == {a1.id, a2.id, other.id}          # the 30 h one is outside 24 h
    assert incs[a1.id]["duration_s"] == 32 * 60 and incs[a1.id]["has_report"]
    assert incs[a1.id]["peak_pps"] == 50102 and incs[a1.id]["top_source"] == "45.83.64.17"
    assert incs[a1.id]["label"] == "UDP flood"
    assert incs[a2.id]["duration_s"] == 30 * 60 and not incs[a2.id]["has_report"]
    assert incs[a2.id]["label"] == "Incoming flood"
    assert incs[other.id]["ongoing"] and incs[other.id]["end"] is None
    assert list(incs) == sorted(incs, reverse=True)           # newest first

    lost_inc = attack_service.list_attacks(s, hours=168)
    lost_inc = next(i for i in lost_inc if i["id"] == lost.id)
    assert not lost_inc["ongoing"] and lost_inc["duration_s"] is None
    s.close()


def test_get_attack_pairs_the_right_end():
    s = _Session()
    _clean(s)
    now = datetime.utcnow()
    _ev(s, now - timedelta(hours=3), "attack_start")
    end1 = _ev(s, now - timedelta(hours=2, minutes=30), "attack_end")
    a2 = _ev(s, now - timedelta(hours=2), "attack_start", raw=REPORT)
    end2 = _ev(s, now - timedelta(hours=1), "attack_end")
    inc = attack_service.get_attack(s, a2.id)
    assert inc["end_id"] == end2.id != end1.id
    assert inc["report"]["peak_pps"] == 50102 and inc["raw"] == REPORT
    assert attack_service.get_attack(s, end2.id) is None        # an end is not an attack
    assert attack_service.get_attack(s, 999999) is None
    s.close()


def _samples(s, start, minutes, flood_ip="139.99.71.14"):
    for i in range(0, minutes, 5):
        ts = start + timedelta(minutes=i)
        flood = 20 <= i <= 40
        for ip, base in (("139.99.71.14", 1500), ("139.99.4.216", 300)):
            pps = base + (45000 if flood and ip == flood_ip else 0)
            s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id="agent-sg4", node="SG4",
                                       scope="ip", dest_ip=ip, pps_avg=pps, pps_max=pps * 1.3,
                                       bps_avg=pps * 4000, bps_max=pps * 5000))
        s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id="agent-sg4", node="SG4",
                                   scope="port", dest_ip="139.99.71.14", protocol="udp", dest_port=27015,
                                   pps_avg=1400 + (44000 if flood else 0), pps_max=2000, bps_avg=1e6))
        s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id="agent-sg4", node="SG4",
                                   scope="node", src_active_max=2400 if flood else 40,
                                   src_top_ip="45.83.64.17" if flood else "203.0.113.5",
                                   src_top_pps=6200 if flood else 90))
    s.commit()


def test_window_traffic_around_attack():
    s = _Session()
    _clean(s)
    now = datetime.utcnow().replace(second=0, microsecond=0)
    base = now - timedelta(hours=2)
    _samples(s, base, 90)
    a = _ev(s, base + timedelta(minutes=18), "attack_start", raw=REPORT)
    _ev(s, base + timedelta(minutes=50), "attack_end")
    inc = attack_service.get_attack(s, a.id)
    w = attack_service.window_traffic(s, inc)
    assert {sr["node"] for sr in w["series"]} == {"139.99.71.14", "139.99.4.216"}
    assert w["start"] <= inc["start"] - timedelta(minutes=30) and w["end"] >= inc["end"]
    assert w["target_peak"]["pps_avg"] == 46500
    assert w["ports"][0]["port"] == 27015 and w["ports"][0]["pps"] == 45400
    assert w["busiest_source"]["ip"] == "45.83.64.17" and w["active_sources_max"] == 2400
    s.close()


def test_build_traffic_explicit_window():
    s = _Session()
    _clean(s)
    now = datetime.utcnow().replace(second=0, microsecond=0)
    _samples(s, now - timedelta(hours=10), 600)
    t = netsec_service.build_traffic(s, node="SG4", start=now - timedelta(hours=9), end=now - timedelta(hours=8))
    pts = t["series"][0]["points"]
    assert t["bucket_seconds"] == 300
    first = datetime.strptime(pts[0]["t"], "%Y-%m-%dT%H:%M:%SZ")
    last = datetime.strptime(pts[-1]["t"], "%Y-%m-%dT%H:%M:%SZ")
    assert first >= now - timedelta(hours=9, minutes=5) and last <= now - timedelta(hours=8)
    s.close()


def test_notify_script_report_round_trip():
    """fastnetmon_notify.build_event -> ingest -> incident with the report."""
    s = _Session()
    _clean(s)
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../../scripts/netsec"))
    from fastnetmon_notify import build_event
    ev = build_event(["139.99.71.14", "incoming", "48211", "ban"], REPORT)
    row = netsec_service.store(s, netsec_service.parse_line(json.dumps(ev)), _META)
    inc = attack_service.get_attack(s, row.id)
    assert inc["report"]["top_sources"][0]["key"] == "45.83.64.17"
    assert inc["ongoing"] and inc["node"] == "SG4"
    s.close()


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _request(path):
    return SimpleNamespace(url=SimpleNamespace(path=path), state=SimpleNamespace(
        user={"username": "a", "role": "admin"}), cookies={}, headers={})


def test_attack_page_renders_and_escapes():
    from fastapi.templating import Jinja2Templates
    s = _Session()
    _clean(s)
    now = datetime.utcnow().replace(second=0, microsecond=0)
    _samples(s, now - timedelta(hours=2), 90)
    evil = REPORT.replace("garbage line that is not a packet", "<script>alert(1)</script>")
    a = _ev(s, now - timedelta(hours=2) + timedelta(minutes=18), "attack_start", raw=evil)
    ctx = dashboard_service.build_attack_view(s, a.id)
    tpl = Jinja2Templates(directory="templates").get_template("network_attack.html")
    html = tpl.render(request=_request(f"/network/attacks/{a.id}"), **ctx)
    assert "UDP flood on" in html and "139.99.71.14" in html
    assert "50,102" in html and "45.83.64.17" in html and "udp/27015" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>alert(1)" not in html
    assert 'class="ovs-tz-toggle' in html or "ovs-tz-toggle" in html
    assert '<time class="ovs-ts" datetime="' in html
    assert "/static/js/traffic-chart.js" in html
    data = json.loads(html.split('id="tr-data">', 1)[1].split("</script>", 1)[0])
    assert data["attacks"][0]["target"] == "139.99.71.14" and data["series"]

    # No report, no sampler: the page still renders and says so.
    _clean(s)
    b = _ev(s, now - timedelta(minutes=5), "attack_start")
    html = tpl.render(request=_request("/x"), **dashboard_service.build_attack_view(s, b.id))
    assert "No detector report came with this event" in html and "No traffic samples from SG4" in html
    assert dashboard_service.build_attack_view(s, 424242) is None
    s.close()


def test_network_page_lists_attacks_with_links():
    from fastapi.templating import Jinja2Templates
    s = _Session()
    _clean(s)
    now = datetime.utcnow().replace(second=0, microsecond=0)
    _samples(s, now - timedelta(hours=2), 90)
    a = _ev(s, now - timedelta(minutes=100), "attack_start", raw=REPORT)
    ctx = dashboard_service.build_network_view(s, node="SG4")
    assert ctx["chart_attacks"][0]["href"] == f"/network/attacks/{a.id}"
    tpl = Jinja2Templates(directory="templates").get_template("network_investigation.html")
    html = tpl.render(request=_request("/network"), **ctx)
    assert f'href="/network/attacks/{a.id}"' in html and "Attacks in range" in html
    assert "UDP flood" in html and "ongoing" in html
    assert 'class="tr-key"' in html and 'id="tr-reset"' in html
    assert '<span class="ovs-tz-label">UTC</span>' in html
    s.close()
