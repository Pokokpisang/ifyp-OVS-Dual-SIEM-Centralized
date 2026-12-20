"""
test_netsec_scripts.py — the node-side hook scripts in scripts/netsec/ must
produce lines the SIEM accepts (contract test between the two sides).
"""
import importlib.util
import json
import pathlib
import sys

import pytest

from app.services import netsec_service

_DIR = pathlib.Path(__file__).resolve().parents[3] / "scripts" / "netsec"

pytestmark = pytest.mark.skipif(not _DIR.is_dir(), reason="scripts/netsec not present (e.g. inside the API image)")


def _load(name):
    sys.path.insert(0, str(_DIR))
    try:
        spec = importlib.util.spec_from_file_location(name, _DIR / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(_DIR))


def test_emit_writes_lines_the_server_accepts(tmp_path):
    emit_mod = _load("netsec_emit")
    fnm = _load("fastnetmon_notify")
    path = tmp_path / "ovs" / "netsec.jsonl"

    emit_mod.emit(fnm.build_event(["139.99.36.18", "incoming", "48000", "ban"], "details"), str(path))
    emit_mod.emit(fnm.build_event(["139.99.36.18", "incoming", "0", "unban"], ""), str(path))

    lines = path.read_text().splitlines()
    assert len(lines) == 2
    start, end = (netsec_service.parse_line(line) for line in lines)
    assert start.detector == "fastnetmon" and start.event_type == "attack_start"
    assert start.dest_ip == "139.99.36.18" and start.source_ip is None
    assert start.value == 48000 and start.mode == "alert_only" and start.action == "alert"
    assert end.event_type == "attack_end"


def test_fastnetmon_outgoing_records_our_host_as_source():
    fnm = _load("fastnetmon_notify")
    ev = fnm.build_event(["15.235.180.198", "outgoing", "9000", "ban"], "")
    assert ev["source_ip"] == "15.235.180.198" and "dest_ip" not in ev
    assert ev["scenario"] == "outgoing_flood"


def test_nftables_set_parsing_and_lines_accepted():
    nft = _load("nftables_summary")
    doc = {"nftables": [
        {"metainfo": {"version": "1.0.2"}},
        {"set": {"family": "inet", "name": "ovs_ddos_block", "table": "ovs", "type": "ipv4_addr",
                 "elem": [
                     {"elem": {"val": "203.0.113.9", "timeout": 900, "expires": 812,
                               "counter": {"packets": 12034, "bytes": 900000}}},
                     "198.51.100.4",
                 ]}},
    ]}
    els = nft.parse_set(doc)
    assert els == [
        {"ip": "203.0.113.9", "packets": 12034, "ttl": 812},
        {"ip": "198.51.100.4", "packets": None, "ttl": None},
    ]
    line = json.dumps({"detector": "nftables", "event_type": "block_summary",
                       "source_ip": els[0]["ip"], "metric": "packets", "value": els[0]["packets"],
                       "action": "ban", "mode": "enforce", "ttl": els[0]["ttl"]})
    ev = netsec_service.parse_line(line)
    assert ev is not None and ev.ttl == 812 and ev.mode == "enforce"


# Real `nft -j list set` output captured from nftables 1.0.9 with the
# ovs-stats.nft ruleset and test UDP traffic.
_DPORT_JSON = {"nftables": [
    {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
    {"set": {"family": "inet", "name": "dport4", "table": "ovs_stats",
             "type": ["ipv4_addr", "inet_proto", "inet_service"], "flags": ["timeout", "dynamic"],
             "timeout": 600, "elem": [
                 {"elem": {"val": {"concat": ["139.99.36.18", "udp", 1544]}, "expires": 599,
                           "counter": {"packets": 5, "bytes": 390}}},
                 {"elem": {"val": {"concat": ["139.99.36.18", "udp", 25702]}, "expires": 599,
                           "counter": {"packets": 30, "bytes": 3840}}}]}}]}
_SRC_JSON = {"nftables": [
    {"set": {"family": "inet", "name": "src4", "table": "ovs_stats", "type": "ipv4_addr",
             "elem": [{"elem": {"val": "139.99.36.50", "expires": 119,
                                "counter": {"packets": 35, "bytes": 4230}}}]}}]}


def test_sampler_parses_real_nft_counters():
    ts = _load("traffic_sampler")
    assert ts.parse_set_counters(_DPORT_JSON) == {
        ("139.99.36.18", "udp", 1544): (5, 390),
        ("139.99.36.18", "udp", 25702): (30, 3840),
    }
    assert ts.parse_set_counters(_SRC_JSON) == {"139.99.36.50": (35, 4230)}


def test_sampler_deltas_handle_new_and_reset_elements():
    ts = _load("traffic_sampler")
    prev = {"a": (100, 1000), "b": (50, 500)}
    cur = {"a": (160, 1600), "b": (10, 100), "c": (5, 50)}  # b expired and came back
    assert ts.deltas(prev, cur) == {"a": (60, 600), "b": (10, 100), "c": (5, 50)}
    assert ts.deltas(cur, cur) == {}


def test_sampler_window_event_is_accepted_by_server():
    ts = _load("traffic_sampler")
    w = ts.Window()
    # Two 10 s ticks: 2,000 then 4,000 packets to one port, one busy source.
    w.add_tick({("139.99.36.18", "udp", 25702): (2000, 256000)}, {"203.0.113.9": (1500, 0)}, 10)
    w.add_tick({("139.99.36.18", "udp", 25702): (4000, 512000),
                ("139.99.36.18", "tcp", 1544): (100, 6000)},
               {"203.0.113.9": (500, 0), "198.51.100.4": (300, 0)}, 10)
    ev = w.to_event()
    ip = ev["ips"][0]
    assert ip["pps"] == pytest.approx((2000 + 4100) / 20) and ip["pps_max"] == pytest.approx(410)
    assert ev["ports"][0]["dest_port"] == 25702 and ev["ports"][0]["pps_max"] == pytest.approx(400)
    assert ev["sources"] == {"active_max": 2, "top_ip": "203.0.113.9", "top_pps": 150.0}

    parsed = netsec_service.parse_line(json.dumps(ev))
    assert isinstance(parsed, netsec_service.TrafficSampleBatch)
    assert parsed.window == 20 and len(parsed.ports) == 2


def test_sampler_window_counts_in_and_out_per_ip_and_port():
    ts = _load("traffic_sampler")
    w = ts.Window()
    gip = "139.99.71.14"
    # 10 s tick: inbound 1,500 pkts to the IP in total (incl. 500 ICMP that no
    # port sees), 1,000 of them to udp/25565; outbound 1,200 pkts from the IP,
    # 900 from udp/25565 and 300 from an ephemeral client port.
    w.add_tick({(gip, "udp", 25565): (1000, 100000)}, {"203.0.113.9": (1000, 0)}, 10,
               in_d={gip: (1500, 150000)}, out_d={gip: (1200, 960000)},
               sport_d={(gip, "udp", 25565): (900, 720000), (gip, "tcp", 51234): (300, 240000)})
    ev = w.to_event()
    ip = ev["ips"][0]
    assert ip["dest_ip"] == gip and ip["pps"] == pytest.approx(150)      # all protocols
    assert ip["out_pps"] == pytest.approx(120) and ip["out_bps"] == pytest.approx(960000 * 8 / 10)
    assert [p["dest_port"] for p in ev["ports"]] == [25565]              # no ephemeral port
    assert ev["ports"][0]["out_pps"] == pytest.approx(90)

    parsed = netsec_service.parse_line(json.dumps(ev))
    assert parsed.ips[0].out_pps == pytest.approx(120)


def test_sampler_window_without_outbound_keeps_old_line_shape():
    ts = _load("traffic_sampler")
    w = ts.Window()
    w.add_tick({("139.99.36.18", "udp", 25702): (2000, 256000)}, {}, 10)
    ev = w.to_event()
    assert not any(k.startswith("out_") for k in ev["ips"][0])
    assert not any(k.startswith("out_") for k in ev["ports"][0])


def test_stats_nft_counts_outbound_after_nat():
    text = (_DIR / "ovs-stats.nft").read_text()
    assert "hook postrouting priority 300; policy accept;" in text   # after srcnat (100)
    assert "update @out4 { ip saddr counter }" in text
    assert "update @in4 { ip daddr counter }" in text
    rules = [l for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    assert not any(v in l for l in rules for v in ("drop", "reject"))   # count only


def test_emit_creates_group_writable_feed(tmp_path, monkeypatch):
    """FastNetMon runs its hook as the `fastnetmon` user while the sampler
    runs as root; whoever creates the feed must leave it group-writable or
    the other writer's events are silently lost."""
    import grp
    import os
    import stat

    emit_mod = _load("netsec_emit")
    group = grp.getgrgid(os.getgid()).gr_name  # a group that surely exists
    monkeypatch.setenv("OVS_NETSEC_GROUP", group)
    old = os.umask(0o022)
    try:
        path = tmp_path / "ovs" / "netsec.jsonl"
        emit_mod.emit({"detector": "nftables", "event_type": "block_summary"}, str(path))
        emit_mod.emit({"detector": "nftables", "event_type": "block_summary"}, str(path))
    finally:
        os.umask(old)

    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o2770
    assert stat.S_IMODE(path.stat().st_mode) == 0o660
    assert path.stat().st_gid == grp.getgrnam(group).gr_gid
    assert len(path.read_text().splitlines()) == 2


def test_emit_leaves_existing_permissions_alone(tmp_path):
    import os
    import stat

    emit_mod = _load("netsec_emit")
    path = tmp_path / "netsec.jsonl"
    path.write_text("")
    os.chmod(path, 0o600)
    emit_mod.emit({"detector": "nftables", "event_type": "block_summary"}, str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
