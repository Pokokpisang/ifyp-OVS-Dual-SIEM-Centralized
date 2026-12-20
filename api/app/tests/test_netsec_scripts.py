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
