"""
test_netsec_ingest.py — network-security event feed (log_type="netsec").

Covers: line validation (detectors, IPs, ports, enums), attribution to the
authenticated agent (never to fields in the line), clock-skew clamping,
the /ingest/log branch (stored in network_events, never sent to the YAML
detection engine, malformed lines kept in `logs`), and the 503 that keeps an
event in the agent's offline queue when storage fails.
"""
import asyncio
import json
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import db, models
from app.models import Base
from app.routers.collector import router
from app.services import netsec_service

_engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
Base.metadata.create_all(_engine)
_Session = sessionmaker(bind=_engine)

_META = {
    "agent_id": "agent-sg3",
    "hostname": "srvovssg3",
    "ip_address": "15.235.180.198",
    "os_type": "linux",
    "distribution": "ubuntu",
    "agent_name": "SG3",
}

_FNM_LINE = {
    "timestamp": "2026-12-20T08:00:00Z",
    "detector": "fastnetmon",
    "event_type": "attack_start",
    "source_ip": "203.0.113.9",
    "dest_ip": "139.99.36.18",
    "dest_port": 25565,
    "protocol": "UDP",
    "metric": "pps",
    "value": 48000,
    "threshold": 20000,
    "action": "alert",
    "mode": "alert_only",
    "scenario": "udp_flood",
    "raw": {"attack_details": "..."},
    "node": "SPOOFED-NODE",  # must be ignored
}


def _clean():
    s = _Session()
    s.query(models.NetworkEvent).delete()
    s.query(models.Log).delete()
    s.commit()
    return s


# ---------------------------------------------------------------------------
# parse_line
# ---------------------------------------------------------------------------

def test_parse_valid_fastnetmon_line():
    ev = netsec_service.parse_line(json.dumps(_FNM_LINE))
    assert ev is not None
    assert ev.detector == "fastnetmon" and ev.event_type == "attack_start"
    assert ev.protocol == "udp" and ev.dest_port == 25565 and ev.value == 48000


def test_parse_defaults_to_alert_only():
    ev = netsec_service.parse_line(json.dumps({"detector": "crowdsec", "event_type": "decision",
                                               "source_ip": "198.51.100.4"}))
    assert ev.action == "alert" and ev.mode == "alert_only"


def test_parse_rejects_bad_input():
    bad = [
        "not json",
        "[1, 2]",
        json.dumps({"detector": "snort", "event_type": "attack_start"}),
        json.dumps({"detector": "fastnetmon", "event_type": "reboot"}),
        json.dumps({**_FNM_LINE, "source_ip": "999.1.1.1"}),
        json.dumps({**_FNM_LINE, "dest_port": 70000}),
        json.dumps({**_FNM_LINE, "value": -5}),
        json.dumps({**_FNM_LINE, "action": "nuke"}),
    ]
    for line in bad:
        assert netsec_service.parse_line(line) is None, line


def test_parse_accepts_ipv6():
    ev = netsec_service.parse_line(json.dumps({**_FNM_LINE, "source_ip": "2001:db8::1"}))
    assert ev.source_ip == "2001:db8::1"


# ---------------------------------------------------------------------------
# store_event
# ---------------------------------------------------------------------------

def test_store_attributes_to_agent_not_line():
    s = _clean()
    ev = netsec_service.parse_line(json.dumps(_FNM_LINE))
    row = netsec_service.store_event(s, ev, _META)
    assert row.node == "SG3" and row.agent_id == "agent-sg3" and row.host == "srvovssg3"
    assert row.timestamp == datetime(2026, 12, 20, 8, 0, 0)  # naive UTC
    assert json.loads(row.raw) == {"attack_details": "..."}
    s.close()


def test_store_clamps_future_timestamp():
    s = _clean()
    future = (datetime.utcnow() + timedelta(days=2)).isoformat() + "Z"
    ev = netsec_service.parse_line(json.dumps({**_FNM_LINE, "timestamp": future}))
    row = netsec_service.store_event(s, ev, _META)
    assert row.timestamp <= datetime.utcnow()
    s.close()


def test_store_truncates_raw():
    s = _clean()
    ev = netsec_service.parse_line(json.dumps({**_FNM_LINE, "raw": "x" * 20000}))
    row = netsec_service.store_event(s, ev, _META)
    assert len(row.raw) == netsec_service.RAW_MAX_CHARS
    s.close()


# ---------------------------------------------------------------------------
# /ingest/log branch
# ---------------------------------------------------------------------------

_app = FastAPI()
_app.include_router(router)


def _real_db():
    s = _Session()
    try:
        yield s
    finally:
        s.close()


def _post(payload, app=_app):
    transport = httpx.ASGITransport(app=app)

    async def _run():
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            return await ac.post("/ingest/log", json=payload, headers={"X-Agent-Key": "k"})

    return asyncio.get_event_loop().run_until_complete(_run())


_auth = [
    patch("app.auth.dependencies.get_agent_metadata_by_key", return_value=_META),
    patch("app.auth.dependencies.update_last_seen", return_value=True),
]


@patch("app.routers.collector.forward_to_data_prepper", new_callable=AsyncMock)
@patch("app.routers.collector.process_log_for_alerts", new_callable=AsyncMock)
def test_ingest_netsec_stores_event_and_skips_detection(mock_detect, mock_forward):
    _clean().close()
    _app.dependency_overrides[db.get_db] = _real_db
    with _auth[0], _auth[1]:
        r = _post({"log_type": "netsec", "message": json.dumps(_FNM_LINE)})
    _app.dependency_overrides.clear()

    assert r.status_code == 200
    assert r.json() == {"status": "accepted", "netsec": "stored"}
    mock_detect.assert_not_called()
    s = _Session()
    assert s.query(models.NetworkEvent).count() == 1
    assert s.query(models.Log).count() == 0
    s.close()


@patch("app.routers.collector.forward_to_data_prepper", new_callable=AsyncMock)
@patch("app.routers.collector.process_log_for_alerts", new_callable=AsyncMock)
def test_ingest_malformed_netsec_kept_in_logs_without_detection(mock_detect, mock_forward):
    _clean().close()
    _app.dependency_overrides[db.get_db] = _real_db
    with _auth[0], _auth[1]:
        r = _post({"log_type": "netsec", "message": "garbage {"})
    _app.dependency_overrides.clear()

    assert r.status_code == 200
    assert r.json() == {"status": "accepted", "netsec": "invalid"}
    mock_detect.assert_not_called()
    s = _Session()
    assert s.query(models.NetworkEvent).count() == 0
    log = s.query(models.Log).one()
    assert log.log_type == "netsec" and log.message == "garbage {"
    s.close()


@patch("app.routers.collector.forward_to_data_prepper", new_callable=AsyncMock)
@patch("app.routers.collector.process_log_for_alerts", new_callable=AsyncMock)
def test_ingest_other_log_types_still_run_detection(mock_detect, mock_forward):
    _clean().close()
    _app.dependency_overrides[db.get_db] = _real_db
    with _auth[0], _auth[1]:
        r = _post({"log_type": "auth", "message": "sshd: Accepted publickey"})
    _app.dependency_overrides.clear()

    assert r.json() == {"status": "accepted"}
    mock_detect.assert_called_once()


@patch("app.routers.collector.forward_to_data_prepper", new_callable=AsyncMock)
@patch("app.routers.collector.process_log_for_alerts", new_callable=AsyncMock)
def test_ingest_netsec_store_failure_returns_503(mock_detect, mock_forward):
    broken = MagicMock()
    broken.commit.side_effect = RuntimeError("db down")

    def _broken_db():
        yield broken

    _app.dependency_overrides[db.get_db] = _broken_db
    with _auth[0], _auth[1]:
        r = _post({"log_type": "netsec", "message": json.dumps(_FNM_LINE)})
    _app.dependency_overrides.clear()

    assert r.status_code == 503  # agent keeps the event in its offline queue
    mock_detect.assert_not_called()


def test_forward_skipped_when_data_prepper_disabled(monkeypatch):
    """Single-VPS deployments set DATA_PREPPER_URL="" — no HTTP call at all."""
    from app.routers import collector
    monkeypatch.setattr(collector, "DATA_PREPPER_URL", "")
    with patch("app.routers.collector.httpx.AsyncClient") as client:
        asyncio.get_event_loop().run_until_complete(collector.forward_to_data_prepper({"a": 1}))
    client.assert_not_called()
