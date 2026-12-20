"""
test_dashboard_service.py — the extracted dashboard data builders + a router
context-key parity check.

Unit tests hit the pure builders against in-memory sqlite (no HTTP/templates).
The parity test drives the real router handlers with templates patched, asserting
the template context is exactly {request} + the builder's keys (guards against a
key rename during the extraction).
"""
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.models import Base
from app.services import dashboard_service

_engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
Base.metadata.create_all(_engine)
_Session = sessionmaker(bind=_engine)


def _clear(s):
    for m in (models.SOARActionExecution, models.Alert, models.Metric, models.AgentRecord,
              models.NetworkEvent, models.TrafficSample):
        s.query(m).delete()
    s.commit()


def _metric(s, host, cpu, *, minutes_ago=0, net_in="0", net_out="0"):
    s.add(models.Metric(
        timestamp=datetime.utcnow() - timedelta(minutes=minutes_ago),
        host=host, cpu_percent=str(cpu), ram_percent="30.0",
        net_in_bytes=net_in, net_out_bytes=net_out,
    ))
    s.commit()


def _soar(s, *, status, mode="simulation", action_type="create_case_note", alert_id=1):
    s.add(models.SOARActionExecution(
        alert_id=alert_id, playbook_id="pb", playbook_name="PB", action_id="a",
        action_name="A", action_type=action_type, mode=mode, status=status,
    ))
    s.commit()


# ---------------------------------------------------------------------------
# build_agents_view — metric-only merge, status, pagination
# ---------------------------------------------------------------------------

def test_agents_view_merges_metric_only_hosts_with_status():
    s = _Session()
    _clear(s)
    _metric(s, "busy", 90.0, minutes_ago=0)     # recent + high cpu -> HIGH LOAD
    _metric(s, "idle", 10.0, minutes_ago=0)     # recent + low cpu  -> active
    _metric(s, "stale", 10.0, minutes_ago=30)   # old -> offline

    ctx = dashboard_service.build_agents_view(s)
    by_host = {a["hostname"]: a for a in ctx["agents"]}
    assert by_host["busy"]["status"] == "HIGH LOAD"
    assert by_host["busy"]["cpu"] == 90.0
    assert by_host["idle"]["status"] == "active"
    assert by_host["stale"]["status"] == "offline"
    assert ctx["summary"] == {"total": 3, "online": 2, "offline": 1, "high_load": 1, "pending": 0}
    assert ctx["total_count"] == 3 and ctx["total_pages"] == 1
    s.close()


def test_agents_view_excludes_deleted_agent_with_stale_metrics():
    """A soft-deleted agent must not reappear as a metric-only ghost (its stale
    metrics used to resurrect it, which then 404'd on click)."""
    from app.services.agent_service import create_agent, delete_agent_by_id
    s = _Session()
    _clear(s)

    agent, _ = create_agent(
        agent_name="gone-1", group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
    )
    agent.hostname = "gone-1"
    s.commit()
    _metric(s, "gone-1", 10.0, minutes_ago=1)     # stale metrics for the deleted host
    delete_agent_by_id(agent.agent_id, s)          # soft delete

    _metric(s, "legacy-host", 10.0, minutes_ago=1)  # truly-unregistered metric host

    ctx = dashboard_service.build_agents_view(s)
    hostnames = {a["hostname"] for a in ctx["agents"]}
    assert "gone-1" not in hostnames               # deleted agent is gone
    assert "legacy-host" in hostnames              # unregistered host still shown
    s.close()


def test_agents_view_filter_and_pagination():
    s = _Session()
    _clear(s)
    for i in range(25):
        _metric(s, f"h{i:02d}", 10.0, minutes_ago=0)  # all active

    page1 = dashboard_service.build_agents_view(s, page=1)
    assert page1["total_count"] == 25
    assert page1["total_pages"] == 2
    assert len(page1["agents"]) == 20

    filtered = dashboard_service.build_agents_view(s, q="h07")
    assert [a["hostname"] for a in filtered["agents"]] == ["h07"]

    none_offline = dashboard_service.build_agents_view(s, status_filter="offline")
    assert none_offline["total_count"] == 0
    assert none_offline["total_pages"] == 1  # never below 1
    s.close()


# ---------------------------------------------------------------------------
# build_soar_history_view — summary + filters + options
# ---------------------------------------------------------------------------

def test_soar_history_summary_and_filters():
    s = _Session()
    _clear(s)
    _soar(s, status="executed")
    _soar(s, status="success")          # legacy success counts as executed
    _soar(s, status="pending_approval")
    _soar(s, status="failed", action_type="isolate_host")
    _soar(s, status="rejected")

    ctx = dashboard_service.build_soar_history_view(s)
    assert ctx["summary"] == {"total": 5, "pending": 1, "executed": 2, "failed": 1, "rejected": 1}
    assert set(ctx["filter_options"]["statuses"]) == {"executed", "success", "pending_approval", "failed", "rejected"}
    assert set(ctx["filter_options"]["action_types"]) == {"create_case_note", "isolate_host"}

    only_failed = dashboard_service.build_soar_history_view(s, status="failed")
    assert len(only_failed["records"]) == 1
    assert only_failed["records"][0].status == "failed"
    assert only_failed["filters"]["status"] == "failed"
    s.close()


# ---------------------------------------------------------------------------
# build_network_view
# ---------------------------------------------------------------------------

def test_network_view_rows_without_netsec_events():
    s = _Session()
    _clear(s)
    from app.services.agent_service import create_agent
    agent, _ = create_agent(
        agent_name="web-1", group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
    )

    ctx = dashboard_service.build_network_view(s)
    assert ctx["total_agents"] == 1
    assert len(ctx["agent_rows"]) == 1
    row = ctx["agent_rows"][0]
    assert row["name"] == "web-1"
    assert row["link"] is None and row["traffic"] is None   # no metrics, no sampler
    assert ctx["netsec"]["nodes"] == ["web-1"]   # selectable before any event
    assert row["risk"] == "low" and row["events_24h"] == 0
    assert ctx["netsec"]["total"] == 0 and ctx["netsec"]["enforcing"] is False
    s.close()


def test_network_view_risk_and_summary_from_netsec_events():
    s = _Session()
    _clear(s)
    from app.services.agent_service import create_agent
    hot, _ = create_agent(
        agent_name="SG3", group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
    )
    quiet, _ = create_agent(
        agent_name="SG2", group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
    )
    now = datetime.utcnow()
    for i in range(3):
        s.add(models.NetworkEvent(
            timestamp=now - timedelta(minutes=5 + i), agent_id=hot.agent_id, node="SG3",
            detector="fastnetmon", event_type="attack_start", source_ip="203.0.113.9",
            dest_ip="139.99.36.18", dest_port=25565, protocol="udp",
            metric="pps", value=48000 + i, threshold=20000, action="alert", mode="alert_only",
        ))
    # Old event: inside 7d, outside 24h.
    s.add(models.NetworkEvent(
        timestamp=now - timedelta(days=3), agent_id=quiet.agent_id, node="SG2",
        detector="crowdsec", event_type="decision", source_ip="198.51.100.4",
        action="alert", mode="alert_only",
    ))
    s.commit()

    ctx = dashboard_service.build_network_view(s)
    rows = {r["name"]: r for r in ctx["agent_rows"]}
    assert rows["SG3"]["risk"] == "critical" and rows["SG3"]["attacks_1h"] == 3
    assert rows["SG2"]["risk"] == "low"
    assert ctx["agent_rows"][0]["name"] == "SG3"  # riskiest first

    n = ctx["netsec"]
    assert n["total"] == 3 and n["attacks"] == 3 and n["unique_sources"] == 1
    assert n["peak_pps"] == 48002
    assert n["top_ports"][0] == {"dest_ip": "139.99.36.18", "port": 25565, "protocol": "udp", "count": 3}
    assert n["reporting_nodes"] == 1

    wide = dashboard_service.build_network_view(s, range_key="7d", detector="crowdsec")
    assert wide["netsec"]["total"] == 1 and wide["netsec"]["events"][0].node == "SG2"

    # Unknown filter values fall back safely.
    bad = dashboard_service.build_network_view(s, range_key="99y", detector="evil")
    assert bad["netsec"]["range_key"] == "24h" and bad["netsec"]["detector"] is None
    s.close()


# ---------------------------------------------------------------------------
# build_agents_history_view
# ---------------------------------------------------------------------------

def test_agents_history_view_injects_metrics_and_paginates():
    s = _Session()
    _clear(s)
    from app.services.agent_service import create_agent
    agent, _ = create_agent(
        agent_name="hist-1", group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
    )
    # give it a hostname + a metric so cpu/ram inject
    agent.hostname = "hist-1"
    s.commit()
    _metric(s, "hist-1", 42.0, minutes_ago=0)

    ctx = dashboard_service.build_agents_history_view(s)
    assert ctx["total_count"] == 1 and ctx["total_pages"] == 1
    assert ctx["agents"][0]["cpu"] == 42.0
    assert ctx["lifecycle_filter"] == "all"
    s.close()


# ---------------------------------------------------------------------------
# Router parity: handler context == {request} + builder keys
# ---------------------------------------------------------------------------

def test_router_handlers_pass_service_context_through():
    import app.routers.dashboard as dash
    s = _Session()
    _clear(s)
    request = SimpleNamespace(state=SimpleNamespace(user={"username": "u", "role": "admin"}))

    captured = {}

    def fake_template_response(name, ctx):
        captured[name] = ctx
        return MagicMock()

    with patch.object(dash, "templates") as mock_templates:
        mock_templates.TemplateResponse.side_effect = fake_template_response
        dash.view_agents(request=request, page=1, q="", status_filter="All", database=s)
        dash.view_agents_history(request=request, page=1, q="", lifecycle_filter="all", database=s)
        dash.view_network(request=request, database=s)
        dash.view_soar_history(request=request, database=s)

    assert set(captured["agents.html"].keys()) == {
        "request", "agents", "page", "total_count", "total_pages", "q", "status_filter", "summary"}
    assert set(captured["agents_history.html"].keys()) == {
        "request", "agents", "page", "total_count", "total_pages", "q", "lifecycle_filter"}
    assert set(captured["network_investigation.html"].keys()) == {
        "request", "agent_rows", "total_agents", "online_agents", "netsec", "traffic",
        "attacks", "chart_attacks", "chart_start", "chart_end"}
    assert set(captured["soar_history.html"].keys()) == {
        "request", "records", "filters", "summary", "filter_options"}
    s.close()


def test_network_template_renders_with_events_and_escapes():
    """Render the real template: catches Jinja errors and checks that
    node-supplied strings (scenario) are escaped."""
    s = _Session()
    _clear(s)
    from fastapi.templating import Jinja2Templates
    from app.services.agent_service import create_agent
    agent, _ = create_agent(
        agent_name="NODEONE", group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
    )
    s.add(models.NetworkEvent(
        timestamp=datetime.utcnow(), agent_id=agent.agent_id, node="NODEONE",
        detector="crowdsec", event_type="decision", source_ip="198.51.100.4",
        scenario="<script>x</script>", action="ban", ttl_seconds=900, mode="enforce",
    ))
    s.commit()

    ctx = dashboard_service.build_network_view(s)
    tpl = Jinja2Templates(directory="templates").get_template("network_investigation.html")
    request = SimpleNamespace(url=SimpleNamespace(path="/network"), state=SimpleNamespace(
        user={"username": "a", "role": "admin"}), cookies={}, headers={})
    html = tpl.render(request=request, **ctx)
    assert "&lt;script&gt;x&lt;/script&gt;" in html and "<script>x</script>" not in html
    assert "Enforcing on node" in html and "ban 15m" in html
    s.close()


# ---------------------------------------------------------------------------
# Network page: live link rate + traffic samples
# ---------------------------------------------------------------------------

def _agent(s, name, hostname):
    from app.services.agent_service import create_agent
    agent, _ = create_agent(
        agent_name=name, group="g", tags="", os_type="Linux",
        distribution="Ubuntu", architecture="x86_64",
        enable_logs=True, enable_fim=False, enable_metrics=True, db=s,
        install_profile="netsec",
    )
    agent.hostname = hostname
    agent.status = "active"
    s.commit()
    return agent


def _samples(s, agent, *, minutes_ago, ips):
    """One sampler window: {ip: (pps, pps_max, bps)} plus the node-scope row."""
    ts = datetime.utcnow() - timedelta(minutes=minutes_ago)
    for ip, (pps, pps_max, bps) in ips.items():
        s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id=agent.agent_id,
                                   node=agent.agent_name, scope="ip", dest_ip=ip,
                                   pps_avg=pps, pps_max=pps_max, bps_avg=bps, bps_max=bps * 2))
    s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id=agent.agent_id,
                               node=agent.agent_name, scope="node", src_active_max=40,
                               src_top_ip="203.0.113.9", src_top_pps=120.0))
    s.commit()


def test_link_rate_uses_counter_delta_not_totals():
    s = _Session()
    _clear(s)
    # Totals since boot are huge; 10 s apart, 12.5 MB in / 2.5 MB out => 10 / 2 Mbps.
    now = datetime.utcnow()
    s.add(models.Metric(timestamp=now - timedelta(seconds=15), host="sg4",
                        cpu_percent="1", ram_percent="1",
                        net_in_bytes="85932138067057", net_out_bytes="76410279629558"))
    s.add(models.Metric(timestamp=now - timedelta(seconds=5), host="sg4",
                        cpu_percent="1", ram_percent="1",
                        net_in_bytes=str(85932138067057 + 12_500_000),
                        net_out_bytes=str(76410279629558 + 2_500_000)))
    s.commit()
    rate = dashboard_service._link_rate(s, "sg4")
    assert abs(rate["in_mbps"] - 10.0) < 1e-6 and abs(rate["out_mbps"] - 2.0) < 1e-6
    s.close()


def test_link_rate_none_when_stale_or_counter_reset():
    s = _Session()
    _clear(s)
    _metric(s, "old", 1, minutes_ago=10, net_in="100")
    _metric(s, "old", 1, minutes_ago=9, net_in="200")
    assert dashboard_service._link_rate(s, "old") is None          # stale
    _metric(s, "boot", 1, minutes_ago=0.5, net_in="900", net_out="900")
    _metric(s, "boot", 1, minutes_ago=0.2, net_in="10", net_out="10")
    assert dashboard_service._link_rate(s, "boot") is None         # reboot reset
    assert dashboard_service._link_rate(s, "nobody") is None
    s.close()


def test_network_view_traffic_sums_ips_and_counts_sampling_nodes():
    s = _Session()
    _clear(s)
    sg4 = _agent(s, "SG4", "srvovssg4")
    _agent(s, "SG2", "srvovssg2")                      # enrolled, no sampler yet
    _samples(s, sg4, minutes_ago=12, ips={"139.99.4.216": (300, 900, 1e6), "15.235.204.21": (900, 4000, 17e6)})
    _samples(s, sg4, minutes_ago=2, ips={"139.99.4.216": (342, 1000, 2e6), "15.235.204.21": (923, 5000, 17e6)})

    ctx = dashboard_service.build_network_view(s, range_key="1h")
    tr = ctx["traffic"]
    node = tr["nodes"]["SG4"]
    assert node["pps"] == 342 + 923 and abs(node["mbps"] - 19.0) < 1e-9   # latest window, summed
    assert node["peak_pps"] == 5000 and node["fresh"] is True
    assert node["ips"] == ["139.99.4.216", "15.235.204.21"]
    assert node["src_top_ip"] == "203.0.113.9"
    assert tr["now_pps"] == 342 + 923 and tr["fresh_nodes"] == 1
    assert tr["peak"] == {"pps": 5000, "node": "SG4"}
    assert [len(sr["points"]) for sr in tr["series"]] == [2]

    rows = {r["name"]: r for r in ctx["agent_rows"]}
    assert rows["SG4"]["traffic"]["pps"] == 1265 and rows["SG2"]["traffic"] is None
    # No detector events at all, yet SG4 reports (traffic samples count).
    assert ctx["netsec"]["total"] == 0 and ctx["netsec"]["reporting_nodes"] == 1
    assert ctx["netsec"]["nodes"] == ["SG2", "SG4"]

    # Node filter narrows the chart but keeps every node's row data.
    ctx2 = dashboard_service.build_network_view(s, range_key="1h", node="SG2")
    assert ctx2["traffic"]["series"] == []
    assert {r["name"]: r["traffic"] is not None for r in ctx2["agent_rows"]} == {"SG2": False, "SG4": True}
    s.close()


def test_network_traffic_stale_sample_not_counted_as_now():
    s = _Session()
    _clear(s)
    sg3 = _agent(s, "SG3", "srvovssg3")
    _samples(s, sg3, minutes_ago=40, ips={"10.0.0.1": (100, 200, 1e6)})
    tr = dashboard_service.build_network_view(s, range_key="6h")["traffic"]
    assert tr["nodes"]["SG3"]["fresh"] is False
    assert tr["now_pps"] is None and tr["fresh_nodes"] == 0
    s.close()


def test_network_template_renders_traffic_chart_and_rates():
    s = _Session()
    _clear(s)
    from fastapi.templating import Jinja2Templates
    sg4 = _agent(s, "SG4", "srvovssg4")
    _samples(s, sg4, minutes_ago=3, ips={"139.99.4.216": (342, 1000, 2e6)})
    _metric(s, "srvovssg4", 1, minutes_ago=0.3, net_in="1000", net_out="1000")
    _metric(s, "srvovssg4", 1, minutes_ago=0.2, net_in="1250001000", net_out="1000")

    ctx = dashboard_service.build_network_view(s)
    tpl = Jinja2Templates(directory="templates").get_template("network_investigation.html")
    request = SimpleNamespace(url=SimpleNamespace(path="/network"), state=SimpleNamespace(
        user={"username": "a", "role": "admin"}), cookies={}, headers={})
    html = tpl.render(request=request, **ctx)
    assert 'id="tr-chart"' in html and 'id="tr-data"' in html
    assert "342 <small>pps</small>" in html         # inbound now card (unit set smaller)
    assert "bg-series-1" in html                   # node colour from design tokens
    assert "Mbps" in html and "(bytes)" not in html  # no more lifetime byte totals
    assert "No attacks or detector events in this range" in html
    s.close()


def _samples_io(s, agent, *, minutes_ago, ips, ports=()):
    """Window with outbound: ips {ip: (in_pps, in_bps, out_pps, out_bps)},
    ports [(ip, proto, port, in_pps, out_bps)]."""
    ts = datetime.utcnow() - timedelta(minutes=minutes_ago)
    for ip, (pps, bps, opps, obps) in ips.items():
        s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id=agent.agent_id,
                                   node=agent.agent_name, scope="ip", dest_ip=ip,
                                   pps_avg=pps, pps_max=pps * 2, bps_avg=bps, bps_max=bps * 2,
                                   out_pps_avg=opps, out_bps_avg=obps))
    for ip, proto, port, pps, obps in ports:
        s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id=agent.agent_id,
                                   node=agent.agent_name, scope="port", dest_ip=ip, protocol=proto,
                                   dest_port=port, pps_avg=pps, pps_max=pps * 2, bps_avg=pps * 1000,
                                   out_bps_avg=obps))
    s.add(models.TrafficSample(timestamp=ts, window_seconds=300, agent_id=agent.agent_id,
                               node=agent.agent_name, scope="node", src_active_max=1))
    s.commit()


def test_traffic_in_out_per_ip_and_port():
    s = _Session()
    _clear(s)
    sg4 = _agent(s, "SG4", "srvovssg4")
    _samples_io(s, sg4, minutes_ago=2,
                ips={"139.99.71.14": (1643, 1e6, 1457, 11e6), "15.235.204.21": (923, 17e6, 644, 0.5e6)},
                ports=[("139.99.71.14", "udp", 25565, 1500, 10e6), ("15.235.204.21", "tcp", 22, 20, 1e4)])
    tr = dashboard_service.build_network_view(s, range_key="1h")["traffic"]
    n = tr["nodes"]["SG4"]
    assert n["out_pps"] == 1457 + 644 and abs(n["out_mbps"] - 11.5) < 1e-9
    assert [d["ip"] for d in n["ips_detail"]] == ["139.99.71.14", "15.235.204.21"]  # busiest first
    assert n["ips_detail"][0]["out_mbps"] == 11.0
    assert [(p["port"], p["protocol"]) for p in n["ports"]] == [(25565, "udp"), (22, "tcp")]
    assert n["ports"][0]["out_mbps"] == 10.0
    assert tr["has_out"] is True and abs(tr["now_out_mbps"] - 11.5) < 1e-9
    assert tr["ip_series"] == []                       # only built for one node
    pt = tr["series"][0]["points"][0]
    assert pt["out_pps"] == 2101.0 and pt["out_mbps"] == 11.5
    s.close()


def test_traffic_old_sampler_rows_have_no_outbound():
    s = _Session()
    _clear(s)
    sg3 = _agent(s, "SG3", "srvovssg3")
    _samples(s, sg3, minutes_ago=2, ips={"10.0.0.1": (100, 200, 1e6)})
    tr = dashboard_service.build_network_view(s, range_key="1h")["traffic"]
    assert tr["has_out"] is False and tr["now_out_mbps"] is None
    assert tr["nodes"]["SG3"]["out_mbps"] is None
    assert tr["series"][0]["points"][0]["out_mbps"] is None
    s.close()


def test_traffic_node_filter_splits_chart_by_ip_and_folds_extra_ips():
    s = _Session()
    _clear(s)
    sg2 = _agent(s, "SG2", "srvovssg2")
    ips = {f"10.0.0.{i}": (100 * i, 1e6, 10, 1e5) for i in range(1, 7)}   # 6 IPs
    _samples_io(s, sg2, minutes_ago=2, ips=ips)
    tr = dashboard_service.build_network_view(s, range_key="1h", node="SG2")["traffic"]
    names = [sr["node"] for sr in tr["ip_series"]]
    assert names == ["10.0.0.6", "10.0.0.5", "10.0.0.4", "3 other IPs"]   # 4 lines max
    other = tr["ip_series"][-1]["points"][0]
    assert other["pps"] == 100 + 200 + 300 and other["out_pps"] == 30
    s.close()


def test_network_template_renders_ip_and_port_detail():
    s = _Session()
    _clear(s)
    from fastapi.templating import Jinja2Templates
    sg4 = _agent(s, "SG4", "srvovssg4")
    _samples_io(s, sg4, minutes_ago=2, ips={"139.99.71.14": (1643, 1e6, 1457, 11e6)},
                ports=[("139.99.71.14", "udp", 25565, 1500, 10e6)])
    tpl = Jinja2Templates(directory="templates").get_template("network_investigation.html")
    request = SimpleNamespace(url=SimpleNamespace(path="/network"), state=SimpleNamespace(
        user={"username": "a", "role": "admin"}), cookies={}, headers={})

    html = tpl.render(request=request, **dashboard_service.build_network_view(s))
    assert 'data-measure="out_mbps"' in html                    # outbound measure offered
    assert "139.99.71.14:25565" in html and "1 IP · 1 port" in html
    assert 'id="nm-detail-1" class="bg-elev" hidden' in html     # collapsed for all nodes

    html = tpl.render(request=request, **dashboard_service.build_network_view(s, node="SG4"))
    assert "SG4 by IP" in html
    assert 'id="nm-detail-1" class="bg-elev" >' in html          # expanded for the picked node
    s.close()
