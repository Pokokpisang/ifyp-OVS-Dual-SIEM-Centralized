"""
test_network_role.py — the network-monitoring-only role.

The "network" role may open the /network pages and nothing else. It is
enforced in ServerSessionMiddleware (deny by default), so routes added later
stay closed to it. Covers: allowed pages, page GETs elsewhere redirect to
/network, APIs and writes get 403, look-alike paths are refused, other roles
are untouched, sign-in landing, the role being assignable, the real network
routes accepting it, and the sidebar showing only network links.
"""
import asyncio
import os
from types import SimpleNamespace

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.middleware.sessions import SessionMiddleware

from app import db as _db_module
import app.auth.session_middleware as _session_mw_module
from app.auth.dependencies import (
    require_admin_auth, require_analyst_html, require_api_auth, require_html_auth, require_network_html,
)
from app.auth.roles import landing_page, network_role_allows
from app.auth.session_middleware import ServerSessionMiddleware
from app.auth.session_store import create_session
from app.auth.user_registry import ROLES
from app.models import Base

_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                        poolclass=StaticPool)
Base.metadata.create_all(_engine)
_TestSession = sessionmaker(bind=_engine)

_app = FastAPI()
_app.add_middleware(ServerSessionMiddleware)
_app.add_middleware(SessionMiddleware, secret_key="network-role-test-secret")


def _ok():
    return JSONResponse({"ok": True})


for _path, _dep in (
    ("/network", require_network_html),
    ("/network/baseline", require_network_html),
    ("/network/attacks/7", require_network_html),
    ("/networkx", require_html_auth),
    ("/dashboard", require_html_auth),
    ("/alerts", require_html_auth),
    ("/clients", require_analyst_html),
    ("/api/alerts/stats", require_api_auth),
    ("/api/users", require_admin_auth),
):
    _app.add_api_route(_path, _ok, methods=["GET"], dependencies=[Depends(_dep)])
_app.add_api_route("/api/soar/run", _ok, methods=["POST"], dependencies=[Depends(require_api_auth)])


@_app.get("/test/set-session")
def _set_session(token: str, request: Request):
    request.session["session_token"] = token
    return JSONResponse({"ok": True})


def setup_module(_module):
    _db_module.SessionLocal = _TestSession
    _session_mw_module.SessionLocal = _TestSession
    os.environ["CSRF_STRICT_JSON"] = "false"


def _call(method: str, path: str, role: str) -> httpx.Response:
    db = _TestSession()
    token = create_session(f"u-{role}", role, db)
    db.close()

    async def _run():
        transport = httpx.ASGITransport(app=_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            await ac.get(f"/test/set-session?token={token}")
            return await ac.request(method, path)

    return asyncio.get_event_loop().run_until_complete(_run())


def test_network_role_opens_network_pages():
    for path in ("/network", "/network/baseline", "/network/attacks/7"):
        r = _call("GET", path, "network")
        assert r.status_code == 200, path


def test_network_role_pages_elsewhere_redirect_to_network():
    for path in ("/dashboard", "/alerts", "/clients", "/networkx"):
        r = _call("GET", path, "network")
        assert r.status_code == 302 and r.headers["location"] == "/network", path


def test_network_role_apis_and_writes_refused():
    assert _call("GET", "/api/alerts/stats", "network").status_code == 403
    assert _call("GET", "/api/users", "network").status_code == 403
    assert _call("POST", "/api/soar/run", "network").status_code == 403
    assert _call("POST", "/network", "network").status_code in (403, 405)


def test_other_roles_unchanged():
    assert _call("GET", "/dashboard", "client").status_code == 200
    assert _call("GET", "/network", "client").status_code == 403       # client still has no network page
    assert _call("GET", "/network", "analyst").status_code == 200
    assert _call("GET", "/api/alerts/stats", "analyst").status_code == 200
    assert _call("GET", "/api/users", "admin").status_code == 200


def test_allowlist_and_landing():
    assert network_role_allows("/network") and network_role_allows("/network/attacks/12")
    assert network_role_allows("/static/js/traffic-chart.js") and network_role_allows("/logout")
    for path in ("/", "/networking", "/network/../dashboard", "/api/network", "/agents", "/settings/users"):
        assert not network_role_allows(path), path
    assert landing_page("network") == "/network"
    assert landing_page("admin") == landing_page("client") == "/dashboard"


def test_network_role_assignable():
    from app.services import user_service
    assert "network" in ROLES
    db = _TestSession()
    u = user_service.create_user(db, username="noc1", password="a-long-password-123", role="network")
    assert u.role == "network"
    db.close()


def test_real_network_routes_accept_the_role():
    from app.routers import dashboard as dash
    gated = {
        r.path: [d.dependency for d in r.dependencies]
        for r in dash.router.routes if getattr(r, "path", "").startswith("/network")
    }
    assert set(gated) == {"/network", "/network/baseline", "/network/attacks/{event_id}"}
    assert all(deps == [require_network_html] for deps in gated.values())


def test_sidebar_shows_only_network_links():
    from fastapi.templating import Jinja2Templates
    tpl = Jinja2Templates(directory="templates").get_template("network_baseline.html")
    from app.services import baseline_service
    db = _TestSession()
    ctx = baseline_service.build_baseline_view(db, days=14)
    db.close()
    req = SimpleNamespace(url=SimpleNamespace(path="/network/baseline"), state=SimpleNamespace(
        user={"username": "noc1", "role": "network"}), cookies={}, headers={})
    html = tpl.render(request=req, **ctx)
    nav = html.split("<nav", 1)[1].split("</nav>", 1)[0]
    assert 'href="/network"' in nav and 'href="/network/baseline"' in nav
    for hidden in ('href="/dashboard"', 'href="/alerts"', 'href="/agents"', 'href="/settings"', 'href="/audit"'):
        assert hidden not in nav, hidden
    assert "Network view" in html and 'id="nav-alerts-badge"' not in html
