"""
session_middleware.py — Validates server-side session on every request.

Must be added AFTER SessionMiddleware in main.py so that request.session
is already populated when this middleware runs.

On each request:
  1. Check if path is exempt (agent ingestion, static, health, login, agent API)
  2. Read request.session.get("session_token")
  3. Validate against server_sessions table (sha256 hash lookup)
  4. Set request.state.user = {"username": ..., "role": ...} on valid session
  5. Set request.state.user = None if invalid/missing/expired
  6. Network-only role: refuse any path outside the network pages
     (page GETs redirect to /network, everything else gets 403)

Auth dependencies check request.state.user — their signatures are unchanged.
"""
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse

from .roles import NETWORK_ROLE, network_role_allows
from .session_store import validate_session
from ..db import SessionLocal

# Prefix exemptions: any path starting with these is exempt
# (agent ingestion, static assets, client-portal API — key-authenticated)
_EXEMPT_PREFIXES = ("/ingest/", "/static/", "/api/portal/")

# Exact-match exemptions: only these specific paths are exempt
_EXEMPT_EXACT = frozenset({
    "/health",
    "/login",
    "/api/agents/register",
    "/api/agents/heartbeat",
    "/api/agent/rules",
})


class ServerSessionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request.state.user = None
        path = request.url.path
        exempt = (
            any(path.startswith(p) for p in _EXEMPT_PREFIXES)
            or path in _EXEMPT_EXACT
        )
        if not exempt:
            raw_token = request.session.get("session_token")
            if raw_token:
                db = SessionLocal()
                try:
                    request.state.user = validate_session(raw_token, db)
                finally:
                    db.close()
        user = request.state.user
        if user and user.get("role") == NETWORK_ROLE and not network_role_allows(path):
            # Network-only role: every other page and API is refused here,
            # before any route runs (deny by default).
            if request.method == "GET" and not path.startswith("/api/"):
                return RedirectResponse(url="/network", status_code=302)
            return JSONResponse({"detail": "This account can only use network monitoring."}, status_code=403)
        return await call_next(request)
