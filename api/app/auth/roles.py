"""
roles.py — role rules that need no database (kept import-free so the session
middleware can use them without import cycles).
"""
from typing import Optional

# Network-monitoring-only role (NOC staff watching DDoS on the game nodes).
# Deny by default: ServerSessionMiddleware refuses every path this function
# does not allow, so routes added later stay closed to the role unless they
# are listed here on purpose.
NETWORK_ROLE = "network"
_NETWORK_ROLE_EXACT = frozenset({"/network", "/network/baseline", "/logout", "/login", "/health"})
_NETWORK_ROLE_PREFIXES = ("/network/attacks/", "/static/")


def network_role_allows(path: str) -> bool:
    """True if a user with the network role may open *path*."""
    return path in _NETWORK_ROLE_EXACT or path.startswith(_NETWORK_ROLE_PREFIXES)


def landing_page(role: Optional[str]) -> str:
    """Where a role lands after sign-in."""
    return "/network" if role == NETWORK_ROLE else "/dashboard"
