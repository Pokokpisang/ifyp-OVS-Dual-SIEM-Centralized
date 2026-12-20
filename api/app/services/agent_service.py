"""
agent_service.py — Business logic for agent lifecycle management.

Responsibilities:
  - create_agent()           : generate token, persist agent record
  - register_agent()         : validate one-time token, activate agent, issue agent_key
  - process_heartbeat()      : update last_seen
  - compute_agent_status()   : server-side offline detection (no reliance on agent self-reporting)
  - list_agents()            : query all AgentRecord rows with live status
"""

import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .. import models

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TOKEN_TTL_HOURS = 1  # Registration token expires after 1 hour
OFFLINE_THRESHOLD_MINUTES = 5  # Default when AGENT_SILENCE_THRESHOLD_MINUTES is unset


def get_offline_threshold_minutes() -> int:
    """Minutes without heartbeat before an agent counts as offline/silent.

    Read from AGENT_SILENCE_THRESHOLD_MINUTES at call time (not import time)
    so deployments and tests can adjust it without a restart of this module.
    """
    try:
        return max(1, int(os.getenv("AGENT_SILENCE_THRESHOLD_MINUTES", str(OFFLINE_THRESHOLD_MINUTES))))
    except ValueError:
        return OFFLINE_THRESHOLD_MINUTES


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sha256(value: str) -> str:
    """Return lowercase hex SHA-256 digest of *value*."""
    return hashlib.sha256(value.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Public service functions
# ---------------------------------------------------------------------------

def create_agent(
    *,
    agent_name: str,
    group: str,
    tags: str,
    os_type: str,
    distribution: str,
    architecture: str,
    enable_logs: bool,
    enable_fim: bool,
    enable_metrics: bool,
    db: Session,
    install_profile: str = "standard",
) -> tuple[models.AgentRecord, str]:
    """
    Persist a new *pending* agent record.

    Returns
    -------
    (agent_record, raw_token)
        ``raw_token`` is the one-time registration token shown to the admin.
        It is **not** stored — only its SHA-256 hash is persisted.
    """
    raw_token = secrets.token_urlsafe(32)
    token_hash = _sha256(raw_token)
    expires_at = datetime.utcnow() + timedelta(hours=TOKEN_TTL_HOURS)

    agent = models.AgentRecord(
        agent_name=agent_name,
        agent_id=str(uuid.uuid4()),
        registration_token_hash=token_hash,
        registration_token_expires_at=expires_at,
        group=group,
        tags=tags,
        os_type=os_type,
        distribution=distribution,
        architecture=architecture,
        enable_logs=enable_logs,
        enable_fim=enable_fim,
        enable_metrics=enable_metrics,
        install_profile=install_profile,
        status="pending",
        lifecycle_status="pending_registration",
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)
    return agent, raw_token


def register_agent(
    *,
    token: str,
    hostname: str,
    ip_address: str,
    os: str,
    arch: str,
    db: Session,
) -> str:
    """
    Validate the one-time registration token and activate the agent.

    On success:
    - Marks agent ``active``
    - Nulls out the token hash (one-time use)
    - Generates and stores a permanent ``agent_key`` hash
    - Returns the raw ``agent_key`` for the installer to save locally

    Raises
    ------
    HTTPException 401  — invalid token, expired token, or non-pending agent
    """
    token_hash = _sha256(token)
    now = datetime.utcnow()

    agent = (
        db.query(models.AgentRecord)
        .filter(
            models.AgentRecord.registration_token_hash == token_hash,
            models.AgentRecord.status == "pending",
            models.AgentRecord.registration_token_expires_at > now,
        )
        .first()
    )

    if not agent:
        raise HTTPException(
            status_code=401,
            detail="Invalid, expired, or already-used registration token.",
        )

    # Generate permanent agent key
    raw_key = secrets.token_urlsafe(32)
    agent.agent_key_hash = _sha256(raw_key)

    # Invalidate one-time token
    agent.registration_token_hash = None
    agent.registration_token_expires_at = None

    # Activate
    agent.status = "active"
    agent.lifecycle_status = "active_inventory"
    agent.hostname = hostname
    agent.ip_address = ip_address
    agent.last_seen = now

    db.commit()
    return raw_key


def process_heartbeat(*, agent_key: str, db: Session) -> models.AgentRecord:
    """
    Update ``last_seen`` for the agent matching *agent_key*.

    Raises
    ------
    HTTPException 401  — key not found
    """
    key_hash = _sha256(agent_key)
    agent = (
        db.query(models.AgentRecord)
        .filter(models.AgentRecord.agent_key_hash == key_hash)
        .first()
    )
    if not agent:
        raise HTTPException(status_code=401, detail="Invalid agent key.")

    agent.last_seen = datetime.utcnow()
    agent.status = "active"
    db.commit()
    db.refresh(agent)
    return agent


def regenerate_agent_token(agent_id: str, db: Session) -> str:
    """
    Generate a new one-time registration token for an existing agent.
    This allows the 'REINSTALL' flow to work.
    """
    import secrets
    import hashlib
    from .agent_service import TOKEN_TTL_HOURS
    
    agent = db.query(models.AgentRecord).filter(models.AgentRecord.agent_id == agent_id).first()
    if not agent:
        return None
        
    raw_token = secrets.token_hex(16)
    agent.registration_token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    agent.registration_token_expires_at = datetime.utcnow() + timedelta(hours=TOKEN_TTL_HOURS)
    
    db.commit()
    return raw_token


def update_last_seen(*, agent_key: str, db: Session) -> bool:
    """
    Quietly update last_seen if agent_key is valid. 
    Returns True if updated, False otherwise.
    Used by logs and metrics endpoints to avoid explicit heartbeat overhead.
    """
    if not agent_key:
        return False
    try:
        process_heartbeat(agent_key=agent_key, db=db)
        return True
    except HTTPException:
        return False


def get_agent_metadata_by_key(agent_key: str, db: Session) -> dict | None:
    """
    Retrieve essential agent metadata (ID, hostname, IP, OS) using its permanent key.
    Useful for enriching incoming log/metric events.
    """
    if not agent_key:
        return None
    
    key_hash = _sha256(agent_key)
    agent = (
        db.query(models.AgentRecord)
        .filter(models.AgentRecord.agent_key_hash == key_hash)
        .first()
    )
    if not agent:
        return None
    
    return {
        "agent_id": agent.agent_id,
        "hostname": agent.hostname,
        "ip_address": agent.ip_address,
        "os_type": agent.os_type,
        "distribution": agent.distribution,
        "agent_name": agent.agent_name
    }


def compute_agent_status(agent: models.AgentRecord) -> str:
    """
    Derive the *current* status of *agent* at read time.

    Server-side offline detection: we do not rely on the agent to self-report
    its own death.  If ``last_seen`` is older than the silence threshold we
    flip the status to ``offline``.
    """
    if agent.status == "pending":
        return "pending"
    if agent.last_seen is None:
        return "offline"
    if datetime.utcnow() - agent.last_seen > timedelta(minutes=get_offline_threshold_minutes()):
        return "offline"
    return "active"


_HIDDEN_LIFECYCLE = ("deleted", "retired", "test_agent")


def list_agents(db: Session, include_deleted: bool = False) -> list[dict]:
    """
    Return agent records with live-computed status.

    When ``include_deleted=False`` (default), hides agents where
    ``is_deleted=True`` or ``lifecycle_status`` is in the hidden set.
    """
    query = db.query(models.AgentRecord)
    if not include_deleted:
        query = query.filter(
            models.AgentRecord.is_deleted == False,
            models.AgentRecord.lifecycle_status.notin_(_HIDDEN_LIFECYCLE),
        )
    agents = query.order_by(models.AgentRecord.created_at.desc()).all()
    result = []
    for a in agents:
        result.append(_agent_to_dict(a))
    return result


def get_all_agents_for_history(
    db: Session,
    q: str = "",
    lifecycle_filter: str = "all",
) -> list[dict]:
    """Return all agent records for the history page (no lifecycle filter)."""
    query = db.query(models.AgentRecord)

    if q:
        like = f"%{q}%"
        query = query.filter(
            models.AgentRecord.agent_name.ilike(like)
            | models.AgentRecord.hostname.ilike(like)
            | models.AgentRecord.ip_address.ilike(like)
            | models.AgentRecord.agent_id.ilike(like)
        )

    if lifecycle_filter and lifecycle_filter != "all":
        if lifecycle_filter == "active":
            query = query.filter(models.AgentRecord.lifecycle_status == "active_inventory")
        elif lifecycle_filter == "pending":
            query = query.filter(models.AgentRecord.lifecycle_status == "pending_registration")
        elif lifecycle_filter in ("deleted", "retired", "test"):
            status = "test_agent" if lifecycle_filter == "test" else lifecycle_filter
            query = query.filter(models.AgentRecord.lifecycle_status == status)
        elif lifecycle_filter == "offline":
            # offline is a runtime computed status — filter by active_inventory with stale last_seen
            cutoff = datetime.utcnow() - timedelta(minutes=get_offline_threshold_minutes())
            query = query.filter(
                models.AgentRecord.lifecycle_status == "active_inventory",
                models.AgentRecord.last_seen < cutoff,
            )

    agents = query.order_by(models.AgentRecord.created_at.desc()).all()
    return [_agent_to_dict(a) for a in agents]


def _agent_to_dict(a: models.AgentRecord) -> dict:
    return {
        "id": a.id,
        "agent_id": a.agent_id,
        "agent_name": a.agent_name,
        "group": a.group,
        "tags": a.tags,
        "os_type": a.os_type,
        "distribution": a.distribution,
        "architecture": a.architecture,
        "status": compute_agent_status(a),
        "hostname": a.hostname or "—",
        "ip_address": a.ip_address or "—",
        "last_seen": a.last_seen.strftime("%Y-%m-%d %H:%M UTC") if a.last_seen else "Never",
        "created_at": a.created_at.strftime("%Y-%m-%d %H:%M UTC") if a.created_at else "—",
        "enable_logs": a.enable_logs,
        "enable_fim": a.enable_fim,
        "enable_metrics": a.enable_metrics,
        "install_profile": getattr(a, "install_profile", None) or "standard",
        "is_deleted": getattr(a, "is_deleted", False),
        "lifecycle_status": getattr(a, "lifecycle_status", "pending_registration") or "pending_registration",
        "deleted_at": a.deleted_at.strftime("%Y-%m-%d %H:%M UTC") if getattr(a, "deleted_at", None) else None,
        "deleted_reason": getattr(a, "deleted_reason", None),
    }
def get_agent_by_id(agent_id: str, db: Session) -> models.AgentRecord | None:
    """Return the AgentRecord with the given agent_id (UUID string)."""
    return db.query(models.AgentRecord).filter(models.AgentRecord.agent_id == agent_id).first()


def delete_agent_by_id(agent_id: str, db: Session, reason: str | None = None) -> bool:
    """Soft-delete an agent: marks is_deleted=True, records reason and timestamp.

    Also drops the host's resource-usage Metric rows — those are high-volume,
    disposable telemetry with no value once the agent is removed. Logs, alerts,
    and the AgentRecord itself are kept (security/lifecycle history).
    """
    agent = get_agent_by_id(agent_id, db)
    if not agent:
        return False
    agent.is_deleted = True
    agent.deleted_at = datetime.utcnow()
    agent.deleted_reason = reason or "Deleted from dashboard"
    agent.lifecycle_status = "deleted"

    host_id = agent.hostname or agent.agent_name
    if host_id and host_id != "—":
        db.query(models.Metric).filter(models.Metric.host == host_id).delete(
            synchronize_session=False
        )

    db.commit()
    return True


def purge_agent_by_id(agent_id: str, db: Session) -> bool:
    """Permanently hard-delete an agent record. Use only in dev/admin contexts.

    Also drops the host's Metric rows (disposable telemetry). Logs and alerts are
    kept for security/investigation history.
    """
    agent = get_agent_by_id(agent_id, db)
    if not agent:
        return False
    host_id = agent.hostname or agent.agent_name
    if host_id and host_id != "—":
        db.query(models.Metric).filter(models.Metric.host == host_id).delete(
            synchronize_session=False
        )
    db.delete(agent)
    db.commit()
    return True


def delete_metric_only_host(host: str, db: Session) -> bool:
    """Remove a metric-only host (one that has Metric rows but no AgentRecord —
    e.g. a test/injected host) from the /agents inventory by deleting its Metric
    rows. Returns True if any metrics were removed.

    Refuses (returns False) when an AgentRecord owns this id/host, so a real
    agent can only be removed via delete_agent_by_id / purge_agent_by_id. Logs
    and alerts for the host are kept.
    """
    if not host:
        return False
    owned = (
        db.query(models.AgentRecord)
        .filter(
            (models.AgentRecord.agent_id == host)
            | (models.AgentRecord.hostname == host)
        )
        .first()
    )
    if owned:
        return False
    removed = (
        db.query(models.Metric)
        .filter(models.Metric.host == host)
        .delete(synchronize_session=False)
    )
    db.commit()
    return removed > 0


def get_latest_agent_metrics(host: str, db: Session) -> models.Metric | None:
    """Return the most recent Metric record for the given host."""
    if not host:
        return None
    return (
        db.query(models.Metric)
        .filter(models.Metric.host == host)
        .order_by(models.Metric.timestamp.desc())
        .first()
    )


def get_recent_agent_alerts(host: str, db: Session, limit: int = 5) -> list[models.Alert]:
    """Return the N most recent Alert records for the given host."""
    if not host:
        return []
    return (
        db.query(models.Alert)
        .filter(models.Alert.host == host)
        .order_by(models.Alert.timestamp.desc())
        .limit(limit)
        .all()
    )


def get_recent_agent_logs(host: str, db: Session, limit: int = 20) -> list[models.Log]:
    """Return the N most recent Log records for the given host."""
    if not host:
        return []
    return (
        db.query(models.Log)
        .filter(models.Log.host == host)
        .order_by(models.Log.timestamp.desc())
        .limit(limit)
        .all()
    )
