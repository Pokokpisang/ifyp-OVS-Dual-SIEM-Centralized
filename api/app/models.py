from sqlalchemy import Column, ForeignKey, Integer, String, DateTime, Text, Boolean, Float
from .db import Base
from pydantic import BaseModel
from datetime import datetime

class Log(Base):
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, index=True)
    host = Column(String, index=True)
    log_type = Column(String)
    file_path = Column(String)
    message = Column(Text)
    local_flag = Column(Boolean, default=False)
    agent_id = Column(String, index=True, nullable=True)
    agent_rule_id = Column(Integer, nullable=True)
    local_rule_version = Column(Integer, nullable=True)

class Metric(Base):
    __tablename__ = "metrics"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, index=True)
    host = Column(String, index=True)
    cpu_percent = Column(String) # Store as string for flexibility or float
    ram_percent = Column(String)
    net_in_bytes = Column(String) # Big ints often safer as strings or BigInteger
    net_out_bytes = Column(String)

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, index=True)
    host = Column(String, index=True)
    severity = Column(String) # HIGH, MED, LOW
    title = Column(String)
    description = Column(Text)
    source = Column(String) # MITRE technique ID or legacy source
    is_read = Column(Boolean, default=False)

    # v2.0.0 Generic Metadata Fields
    agent_id = Column(String, index=True, nullable=True)
    rule_id = Column(String, index=True, nullable=True)
    rule_name = Column(String, nullable=True)
    risk_score = Column(Integer, default=0)
    mitre_tactic = Column(String, nullable=True)
    mitre_technique = Column(String, nullable=True)
    detection_engine = Column(String, default="LEGACY") # YAML, LEGACY
    detection_metadata = Column(Text, nullable=True) # JSON match reasons/details
    dedup_key = Column(String, nullable=True, index=True)

class DetectionRule(Base):
    __tablename__ = "detection_rules"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    rule_type = Column(String, default="server")
    enabled = Column(Boolean, default=True)
    severity_default = Column(String) # HIGH, MED, LOW
    mitre_technique_id = Column(String) # e.g. T1059
    mitre_technique_name = Column(String)
    log_type_scope = Column(String) # e.g. auditd
    logic_json = Column(Text) # JSON stored as text for simplicity in prototype
    created_at_utc = Column(DateTime, default=datetime.utcnow)
    updated_at_utc = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class RuleMatch(Base):
    __tablename__ = "rule_matches"
    
    id = Column(Integer, primary_key=True, index=True)
    matched_at_utc = Column(DateTime, default=datetime.utcnow, index=True)
    rule_id = Column(Integer) # ForeignKey loosely coupled
    log_id = Column(Integer)
    host = Column(String)
    severity = Column(String)
    match_reason = Column(String)
    matched_tokens = Column(Text) # JSON
    message_excerpt = Column(Text)

class ActivityAudit(Base):
    __tablename__ = "activity_audit"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp_utc = Column(DateTime, default=datetime.utcnow, index=True)
    actor = Column(String)
    action = Column(String) # RULE_CREATED, RULE_MATCHED, etc
    object_type = Column(String)
    object_id = Column(String)
    source_ip = Column(String, nullable=True)  # requester IP, or "system" for automation
    details = Column(Text) # JSON

class AlertAssessment(Base):
    __tablename__ = "alert_assessments"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, unique=True, index=True, nullable=False)
    status = Column(String, default="New")  # New | Investigating | Resolved | False Positive
    analyst_notes = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class AIAlertTriage(Base):
    # v2.5.0 — one-to-many: an alert may have multiple triage runs (re-run history)
    __tablename__ = "ai_alert_triages"

    id                          = Column(Integer, primary_key=True, index=True)
    alert_id                    = Column(Integer, ForeignKey("alerts.id"), index=True, nullable=False)
    provider                    = Column(String, nullable=False)   # "gemini"
    model_name                  = Column(String, nullable=False)
    # success | failed | invalid_output | disabled | config_error
    triage_status               = Column(String, nullable=False)
    summary                     = Column(Text, nullable=True)
    priority                    = Column(String, nullable=True)    # low|medium|high|critical
    confidence                  = Column(String, nullable=True)    # low|medium|high
    false_positive_likelihood   = Column(String, nullable=True)    # unlikely|possible|likely
    key_reasons_json            = Column(Text, nullable=True)      # JSON array
    recommended_next_steps_json = Column(Text, nullable=True)      # JSON array
    soar_recommendation_json    = Column(Text, nullable=True)      # JSON object (advisory only)
    input_context_json          = Column(Text, nullable=True)      # audit trail of what was sent
    raw_output_json             = Column(Text, nullable=True)      # stored when AI_TRIAGE_STORE_RAW_OUTPUT=true
    error_message               = Column(Text, nullable=True)
    created_at                  = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at                  = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentRecord(Base):
    """
    Represents a registered (or pending) monitoring agent.
    Tokens are stored as SHA-256 hashes — raw values are never persisted.
    """
    __tablename__ = "agent_records"

    id = Column(Integer, primary_key=True, index=True)
    agent_name = Column(String, nullable=False)
    agent_id = Column(String, unique=True, index=True, nullable=False)  # UUID

    # One-time registration token (hashed). Nulled after first use.
    registration_token_hash = Column(String, nullable=True)
    registration_token_expires_at = Column(DateTime, nullable=True)

    # Permanent agent key (hashed). Set on first registration.
    agent_key_hash = Column(String, nullable=True)

    # Grouping / metadata
    group = Column(String, default="Default Group")
    tags = Column(String, default="")  # comma-separated
    os_type = Column(String, default="Linux")
    distribution = Column(String, default="Ubuntu")
    architecture = Column(String, default="x86_64")

    # Feature flags
    enable_logs = Column(Boolean, default=True)
    enable_fim = Column(Boolean, default=False)
    enable_metrics = Column(Boolean, default=True)
    # Installer profile: "standard" (auditd + auth/syslog/audit/netsec logs)
    # or "netsec" (game/network nodes: netsec feed + metrics only, no auditd).
    install_profile = Column(String, default="standard", server_default="standard")

    # Lifecycle
    status = Column(String, default="pending")  # pending | active | offline (computed from last_seen)
    hostname = Column(String, nullable=True)    # filled on registration
    ip_address = Column(String, nullable=True)  # filled on registration
    last_seen = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Tenant assignment (nullable — unassigned agents are SOC-internal only
    # and never visible through the client portal API)
    client_id = Column(Integer, index=True, nullable=True)

    # Soft-delete / inventory lifecycle fields
    # lifecycle_status: pending_registration | active_inventory | deleted | retired | test_agent
    is_deleted = Column(Boolean, default=False, nullable=False, server_default="false")
    deleted_at = Column(DateTime, nullable=True)
    deleted_reason = Column(String, nullable=True)
    lifecycle_status = Column(String, default="pending_registration")


class SOARActionExecution(Base):
    __tablename__ = "soar_action_executions"

    id                 = Column(Integer, primary_key=True, index=True)
    alert_id           = Column(Integer, ForeignKey("alerts.id"), index=True, nullable=False)
    playbook_id        = Column(String, nullable=False)
    playbook_name      = Column(String, nullable=False)
    action_id          = Column(String, nullable=False)
    action_name        = Column(String, nullable=False)
    action_type        = Column(String, nullable=False)
    target             = Column(String, nullable=True)
    mode               = Column(String, nullable=False)
    status             = Column(String, nullable=False)  # "success" | "failed"
    executed_by        = Column(String, nullable=True)
    executed_at        = Column(DateTime, default=datetime.utcnow)
    result_message     = Column(Text, nullable=True)
    error_message      = Column(Text, nullable=True)
    rollback_supported = Column(Boolean, default=False)
    rollback_status    = Column(String, nullable=True)
    exec_metadata      = Column(Text, nullable=True)  # JSON blob

    # Approval workflow fields
    requires_approval  = Column(Boolean, nullable=False, default=False)
    approved_by        = Column(String, nullable=True)
    approved_at        = Column(DateTime, nullable=True)
    rejected_by        = Column(String, nullable=True)
    rejected_at        = Column(DateTime, nullable=True)
    decision_note      = Column(Text, nullable=True)  # approver/rejecter reason


class SystemSetting(Base):
    __tablename__ = "system_settings"

    id          = Column(Integer, primary_key=True, index=True)
    key         = Column(String, unique=True, index=True, nullable=False)
    value       = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    updated_at  = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by  = Column(String, nullable=True)

class SystemHealthRule(Base):
    __tablename__ = "system_health_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String, unique=True, index=True)
    rule_name = Column(String)
    metric_name = Column(String) # cpu, ram, net_in, net_out
    threshold_value = Column(Float)
    operator = Column(String, default=">")
    severity = Column(String, default="MEDIUM")
    enabled = Column(Boolean, default=True)
    detection_engine = Column(String, default="MetricEngine")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_triggered = Column(DateTime, nullable=True)


class Client(Base):
    """Tenant: a hosting-provider/MSP customer whose agents we monitor.

    The client portal runs in a SEPARATE environment and reads data through
    tenant-scoped API endpoints authenticated by ``api_key_hash`` (issued and
    rotated by SOC admins; raw key shown once, stored hashed). Clients never
    register agents — agent lifecycle stays SOC-side.
    """
    __tablename__ = "clients"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    org_type = Column(String, default="Hosting Provider")  # Hosting Provider | MSP | SaaS | Other
    contact_name = Column(String, default="")
    contact_email = Column(String, default="")
    status = Column(String, nullable=False, default="active")  # active | trial | suspended
    api_key_hash = Column(String, nullable=True)  # SHA-256; null until first issue
    api_key_rotated_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class DetectionRuleOverride(Base):
    """Runtime disable-switch for YAML detection rules. Overrides can only
    DISABLE a file-enabled rule — the YAML `enabled` flag (detection-as-code)
    remains authoritative for enabling."""
    __tablename__ = "detection_rule_overrides"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String, unique=True, index=True, nullable=False)
    enabled = Column(Boolean, nullable=False, default=False)  # False = rule suppressed at runtime
    updated_by = Column(String, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class User(Base):
    """Dashboard user account. The env-var bootstrap accounts
    (DASHBOARD_USERNAME / CLIENT_USERNAME) remain as fallback logins and are
    not rows here; DB users take precedence for matching usernames."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)  # bcrypt
    role = Column(String, nullable=False, default="analyst")  # admin | analyst | client | network
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    channel_type = Column(String, nullable=False)  # "email" | "webhook"
    target = Column(String, nullable=False)  # recipient address or webhook URL
    min_severity = Column(String, nullable=False, default="HIGH")  # LOW | MEDIUM | HIGH | CRITICAL
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"

    id = Column(Integer, primary_key=True, index=True)
    channel_id = Column(Integer, index=True)  # channel may be deleted later; no FK cascade
    channel_name = Column(String)  # denormalized so the log survives channel deletion
    channel_type = Column(String)
    target = Column(String)
    alert_id = Column(Integer, nullable=True, index=True)  # null for test sends
    subject = Column(String)
    status = Column(String, nullable=False)  # "sent" | "failed"
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class ServerSession(Base):
    """Server-side session record. One row per active authenticated session.
    token_hash stores sha256(raw_token) — the raw token lives only in the signed cookie."""
    __tablename__ = "server_sessions"

    id         = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String, unique=True, index=True, nullable=False)
    username   = Column(String, nullable=False)
    role       = Column(String, nullable=False, default="admin")  # "admin" | "client"
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False, index=True)


class NetworkEvent(Base):
    """One network-security event from a node's local detectors
    (FastNetMon, CrowdSec, nftables), shipped by the agent as log_type=netsec.

    The SIEM is a read-only consumer: detection and blocking happen on the node.
    `action`/`mode` record what the node did; nothing here triggers a block.
    """
    __tablename__ = "network_events"

    id          = Column(Integer, primary_key=True, index=True)
    timestamp   = Column(DateTime, nullable=False, index=True)   # event time on the node (UTC)
    received_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    agent_id    = Column(String, index=True, nullable=True)
    host        = Column(String, index=True, nullable=True)      # agent hostname (server-set)
    node        = Column(String, index=True, nullable=True)      # agent name (server-set)
    detector    = Column(String, nullable=False)                 # fastnetmon | crowdsec | nftables
    event_type  = Column(String, nullable=False)                 # attack_start | attack_end | decision | block_summary
    source_ip   = Column(String, index=True, nullable=True)
    dest_ip     = Column(String, nullable=True)
    dest_port   = Column(Integer, nullable=True)
    protocol    = Column(String, nullable=True)
    metric      = Column(String, nullable=True)                  # pps | bps | flows | conns | requests
    value       = Column(Float, nullable=True)
    threshold   = Column(Float, nullable=True)
    action      = Column(String, nullable=False, default="alert")      # alert | ban | unban
    mode        = Column(String, nullable=False, default="alert_only") # alert_only | enforce
    ttl_seconds = Column(Integer, nullable=True)
    scenario    = Column(String, nullable=True)
    raw         = Column(Text, nullable=True)                     # detector's original payload (JSON, truncated)


class TrafficSample(Base):
    """Normal-traffic baseline sample from a node's count-only nftables sets
    (scripts/netsec/traffic_sampler.py), one row per reporting window per key.

    scope:
      "ip"     totals for one game IP (all ports)
      "port"   one game IP + protocol + port
      "node"   source stats for the node (active sources, busiest source)
    Rates are per second, averaged over the window (`*_avg`) and the highest
    short-interval rate seen inside it (`*_max`).
    """
    __tablename__ = "traffic_samples"

    id             = Column(Integer, primary_key=True, index=True)
    timestamp      = Column(DateTime, nullable=False, index=True)  # window end (UTC)
    window_seconds = Column(Integer, nullable=False)
    agent_id       = Column(String, index=True, nullable=True)
    node           = Column(String, index=True, nullable=True)
    scope          = Column(String, nullable=False)                # ip | port | node
    dest_ip        = Column(String, nullable=True)
    protocol       = Column(String, nullable=True)
    dest_port      = Column(Integer, nullable=True)
    pps_avg        = Column(Float, nullable=True)
    pps_max        = Column(Float, nullable=True)
    bps_avg        = Column(Float, nullable=True)
    bps_max        = Column(Float, nullable=True)
    # Outbound from the game IP / port (scope ip|port). NULL from samplers
    # older than the in/out counters.
    out_pps_avg    = Column(Float, nullable=True)
    out_pps_max    = Column(Float, nullable=True)
    out_bps_avg    = Column(Float, nullable=True)
    out_bps_max    = Column(Float, nullable=True)
    src_active_max = Column(Integer, nullable=True)                # scope=node
    src_top_ip     = Column(String, nullable=True)                 # scope=node
    src_top_pps    = Column(Float, nullable=True)                  # scope=node


# Pydantic Models

class LogCreate(BaseModel):
    timestamp: datetime
    host: str
    log_type: str
    file_path: str
    message: str
    local_flag: bool = False
    agent_rule_id: int | None = None
    local_rule_version: int | None = None

class MetricCreate(BaseModel):
    timestamp: datetime
    host: str
    cpu_percent: float
    ram_percent: float
    net_in_bytes: int
    net_out_bytes: int

class AlertCreate(BaseModel):
    timestamp: datetime
    host: str
    severity: str
    title: str
    description: str
    source: str

class LogOut(LogCreate):
    id: int

    class Config:
        from_attributes = True

class SystemHealthRuleBase(BaseModel):
    rule_id: str
    rule_name: str
    metric_name: str
    threshold_value: float
    operator: str
    severity: str
    enabled: bool

class SystemHealthRuleOut(SystemHealthRuleBase):
    id: int
    detection_engine: str
    last_triggered: datetime | None = None

    class Config:
        from_attributes = True

class SystemHealthRuleUpdate(BaseModel):
    enabled: bool | None = None
    threshold_value: float | None = None
    severity: str | None = None
