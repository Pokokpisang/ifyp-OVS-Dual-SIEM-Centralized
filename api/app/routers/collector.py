from fastapi import APIRouter, BackgroundTasks, Request, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session
from datetime import datetime, timezone
import httpx
import os
import json
from .. import db, models
from ..detection.engine.detection_engine import RuleEngine
from ..auth.dependencies import require_agent_key
from ..services import netsec_service

router = APIRouter()

DATA_PREPPER_URL = os.getenv("DATA_PREPPER_URL", "http://data-prepper:2021/log/ingest")

class AgentLog(BaseModel):
    model_config = ConfigDict(extra="allow")

async def process_log_for_alerts(payload: dict):
    """Background task to run rule evaluation immediately."""
    db_session = db.SessionLocal()
    try:
        engine = RuleEngine(db_session)
        engine.evaluate_raw(payload)
    except Exception as e:
        print(f"Error in real-time rule evaluation: {e}")
    finally:
        db_session.close()

async def forward_to_data_prepper(payload: dict):
    # Empty DATA_PREPPER_URL = OpenSearch pipeline not deployed (e.g. the
    # single-VPS setup in deploy/single-vps): skip instead of failing per event.
    if not DATA_PREPPER_URL:
        return
    async with httpx.AsyncClient() as client:
        try:
            # Data prepper http source accepts arrays of JSONs
            response = await client.post(DATA_PREPPER_URL, json=[payload])
            response.raise_for_status()
        except Exception as e:
            print(f"Failed to forward log to Data Prepper: {e}")

@router.post("/ingest/log")
async def collect_agent_logs(
    request: Request,
    background_tasks: BackgroundTasks,
    database: Session = Depends(db.get_db),
    agent_meta: dict = Depends(require_agent_key),
):
    # 1. Read Raw JSON
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return {"status": "error", "message": "Invalid JSON"}

    # Add metadata
    ingestion_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    payload["timestamp"] = ingestion_time
    payload["agent_received_at"] = ingestion_time
    
    # Enrichment with Agent Identity (v2.0.0 Requirement)
    payload["agent_id"] = agent_meta["agent_id"]
    payload["hostname"] = agent_meta["hostname"]
    payload["ip_address"] = agent_meta["ip_address"]
    payload["os_type"] = agent_meta["os_type"]
    payload["distribution"] = agent_meta["distribution"]
    payload["agent_name"] = agent_meta["agent_name"]

    # ECS compatibility fields
    payload["host"] = {
        "name": agent_meta["hostname"],
        "ip": agent_meta["ip_address"],
        "os": {
            "type": agent_meta["os_type"].lower(),
            "name": agent_meta["distribution"]
        }
    }
    payload["agent"] = {
        "id": agent_meta["agent_id"],
        "name": agent_meta["agent_name"]
    }
    is_netsec = payload.get("log_type") == netsec_service.LOG_TYPE

    # 2a. Network-security events (FastNetMon / CrowdSec / nftables) go to
    # their own table and never through the YAML detection engine. Malformed
    # lines fall through to `logs` below so they can be debugged.
    if is_netsec:
        event = netsec_service.parse_line(payload.get("message", ""))
        if event is not None:
            try:
                netsec_service.store(database, event, agent_meta)
            except Exception as e:
                database.rollback()
                print(f"Failed to save netsec event: {e}")
                # 503 tells the agent to keep the event in its offline queue.
                return JSONResponse(
                    status_code=503,
                    content={"status": "error", "message": "netsec event not stored"},
                )
            background_tasks.add_task(forward_to_data_prepper, payload)
            return {"status": "accepted", "netsec": "stored"}

    # 2. Save to PostgreSQL (for Dashboard / System Logs UI)
    try:
        # Use server ingestion time or the one provided by agent if reliable
        # For now, we use the normalized ingestion_time we just created
        new_log = models.Log(
            timestamp=datetime.now(timezone.utc),
            host=payload.get("host") if isinstance(payload.get("host"), str) else payload.get("hostname", "unknown"),
            agent_id=payload.get("agent_id"),
            log_type=payload.get("log_type", "unknown"),
            file_path=payload.get("file_path", "unknown"),
            message=payload.get("message", "")
        )
        database.add(new_log)
        database.commit()
    except Exception as e:
        print(f"Failed to save log to database: {e}")
    
    # 3. Offload tasks to background
    background_tasks.add_task(forward_to_data_prepper, payload)
    if is_netsec:
        return {"status": "accepted", "netsec": "invalid"}
    background_tasks.add_task(process_log_for_alerts, payload)

    return {"status": "accepted"}
