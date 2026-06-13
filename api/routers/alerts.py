"""
Alerts Router (Production)
==========================
POST /alerts         — ingest alert, run pipeline, publish SSE via Redis
GET  /alerts/{id}    — fetch alert status from PostgreSQL
"""
import logging
from typing import Literal
from uuid import uuid4

from confluent_kafka import KafkaException
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from agents.shared.telemetry import set_alert_id
from api.routers.auth import get_current_user, require_role
from data.postgres.models import UserRole

logger = logging.getLogger(__name__)
router = APIRouter()

# No more in-memory dict — all pub/sub goes through Redis (see stream.py)


class AlertIngest(BaseModel):
    raw_log:      str       = Field(..., min_length=1, max_length=65536, description="Raw log text from SIEM/firewall/endpoint")
    src_ip:       str | None = None
    dst_ip:       str | None = None
    user:         str | None = None
    process_hash: str | None = None
    host_id:      str | None = None
    source:       str = "manual"
    format:       Literal["raw", "cef", "syslog", "windows", "winevt"] = "raw"


class AlertResponse(BaseModel):
    alert_id:   str
    status:     str
    stream_url: str
    message:    str


@router.post("", response_model=AlertResponse, status_code=202)
def ingest_alert(
    payload: AlertIngest,
    current_user: dict = Depends(require_role(UserRole.ANALYST, UserRole.SOC_MANAGER, UserRole.ADMIN)),
):
    alert_id = f"alert_{uuid4().hex[:12]}"
    set_alert_id(alert_id)

    from data.kafka.producer import publish_alert
    
    kafka_payload = {
        "alert_id": alert_id,
        "log": payload.raw_log,
        "src_ip": payload.src_ip,
        "dst_ip": payload.dst_ip,
        "user": payload.user,
        "process_hash": payload.process_hash,
        "host_id": payload.host_id,
        "source": payload.source,
        "format": payload.format,
    }
    
    try:
        publish_alert(kafka_payload)
    except (KafkaException, BufferError, TimeoutError):
        logger.exception("Kafka could not confirm alert %s", alert_id)
        raise HTTPException(status_code=503, detail="Alert queue unavailable") from None

    return AlertResponse(
        alert_id=alert_id,
        status="accepted",
        stream_url=f"/stream/{alert_id}",
        message=f"Alert queued. Subscribe to /stream/{alert_id} for real-time reasoning.",
    )


@router.get("/{alert_id}")
def get_alert(
    alert_id: str,
    current_user: dict = Depends(get_current_user),
):
    from data.postgres.session import get_session
    from data.postgres.models import Incident
    from sqlalchemy import select

    with get_session() as session:
        row = session.execute(
            select(Incident).where(Incident.alert_id == alert_id)
        ).scalar_one_or_none()

    if not row:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    return {
        "alert_id":          row.alert_id,
        "threat_category":   row.threat_category,
        "severity_score":    row.severity_score,
        "confidence_score":  row.confidence_score,
        "blast_radius":      row.blast_radius,
        "exposure_score":    row.exposure_score,
        "decision":          row.decision,
        "mitre_techniques":  row.mitre_techniques,
        "status":            row.status,
        "src_ip":            row.src_ip,
        "host_id":           row.host_id,
        "confirmed_outcome": row.confirmed_outcome,
        "escalation_reason": row.escalation_reason,
        "processing_time_ms": row.processing_time_ms,
        "created_at":        row.created_at.isoformat() if row.created_at else None,
    }
