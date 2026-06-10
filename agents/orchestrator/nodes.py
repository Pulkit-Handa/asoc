"""
Shared orchestrator nodes: decision logic and human escalation handler.
"""
import logging
from datetime import UTC, datetime
from sqlalchemy.dialects.postgresql import insert

from agents.orchestrator.state import SOCState
from data.postgres.models import Incident, IncidentStatus
from data.postgres.session import get_session
from config.settings import cfg

logger = logging.getLogger(__name__)

def decision_node(state: SOCState) -> SOCState:
    """
    Final automated decision combining blast radius and confidence signals.
    
    Decision matrix:
      exposure > 0.40            → ESCALATE  (hard override)
      severity ≥ 0.80            → ESCALATE
      confidence ≥ 0.90 AND
        severity < 0.40          → AUTO_CLOSE
      otherwise                  → MONITOR
    """
    exposure  = state.get("exposure_score", 0.0)
    severity  = state.get("severity_score", 0.0)
    confidence = state.get("confidence_score", 0.0)
    lateral   = state.get("lateral_movement", False)

    reason = None

    if exposure > cfg.escalate_exposure_threshold:
        decision = "ESCALATE"
        reason = f"Blast radius exposure_score={exposure:.3f} exceeds threshold {cfg.escalate_exposure_threshold}"
    elif lateral:
        decision = "ESCALATE"
        reason = "Lateral movement detected across network communities"
    elif severity >= 0.80:
        decision = "ESCALATE"
        reason = f"High severity_score={severity:.3f}"
    elif confidence >= 0.90 and severity < 0.40:
        decision = "AUTO_CLOSE"
    else:
        decision = "MONITOR"

    logger.info(
        "DECISION: alert=%s → %s (conf=%.3f sev=%.3f exp=%.3f)",
        state["alert_id"], decision, confidence, severity, exposure,
    )

    # Persist incident record
    result = {**state, "decision": decision, "escalation_reason": reason}
    _persist_incident(result)
    return result


def human_escalation_node(state: SOCState) -> SOCState:
    """
    Routes alert to the human analyst queue.
    Writes to the escalation topic and sets decision = ESCALATE.
    """
    logger.warning(
        "ESCALATION: alert=%s conf=%.3f reason=%s",
        state["alert_id"],
        state.get("confidence_score", 0.0),
        state.get("escalation_reason", "Low confidence"),
    )

    reason = state.get("escalation_reason") or (
        f"Confidence {state.get('confidence_score', 0.0):.3f} below "
        f"Risk Gate threshold"
    )

    result = {
        **state,
        "decision": "ESCALATE",
        "escalation_reason": reason,
    }
    _persist_incident(result)
    return result


def _persist_incident(state: SOCState) -> None:
    """Persist the first decision, or replace a failure stub when retried."""
    decision = state["decision"]
    values = {
        "threat_category": state.get("threat_category") or "UNKNOWN",
        "severity_score": state.get("severity_score", 0.0),
        "confidence_score": state.get("confidence_score", 0.0),
        "blast_radius": state.get("blast_radius", 0),
        "exposure_score": state.get("exposure_score", 0.0),
        "decision": decision,
        "mitre_techniques": ",".join(state.get("mitre_techniques", [])),
        "status": {
            "ESCALATE": IncidentStatus.ESCALATED,
            "AUTO_CLOSE": IncidentStatus.RESOLVED,
        }.get(decision, IncidentStatus.OPEN),
        "escalation_reason": state.get("escalation_reason"),
        "src_ip": state.get("src_ip"),
        "host_id": state.get("host_id"),
    }
    statement = insert(Incident).values(alert_id=state["alert_id"], created_at=datetime.now(UTC), **values)
    with get_session() as session:
        session.execute(statement.on_conflict_do_update(
            index_elements=[Incident.alert_id],
            set_=values,
            where=Incident.threat_category.in_(("PROCESSING_FAILED", "REPLAYING")),
        ))
