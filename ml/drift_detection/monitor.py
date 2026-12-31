"""Compare the confidence distribution for recent and reference incidents."""

import logging
import os
from datetime import UTC, datetime, timedelta

import httpx
import numpy as np
from prometheus_client import CollectorRegistry, Gauge, push_to_gateway
from sqlalchemy import select

from config.settings import cfg
from data.postgres.models import Incident
from data.postgres.session import get_session

logger = logging.getLogger(__name__)
REGISTRY = CollectorRegistry()
PSI_GAUGE = Gauge(
    "asoc_model_drift_psi", "Population Stability Index for SecBERT", ["model"], registry=REGISTRY,
)
PSI_WARNING = 0.10
PSI_CRITICAL = 0.20
BUCKETS = 10


def compute_psi(expected_dist: list[float], actual_dist: list[float], buckets: int = BUCKETS) -> float:
    """Compare fractions in shared confidence bins with pseudocount smoothing."""
    if buckets < 1:
        raise ValueError("At least one confidence bucket is required")
    fractions = []
    for values in (expected_dist, actual_dist):
        observations = np.asarray(values, dtype=float)
        if observations.ndim != 1 or not observations.size:
            raise ValueError("A nonempty series of confidence scores is required")
        if not np.isfinite(observations).all() or np.any((observations < 0) | (observations > 1)):
            raise ValueError("Confidence scores must be finite values between zero and one")
        counts = np.histogram(observations, bins=buckets, range=(0.0, 1.0))[0] + 0.5
        fractions.append(counts / counts.sum())

    expected, actual = fractions
    return round(float(np.sum((actual - expected) * np.log(actual / expected))), 6)


def fetch_classification_distribution(days: int, reference: bool = False) -> list[float]:
    """Read completed incident scores from a recent or earlier time window."""
    end = datetime.now(UTC) - timedelta(days=7 if reference else 0)
    start = end - timedelta(days=days)
    statement = select(Incident.confidence_score).where(
        Incident.created_at >= start,
        Incident.created_at < end,
        Incident.processing_time_ms.is_not(None),
        Incident.threat_category != "PROCESSING_FAILED",
    )
    with get_session() as session:
        return list(session.scalars(statement))


def run_weekly_drift_check() -> float | None:
    baseline = fetch_classification_distribution(days=30, reference=True)
    current = fetch_classification_distribution(days=7)
    if len(baseline) < 100 or len(current) < 50:
        logger.warning("Insufficient data for PSI: baseline=%d current=%d", len(baseline), len(current))
        return None

    psi = compute_psi(baseline, current)
    PSI_GAUGE.labels(model="secbert").set(psi)
    if psi >= PSI_CRITICAL:
        logger.critical("Critical drift: PSI=%.4f", psi)
        _trigger_finetune_pipeline()
    elif psi >= PSI_WARNING:
        logger.warning("Moderate drift: PSI=%.4f", psi)
    else:
        logger.info("Stable confidence distribution: PSI=%.4f", psi)

    if cfg.prometheus_pushgateway:
        try:
            push_to_gateway(cfg.prometheus_pushgateway, job="asoc-drift-monitor", registry=REGISTRY)
        except Exception:
            logger.exception("Failed to push PSI metric")
    return psi


def _trigger_finetune_pipeline() -> None:
    pipeline_url = os.getenv("FINETUNE_PIPELINE_URL")
    if not pipeline_url:
        logger.info("Fine-tuning endpoint is not configured")
        return
    try:
        response = httpx.post(pipeline_url, json={
            "pipeline": "secbert-finetune",
            "trigger": "drift_detection",
            "timestamp": datetime.now(UTC).isoformat(),
        }, timeout=10)
        response.raise_for_status()
        logger.info("Fine-tuning endpoint accepted the drift notification")
    except httpx.HTTPError:
        logger.exception("Failed to trigger fine-tuning")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_weekly_drift_check()
