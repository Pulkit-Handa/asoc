"""
Health Check Router
===================
Used by Kubernetes liveness and readiness probes.
Returns 200 if all critical services are reachable, 503 otherwise.
"""
import logging
from datetime import datetime, timezone
from functools import lru_cache

from confluent_kafka.admin import AdminClient
from fastapi import APIRouter
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)
router = APIRouter()


@lru_cache(maxsize=1)
def kafka_admin(bootstrap: str) -> AdminClient:
    return AdminClient({"bootstrap.servers": bootstrap})


@router.get("/health")
async def health():
    """
    Liveness probe — just confirms the process is alive.
    Kubernetes restarts the pod if this returns non-200.
    """
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/health/ready")
def readiness():
    """
    Readiness probe — confirms all dependencies are reachable.
    Kubernetes stops sending traffic if this fails.
    """
    checks = {}
    all_ok = True

    # Check PostgreSQL
    try:
        from data.postgres.session import engine
        with engine.connect() as conn:
            conn.execute(__import__("sqlalchemy").text("SELECT 1"))
        checks["postgres"] = "ok"
    except Exception as exc:
        logger.warning("PostgreSQL readiness check failed: %s", exc)
        checks["postgres"] = "unavailable"
        all_ok = False

    # Check Redis
    try:
        from agents.blast_radius.topology import _get_redis
        _get_redis().ping()
        checks["redis"] = "ok"
    except Exception as exc:
        logger.warning("Redis readiness check failed: %s", exc)
        checks["redis"] = "unavailable"
        all_ok = False

    # Check ChromaDB
    try:
        from agents.shared.chroma_client import get_chroma_client
        get_chroma_client().heartbeat()
        checks["chromadb"] = "ok"
    except Exception as exc:
        logger.warning("ChromaDB readiness check failed: %s", exc)
        checks["chromadb"] = "unavailable"
        all_ok = False

    try:
        from agents.forensics.clickhouse_client import get_client
        with get_client() as clickhouse:
            clickhouse.execute("SELECT 1 FROM events LIMIT 1")
        checks["clickhouse"] = "ok"
    except Exception as exc:
        logger.warning("ClickHouse readiness check failed: %s", exc)
        checks["clickhouse"] = "unavailable"
        all_ok = False

    try:
        from config.settings import cfg
        from data.kafka.producer import RAW_LOGS_TOPIC
        metadata = kafka_admin(cfg.kafka_bootstrap).list_topics(timeout=5)
        topic = metadata.topics.get(RAW_LOGS_TOPIC)
        if topic is None or topic.error:
            raise RuntimeError("Raw alerts topic unavailable")
        checks["kafka"] = "ok"
    except Exception as exc:
        logger.warning("Kafka readiness check failed: %s", exc)
        checks["kafka"] = "unavailable"
        all_ok = False

    status_code = 200 if all_ok else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status":    "ready" if all_ok else "degraded",
            "checks":    checks,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )
