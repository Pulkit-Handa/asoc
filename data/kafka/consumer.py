"""
Kafka Consumer — Production Grade
===================================
Changes from v1.1:
  - DLQ integration: failed alerts are captured, never silently dropped
  - Per-alert retry counter with exponential backoff before DLQ
  - Structured logging with alert_id and correlation_id context
  - Manual offset commit ONLY after successful processing (at-least-once delivery)
  - Graceful shutdown: drains in-flight tasks before exit
  - Uses cfg instead of os.getenv
"""
import asyncio
import json
import logging
import signal
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address
from uuid import NAMESPACE_URL, uuid5

from confluent_kafka import Consumer, KafkaException, TopicPartition
from prometheus_client import Counter, Histogram, start_http_server

from agents.forensics.clickhouse_client import insert_events
from agents.orchestrator.graph import soc_app
from agents.orchestrator.state import SOCState
from agents.shared.telemetry import set_alert_id, setup_logging
from config.settings import cfg
from data.kafka.dlq import send_to_dlq
from data.normalizers.cef_normalizer import normalize_cef
from data.normalizers.syslog_normalizer import normalize_syslog
from data.normalizers.windows_event import normalize_windows_event

logger = logging.getLogger(__name__)

RAW_LOGS_TOPIC = "security.raw_logs"
POLL_TIMEOUT_S = 1.0
PROCESSED_ALERTS = Counter("asoc_worker_alerts_total", "Alerts handled by the worker", ["result"])
PROCESSING_TIME = Histogram("asoc_worker_processing_seconds", "Alert processing duration")


def _build_consumer() -> Consumer:
    return Consumer({
        "bootstrap.servers":        cfg.kafka_bootstrap,
        "group.id":                 cfg.kafka_consumer_group,
        "auto.offset.reset":        "earliest",
        "enable.auto.commit":       False,   # Manual commit after processing
        "max.poll.interval.ms":     300_000,
        "session.timeout.ms":       30_000,
        "fetch.max.bytes":          10 * 1024 * 1024,
        "heartbeat.interval.ms":    3_000,
        "statistics.interval.ms":   60_000,  # Emit stats for Prometheus
    })


def _normalize(raw: dict, alert_id: str) -> SOCState:
    fmt    = (raw.get("format") or "raw").lower()
    parsed = {}

    if fmt == "cef":
        parsed = normalize_cef(raw.get("log", ""))
    elif fmt == "syslog":
        parsed = normalize_syslog(raw.get("log", ""))
    elif fmt in ("windows", "winevt"):
        parsed = normalize_windows_event(raw.get("log", ""))

    return {
        "alert_id":     alert_id,
        "raw_log":      raw.get("log", ""),
        "src_ip":       parsed.get("src_ip") or raw.get("src_ip"),
        "dst_ip":       parsed.get("dst_ip") or raw.get("dst_ip"),
        "user":         parsed.get("user")   or raw.get("user"),
        "process_hash": parsed.get("process_hash") or raw.get("process_hash"),
        "host_id":      parsed.get("host_id") or raw.get("host_id"),
        "ingested_at":  datetime.now(timezone.utc).isoformat(),
        "threat_category": "", "severity_score": parsed.get("severity_score", 0.0), "confidence_score": 0.0,
        "mitre_techniques": [parsed["mitre_id"]] if parsed.get("mitre_id") else [], "lessons_retrieved": [],
        "kill_chain_graph": {}, "lateral_movement": False,
        "blast_radius": 0, "exposure_score": 0.0, "crown_jewels_reachable": [],
        "decision": "MONITOR", "post_mortem": None, "lesson_stored": False,
        "lesson_id": None, "escalation_reason": None, "processing_time_ms": None,
    }


def _index_event(state: SOCState) -> None:
    def ipv4_or_empty(value):
        try:
            return str(IPv4Address(value))
        except (ValueError, TypeError):
            return "0.0.0.0"

    insert_events([{
        "event_id": uuid5(NAMESPACE_URL, state["alert_id"]),
        "timestamp": datetime.fromisoformat(state["ingested_at"]),
        "host_id": state.get("host_id") or "",
        "src_ip": ipv4_or_empty(state.get("src_ip")),
        "dst_ip": ipv4_or_empty(state.get("dst_ip")),
        "dst_host": "",
        "user_account": state.get("user") or "",
        "process_hash": (state.get("process_hash") or "")[:64],
        "mitre_id": next(iter(state.get("mitre_techniques", [])), ""),
        "raw_log": state["raw_log"],
    }])


async def _process_with_retry(
    raw: dict,
    topic: str,
    partition: int,
    offset: int,
) -> None:
    """
    Process an alert or record the failure in the DLQ before returning.
    """
    max_attempts = cfg.kafka_max_retries
    base_delay   = 1.0
    alert_id = raw.get("alert_id") or f"kafka_{topic}_{partition}_{offset}"
    set_alert_id(alert_id)
    event_indexed = False

    for attempt in range(1, max_attempts + 1):
        try:
            state = _normalize(raw, alert_id)
            if not event_indexed:
                await asyncio.to_thread(_index_event, state)
                event_indexed = True

            if attempt > 1:
                logger.info("RETRY %d/%d: alert=%s", attempt, max_attempts, alert_id)

            from api.routers.stream import publish_event, publish_done
            
            t0 = time.monotonic()
            async for chunk in soc_app.astream(state, stream_mode="updates"):
                for node_name, node_state in chunk.items():
                    event = {
                        "type":      "agent_step",
                        "node":      node_name,
                        "alert_id":  alert_id,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "state": {
                            "threat_category":  node_state.get("threat_category"),
                            "confidence_score": node_state.get("confidence_score"),
                            "severity_score":   node_state.get("severity_score"),
                            "decision":         node_state.get("decision"),
                            "blast_radius":     node_state.get("blast_radius"),
                            "exposure_score":   node_state.get("exposure_score"),
                            "mitre_techniques": node_state.get("mitre_techniques"),
                            "lesson_stored":    node_state.get("lesson_stored"),
                            "escalation_reason": node_state.get("escalation_reason"),
                        },
                    }
                    await publish_event(alert_id, event)
            
            # Record final processing time in PostgreSQL if needed (using node's persisted state)
            elapsed = time.monotonic() - t0
            elapsed_ms = int(elapsed * 1000)
            from data.postgres.session import get_session
            from data.postgres.models import Incident
            from sqlalchemy import update
            with get_session() as session:
                session.execute(
                    update(Incident)
                    .where(Incident.alert_id == alert_id)
                    .values(processing_time_ms=elapsed_ms)
                )
                session.commit()
                
            await publish_done(alert_id)
            PROCESSED_ALERTS.labels(result="processed").inc()
            PROCESSING_TIME.observe(elapsed)

            logger.info(
                "PROCESSED: alert=%s attempt=%d topic=%s offset=%d",
                alert_id, attempt, topic, offset,
            )
            return

        except Exception as exc:
            logger.warning(
                "ATTEMPT FAILED %d/%d: alert=%s error=%s",
                attempt, max_attempts,
                raw.get("alert_id", "unknown"), exc,
            )
            if attempt < max_attempts:
                await asyncio.sleep(base_delay * (2 ** (attempt - 1)))
            else:
                await asyncio.to_thread(
                    send_to_dlq,
                    json.dumps(raw),
                    exc,
                    attempt,
                    topic,
                    partition,
                    offset,
                    alert_id,
                    raw,
                )
                PROCESSED_ALERTS.labels(result="dead_letter").inc()


async def _handle_message(msg) -> None:
    value = msg.value()
    try:
        raw = json.loads(value)
        if not isinstance(raw, dict):
            raise ValueError("Expected a JSON object")
        if not isinstance(raw.get("log"), str) or not raw["log"].strip():
            raise ValueError("Expected a nonempty log string")
    except (ValueError, TypeError) as exc:
        await asyncio.to_thread(
            send_to_dlq,
            (value or b"").decode("utf-8", errors="replace"),
            exc,
            1,
            msg.topic(),
            msg.partition(),
            msg.offset(),
            f"kafka_{msg.topic()}_{msg.partition()}_{msg.offset()}",
        )
        PROCESSED_ALERTS.labels(result="malformed").inc()
        return

    await _process_with_retry(raw, msg.topic(), msg.partition(), msg.offset())


async def _process_batch(consumer, messages) -> None:
    # Offset commits are cumulative per partition. Wait for every message
    # in the batch before acknowledging the last processed offset.
    results = await asyncio.gather(
        *(_handle_message(message) for message in messages), return_exceptions=True
    )
    for result in results:
        if isinstance(result, BaseException):
            raise result

    offsets = {}
    for message in messages:
        key = (message.topic(), message.partition())
        offsets[key] = TopicPartition(*key, message.offset() + 1)
    committed = await asyncio.to_thread(
        consumer.commit, offsets=list(offsets.values()), asynchronous=False
    )
    for partition in committed:
        if partition.error:
            raise KafkaException(partition.error)


async def run_consumer():
    setup_logging(cfg.log_level, use_json=cfg.log_format == "json")
    if cfg.worker_metrics_port:
        start_http_server(cfg.worker_metrics_port)
    consumer = _build_consumer()
    consumer.subscribe([RAW_LOGS_TOPIC])

    logger.info(
        "Consumer started: topic=%s group=%s bootstrap=%s",
        RAW_LOGS_TOPIC, cfg.kafka_consumer_group, cfg.kafka_bootstrap,
    )

    shutdown = asyncio.Event()

    def _handle_signal(*_):
        logger.info("Shutdown signal received — finishing the current batch")
        shutdown.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT,  _handle_signal)

    try:
        while not shutdown.is_set():
            messages = await asyncio.to_thread(
                consumer.consume, cfg.kafka_batch_size, POLL_TIMEOUT_S
            )
            for message in messages:
                if message.error():
                    raise KafkaException(message.error())
            if messages:
                await _process_batch(consumer, messages)

    finally:
        consumer.close()
        logger.info("Consumer shut down cleanly")


if __name__ == "__main__":
    asyncio.run(run_consumer())
