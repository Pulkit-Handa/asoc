"""
Kafka Producer
==============
Publishes messages to ASOC Kafka topics.
Used by:
  - External SIEM integrations pushing raw logs
  - API ingest endpoint (when Kafka mode is enabled)
  - Agent decision output for audit trail
"""
import json
import logging
import threading
import time
from functools import lru_cache
from typing import Any, Dict

from confluent_kafka import Producer, KafkaException

from config.settings import cfg

logger = logging.getLogger(__name__)

RAW_LOGS_TOPIC     = "security.raw_logs"
DECISIONS_TOPIC    = "security.decisions"
LESSONS_TOPIC      = "security.lessons"
THREAT_INTEL_TOPIC = "security.threat_intel"


@lru_cache(maxsize=1)
def _get_producer() -> Producer:
    return Producer({
        "bootstrap.servers":    cfg.kafka_bootstrap,
        "acks":                 "all",           # Wait for all replicas
        "enable.idempotence":   True,
        "message.timeout.ms":   5000,
        "retries":              5,
        "retry.backoff.ms":     200,
        "linger.ms":            5,               # Micro-batching
        "compression.type":     "lz4",
        "message.max.bytes":    10 * 1024 * 1024,
    })


def _delivery_callback(err, msg):
    if err:
        logger.error("Kafka delivery failed: topic=%s error=%s", msg.topic(), err)
    else:
        logger.debug("Kafka delivered: topic=%s partition=%d offset=%d",
                     msg.topic(), msg.partition(), msg.offset())


def publish_alert(alert: Dict[str, Any], key: str | None = None) -> None:
    """Publish a raw alert to the security.raw_logs topic."""
    _publish(RAW_LOGS_TOPIC, alert, key=key or alert.get("host_id") or alert.get("alert_id"))


def publish_decision(decision: Dict[str, Any]) -> None:
    """Publish an agent decision to the security.decisions topic."""
    _publish(DECISIONS_TOPIC, decision, key=decision.get("alert_id", ""))


def publish_lesson(lesson: Dict[str, Any]) -> None:
    """Publish a Critic Agent lesson to the security.lessons topic."""
    _publish(LESSONS_TOPIC, lesson, key=lesson.get("category", ""))


def _publish(topic: str, payload: Dict[str, Any], key: str | None = "") -> None:
    producer = _get_producer()
    delivered = threading.Event()
    delivery_error = None

    def on_delivery(error, message):
        nonlocal delivery_error
        delivery_error = error
        delivered.set()
        _delivery_callback(error, message)

    producer.produce(
        topic=topic,
        key=str(key).encode("utf-8") if key else None,
        value=json.dumps(payload).encode("utf-8"),
        callback=on_delivery,
    )
    deadline = time.monotonic() + 6
    while not delivered.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Kafka did not confirm delivery to {topic}")
        producer.poll(min(remaining, 0.1))
    if delivery_error is not None:
        raise KafkaException(delivery_error)


def flush(timeout: float = 5.0) -> None:
    """Flush all pending messages. Call at shutdown."""
    if _get_producer.cache_info().currsize:
        _get_producer().flush(timeout=timeout)
