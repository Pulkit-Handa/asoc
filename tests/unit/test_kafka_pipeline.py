from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from data.kafka import consumer, producer


def test_worker_normalizes_cef_fields():
    state = consumer._normalize({
        "format": "cef",
        "log": "CEF:0|Vendor|Sensor|1|42|Alert|8|src=192.0.2.1 shost=edge",
        "src_ip": "192.0.2.9",
    }, "sample")
    assert state["alert_id"] == "sample"
    assert state["host_id"] == "edge"
    assert state["src_ip"] == "192.0.2.1"
    assert state["severity_score"] == 0.8


def test_worker_passes_winlog_mitre_id_into_triage():
    state = consumer._normalize({
        "format": "windows",
        "log": '{"winlog":{"event_id":7045,"event_data":{}}}',
    }, "sample")
    assert state["mitre_techniques"] == ["T1543"]


def broker_message(value, offset=4, partition=0):
    return SimpleNamespace(
        value=lambda: value,
        topic=lambda: "security.raw_logs",
        offset=lambda: offset,
        partition=lambda: partition,
    )


async def test_malformed_message_is_sent_to_dlq(monkeypatch):
    dead_letter = Mock()
    monkeypatch.setattr(consumer, "send_to_dlq", dead_letter)
    await consumer._handle_message(broker_message(b"[]"))
    arguments = dead_letter.call_args.args
    assert arguments[0] == "[]"
    assert isinstance(arguments[1], ValueError)
    assert arguments[6] == "kafka_security.raw_logs_0_4"


async def test_valid_message_reaches_pipeline(monkeypatch):
    from unittest.mock import AsyncMock

    process = AsyncMock()
    monkeypatch.setattr(consumer, "_process_with_retry", process)
    await consumer._handle_message(broker_message(b'{"log":"heartbeat"}', offset=5))
    process.assert_awaited_once_with({"log": "heartbeat"}, "security.raw_logs", 0, 5)


async def test_batch_acknowledges_completed_partitions(monkeypatch):
    from unittest.mock import AsyncMock

    process = AsyncMock()
    monkeypatch.setattr(consumer, "_handle_message", process)
    broker = Mock()
    broker.commit.return_value = []
    records = [broker_message(b"", 1), broker_message(b"", 2), broker_message(b"", 8, 1)]
    await consumer._process_batch(broker, records)
    assert process.await_count == 3
    commit = broker.commit.call_args.kwargs
    assert not commit["asynchronous"]
    assert {p.partition: p.offset for p in commit["offsets"]} == {0: 3, 1: 9}


async def test_batch_does_not_acknowledge_on_dlq_failure(monkeypatch):
    from unittest.mock import AsyncMock

    monkeypatch.setattr(consumer, "_handle_message", AsyncMock(side_effect=OSError("storage unavailable")))
    broker = Mock()
    with pytest.raises(OSError, match="storage unavailable"):
        await consumer._process_batch(broker, [broker_message(b"{}")])
    broker.commit.assert_not_called()


def test_producer_waits_for_delivery_callback(monkeypatch):
    broker = Mock()
    broker.poll.side_effect = lambda _timeout: broker.produce.call_args.kwargs["callback"](
        None, SimpleNamespace(topic=lambda: "topic", partition=lambda: 0, offset=lambda: 0),
    )
    monkeypatch.setattr(producer, "_get_producer", lambda: broker)
    producer._publish("topic", {"log": "heartbeat"})
    assert broker.poll.call_count == 1
    assert broker.produce.call_args.kwargs["value"] == b'{"log": "heartbeat"}'


def test_producer_raises_delivery_errors(monkeypatch):
    from confluent_kafka import KafkaError, KafkaException

    broker = Mock()
    kafka_error = KafkaError(KafkaError._MSG_TIMED_OUT)
    broker.poll.side_effect = lambda _timeout: broker.produce.call_args.kwargs["callback"](
        kafka_error, SimpleNamespace(topic=lambda: "topic"),
    )
    monkeypatch.setattr(producer, "_get_producer", lambda: broker)
    with pytest.raises(KafkaException):
        producer._publish("topic", {"log": "heartbeat"})
