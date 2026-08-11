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
