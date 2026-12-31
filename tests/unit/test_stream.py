from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from api.routers import stream


def redis_reader(*responses):
    context = MagicMock()
    connection = MagicMock()
    connection.xread = AsyncMock(side_effect=responses)
    context.__aenter__.return_value = connection
    return context, connection


async def test_sse_replays_agent_step_then_closes(monkeypatch):
    context, connection = redis_reader([
        ("asoc:events:a", [
            ("1-0", {"event": '{"type":"agent_step","node":"triage"}'}),
            ("2-0", {"event": '{"type":"done"}'}),
        ]),
    ])
    monkeypatch.setattr(stream, "get_redis_pubsub_client", lambda: context)
    events = [item async for item in stream._sse_generator("a", "0-0")]
    assert events[0].startswith("id: 1-0\nevent: agent_step\n")
    assert events[1].startswith("id: 2-0\nevent: done\n")
    connection.xread.assert_awaited_once_with({"asoc:events:a": "0-0"}, block=5000, count=20)


async def test_sse_uses_last_event_id_for_reconnection(monkeypatch):
    context, connection = redis_reader([
        ("asoc:events:a", [("6-0", {"event": '{"type":"done"}'})]),
    ])
    monkeypatch.setattr(stream, "get_redis_pubsub_client", lambda: context)
    response = await stream.stream_alert("a", last_event_id="5-0")
    events = [item async for item in response.body_iterator]
    assert len(events) == 1
    assert "event: done" in events[0]
    connection.xread.assert_awaited_once_with({"asoc:events:a": "5-0"}, block=5000, count=20)


async def test_stream_rejects_invalid_cursor():
    with pytest.raises(HTTPException) as error:
        await stream.stream_alert("a", last_event_id="invalid")
    assert error.value.status_code == 400
