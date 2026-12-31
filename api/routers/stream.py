"""Replay and follow alert status events through bounded Redis streams."""

import json
import logging
import re
import time

import redis.asyncio as aioredis
from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import StreamingResponse

from config.settings import cfg

logger = logging.getLogger(__name__)
router = APIRouter()

STREAM_PREFIX = "asoc:events:"
STREAM_TIMEOUT_S = 120
STREAM_RETENTION_S = 3600
STREAM_MAX_EVENTS = 100
EVENT_TYPES = {"agent_step", "done", "error"}


def get_redis_pubsub_client() -> aioredis.Redis:
    return aioredis.Redis(
        host=cfg.redis_host,
        port=cfg.redis_port,
        db=cfg.redis_db_pubsub,
        password=cfg.redis_password.get_secret_value() if cfg.redis_password else None,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=15,
    )


async def publish_event(alert_id: str, event: dict) -> None:
    key = f"{STREAM_PREFIX}{alert_id}"
    async with get_redis_pubsub_client() as client:
        async with client.pipeline(transaction=True) as pipeline:
            pipeline.xadd(key, {"event": json.dumps(event)}, maxlen=STREAM_MAX_EVENTS, approximate=False)
            pipeline.expire(key, STREAM_RETENTION_S)
            await pipeline.execute()


async def publish_done(alert_id: str) -> None:
    await publish_event(alert_id, {"type": "done"})


@router.get("/{alert_id}")
async def stream_alert(alert_id: str, last_event_id: str = Header(default="0-0")):
    if not re.fullmatch(r"[0-9]{1,20}-[0-9]{1,20}", last_event_id):
        raise HTTPException(status_code=400, detail="Invalid Last-Event-ID")
    return StreamingResponse(
        _sse_generator(alert_id, last_event_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _sse_generator(alert_id: str, cursor: str):
    key = f"{STREAM_PREFIX}{alert_id}"
    deadline = time.monotonic() + STREAM_TIMEOUT_S
    try:
        async with get_redis_pubsub_client() as client:
            while time.monotonic() < deadline:
                result = await client.xread({key: cursor}, block=5000, count=20)
                if not result:
                    yield ": keepalive\n\n"
                    continue

                deadline = time.monotonic() + STREAM_TIMEOUT_S
                for cursor, fields in result[0][1]:
                    event = json.loads(fields["event"])
                    event_type = event.get("type")
                    if event_type in EVENT_TYPES:
                        yield f"id: {cursor}\nevent: {event_type}\ndata: {json.dumps(event)}\n\n"
                    if event_type == "done":
                        return

            yield "event: timeout\ndata: {}\n\n"
    except Exception:
        logger.exception("SSE stream failed for alert %s", alert_id)
        yield 'event: error\ndata: {"message":"Stream unavailable"}\n\n'
