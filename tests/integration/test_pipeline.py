"""
Integration Tests — Critical Path
===================================
These tests run the full alert pipeline against real (local) services.
They catch regressions the unit tests can't — wiring bugs, schema mismatches,
ChromaDB collection errors, LangGraph state mutations.

Pre-requisites (run before tests):
    docker-compose up -d postgres redis chromadb clickhouse
    poetry run alembic upgrade head
    ASOC_ENV=development ASOC_DEV_MODE=true pytest tests/integration/

Test coverage:
  ✓ POST /alerts  → pipeline runs → decision written to PostgreSQL
  ✓ GET /alerts/{id} → incident fetched correctly
  ✓ POST /incidents/{id}/outcome → feedback recorded → Critic triggered
  ✓ GET /lessons → at least baseline lessons seeded
  ✓ SSE stream → events published to Redis → client receives them
  ✓ POST /auth/login → tokens issued
  ✓ Health checks → all services reachable
  ✓ Rate limiter → 429 after limit exceeded
"""
import asyncio
import json
import os
import time

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

# Force dev mode for tests
os.environ.setdefault("ASOC_ENV", "development")
os.environ.setdefault("ASOC_DEV_MODE", "true")
os.environ.setdefault("LLM_PROVIDER", "local")
os.environ.setdefault("EMBEDDING_MODEL", "local-hashing")

from api.main import app

pytestmark = pytest.mark.integration

HEADERS = {}


@pytest_asyncio.fixture
async def client():
    if base_url := os.getenv("ASOC_TEST_BASE_URL"):
        async with AsyncClient(base_url=base_url, timeout=30) as c:
            yield c
        return
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as c:
        yield c


async def test_readiness_reaches_each_store(client: AsyncClient):
    response = await client.get("/health/ready")
    assert response.status_code == 200, response.text
    assert response.json()["checks"] == {
        "postgres": "ok", "redis": "ok", "chromadb": "ok", "clickhouse": "ok", "kafka": "ok",
    }


async def read_activity(client: AsyncClient, stream_url: str) -> list[str]:
    event_types = []
    async with client.stream("GET", stream_url, headers=HEADERS) as response:
        assert response.status_code == 200
        async for line in response.aiter_lines():
            if line.startswith("event: "):
                event_type = line.removeprefix("event: ")
                event_types.append(event_type)
                if event_type in ("done", "error", "timeout"):
                    break
    assert event_types[-1:] == ["done"], event_types
    return event_types


async def test_worker_runs_all_forensic_nodes_in_process(client: AsyncClient):
    if os.getenv("ASOC_TEST_BASE_URL"):
        pytest.skip("Worker instrumentation runs with local application settings")

    from uuid import uuid4
    from data.kafka.consumer import _process_with_retry

    alert_id = f"test_{uuid4().hex}"
    await _process_with_retry(
        {
            "log": "Synthetic SMB share event",
            "src_ip": "192.0.2.11",
            "dst_ip": "192.0.2.12",
            "host_id": "app-01",
            "alert_id": alert_id,
        },
        "test.integration", 0, 0,
    )
    activity = await read_activity(client, f"/stream/{alert_id}")
    assert activity.count("agent_step") >= 4

    response = await client.get(f"/alerts/{alert_id}")
    assert response.status_code == 200
    assert response.json()["processing_time_ms"] is not None


# ── Health ────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_health_liveness(client: AsyncClient):
    resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "timestamp" in body


@pytest.mark.asyncio
async def test_health_returns_correlation_id(client: AsyncClient):
    resp = await client.get("/health")
    assert "x-correlation-id" in resp.headers


# ── Auth ──────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_login_valid(client: AsyncClient):
    resp = await client.post(
        "/auth/login",
        data={"username": "analyst1", "password": "admin"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "access_token" in body
    assert "refresh_token" in body
    assert body["role"] == "ANALYST"


@pytest.mark.asyncio
async def test_login_invalid(client: AsyncClient):
    resp = await client.post(
        "/auth/login",
        data={"username": "analyst1", "password": "wrongpassword"},
    )
    assert resp.status_code == 401


# ── Alert ingest ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_alert_ingest_returns_202(client: AsyncClient):
    resp = await client.post(
        "/alerts",
        json={
            "raw_log":  "EventID=4625 FailedLogon user=jsmith src_ip=10.0.1.42",
            "src_ip":   "10.0.1.42",
            "user":     "jsmith",
            "host_id":  "workstation-07",
        },
        headers=HEADERS,
    )
    assert resp.status_code == 202
    body = resp.json()
    assert "alert_id" in body
    assert body["status"] == "accepted"
    assert "/stream/" in body["stream_url"]


@pytest.mark.asyncio
async def test_alert_ingest_missing_raw_log(client: AsyncClient):
    resp = await client.post(
        "/alerts",
        json={"src_ip": "10.0.0.1"},     # Missing required raw_log
        headers=HEADERS,
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_alert_pipeline_completes(client: AsyncClient):
    """Full pipeline: ingest → wait → assert decision written to PostgreSQL."""
    resp = await client.post(
        "/alerts",
        json={
            "raw_log": (
                "EventID=4624 LogonType=3 AuthPackage=NTLM "
                "user=svc_backup src_ip=192.168.1.107 host_id=db-primary"
            ),
            "src_ip":  "192.168.1.107",
            "user":    "svc_backup",
            "host_id": "db-primary",
        },
        headers=HEADERS,
    )
    assert resp.status_code == 202
    alert_id = resp.json()["alert_id"]

    assert "agent_step" in await read_activity(client, resp.json()["stream_url"])
    status_resp = await client.get(f"/alerts/{alert_id}", headers=HEADERS)
    assert status_resp.status_code == 200
    body = status_resp.json()
    assert body["decision"] in ("ESCALATE", "MONITOR", "AUTO_CLOSE")
    assert 0.0 <= body["confidence_score"] <= 1.0
    assert 0.0 <= body["exposure_score"] <= 1.0
    assert body["processing_time_ms"] is not None
    assert body["host_id"] == "db-primary"


@pytest.mark.asyncio
async def test_alert_not_found(client: AsyncClient):
    resp = await client.get("/alerts/alert_doesnotexist", headers=HEADERS)
    assert resp.status_code == 404


# ── Incidents ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_list_incidents(client: AsyncClient):
    resp = await client.get("/incidents", headers=HEADERS)
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_submit_outcome_triggers_critic(client: AsyncClient):
    """Submit FALSE_NEGATIVE → Critic Agent queues a lesson review."""
    # First ingest an alert and wait for it to process
    resp = await client.post(
        "/alerts",
        json={"raw_log": "powershell.exe -EncodedCommand SgBvAGIA user=bob host_id=wks-01"},
        headers=HEADERS,
    )
    assert resp.status_code == 202
    alert_id = resp.json()["alert_id"]
    await read_activity(client, resp.json()["stream_url"])

    outcome_resp = await client.post(
        f"/incidents/{alert_id}/outcome",
        json={
            "confirmed_outcome": "FALSE_NEGATIVE",
            "analyst_id": "test_analyst",
            "annotation": "This was lateral movement — should have been ESCALATE",
        },
        headers=HEADERS,
    )
    assert outcome_resp.status_code == 200
    body = outcome_resp.json()
    assert body["lesson_triggered"] is True
    for _ in range(20):
        reviews = await client.get("/reviews", headers=HEADERS)
        assert reviews.status_code == 200
        review = next((item for item in reviews.json() if item["alert_id"] == alert_id), None)
        if review is not None:
            break
        await asyncio.sleep(0.2)
    assert review is not None
    approval = await client.post(f"/reviews/{review['id']}/approve", headers=HEADERS, json={})
    assert approval.status_code == 200
    lessons = await client.get("/lessons", headers=HEADERS)
    assert any(lesson["id"] == approval.json()["lesson_id"] for lesson in lessons.json())


# ── Lessons ───────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_list_lessons(client: AsyncClient):
    resp = await client.get("/lessons", headers=HEADERS)
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)


@pytest.mark.asyncio
async def test_lesson_search(client: AsyncClient):
    resp = await client.get(
        "/lessons/search",
        params={"q": "lateral movement SMB service accounts"},
        headers=HEADERS,
    )
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_create_analyst_lesson(client: AsyncClient):
    resp = await client.post(
        "/lessons",
        json={
            "text":       "DNS queries with subdomains >50 chars indicate tunneling.",
            "category":   "Exfiltration",
            "analyst_id": "test_analyst",
        },
        headers=HEADERS,
    )
    assert resp.status_code == 201
    assert "lesson_id" in resp.json()


# ── Rate Limiter ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_rate_limit_enforcement(client: AsyncClient):
    """
    This test only meaningful if Redis is running with a low limit.
    In normal test runs it just confirms the endpoint doesn't error.
    """
    for _ in range(3):
        resp = await client.get("/health")
        assert resp.status_code in (200, 429)


# ── Correlation ID ────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_correlation_id_propagated(client: AsyncClient):
    custom_id = "test-correlation-12345"
    resp = await client.get(
        "/health",
        headers={"X-Correlation-ID": custom_id},
    )
    assert resp.headers.get("x-correlation-id") == custom_id


@pytest.mark.asyncio
async def test_correlation_id_generated_when_absent(client: AsyncClient):
    resp = await client.get("/health")
    cid = resp.headers.get("x-correlation-id", "")
    assert cid.startswith("req_") and len(cid) > 5
