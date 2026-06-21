"""Measure local ASOC dependency probes and completed alert workflows."""

import argparse
import json
import os
import platform
import socket
from datetime import UTC, datetime
from math import ceil
from statistics import median
from time import perf_counter

import httpx
import redis
from confluent_kafka.admin import AdminClient
from sqlalchemy import text

from agents.forensics.clickhouse_client import get_client
from config.settings import cfg
from data.postgres.session import get_session


def measure(operation, samples):
    """Warm the service once, then summarize successful operation timings."""
    operation()
    elapsed = []
    started = perf_counter()
    for _ in range(samples):
        start = perf_counter()
        operation()
        elapsed.append((perf_counter() - start) * 1000)
    return {
        "samples": samples,
        "median_ms": round(median(elapsed), 3),
        "p95_ms": round(sorted(elapsed)[ceil(samples * 0.95) - 1], 3),
        "operations_per_second": round(samples / (perf_counter() - started), 2),
    }


def postgres_query():
    with get_session() as session:
        session.execute(text("SELECT id FROM incidents ORDER BY id DESC LIMIT 10")).all()


def zookeeper_probe():
    with socket.create_connection(("127.0.0.1", 2181), timeout=3):
        pass


def pipeline(http, api_url, auth):
    """Submit a synthetic alert, wait for Redis SSE completion, and verify its decision."""
    response = http.post(
        f"{api_url}/alerts", headers=auth,
        json={
            "raw_log": "Synthetic service heartbeat received",
            "src_ip": "192.0.2.40", "dst_ip": "192.0.2.41", "host_id": "benchmark-host",
        },
    )
    response.raise_for_status()
    alert = response.json()
    completed = False
    with http.stream("GET", f"{api_url}{alert['stream_url']}", headers=auth) as events:
        events.raise_for_status()
        for line in events.iter_lines():
            if line == "event: done":
                completed = True
                break
            if line in ("event: error", "event: timeout"):
                raise RuntimeError(f"Pipeline stream failed for {alert['alert_id']}")
    if not completed:
        raise RuntimeError(f"No completion event for {alert['alert_id']}")
    result = http.get(f"{api_url}/incidents/{alert['alert_id']}", headers=auth)
    result.raise_for_status()
    if result.json()["decision"] not in {"ESCALATE", "MONITOR", "AUTO_CLOSE"}:
        raise RuntimeError("No valid incident decision")


def run(options):
    redis_client = redis.Redis.from_url(cfg.redis_url, socket_timeout=3, socket_connect_timeout=3)
    kafka = AdminClient({"bootstrap.servers": cfg.kafka_bootstrap})
    results = {}
    with httpx.Client(timeout=options.timeout) as http, get_client() as clickhouse, redis_client:
        login = http.post(
            f"{options.api}/auth/login",
            data={"username": options.username, "password": options.password},
        )
        login.raise_for_status()
        auth = {"Authorization": f"Bearer {login.json()['access_token']}"}

        def get(url, **kwargs):
            return http.get(url, **kwargs).raise_for_status()

        probes = {
            "api_liveness": lambda: get(f"{options.api}/health"),
            "api_readiness": lambda: get(f"{options.api}/health/ready"),
            "api_incident_list": lambda: get(f"{options.api}/incidents", headers=auth),
            "chromadb_heartbeat": lambda: get(f"http://{cfg.chromadb_host}:{cfg.chromadb_port}/api/v1/heartbeat"),
            "chromadb_lesson_search": lambda: get(f"{options.api}/lessons/search", headers=auth, params={"q": "service heartbeat"}),
            "clickhouse_event_query": lambda: clickhouse.execute("SELECT count() FROM events WHERE timestamp >= now() - INTERVAL 1 HOUR"),
            "dashboard_html": lambda: get(options.dashboard),
            "grafana_health": lambda: get(f"{options.grafana}/api/health"),
            "kafka_metadata": lambda: kafka.list_topics(timeout=3),
            "postgres_incident_query": postgres_query,
            "prometheus_query": lambda: get(f"{options.prometheus}/api/v1/query", params={"query": "up"}),
            "redis_ping": redis_client.ping,
            "worker_end_to_end": lambda: pipeline(http, options.api, auth),
            "zookeeper_tcp_connection": zookeeper_probe,
        }
        for name, probe in probes.items():
            try:
                count = options.pipeline_samples if name == "worker_end_to_end" else options.samples
                results[name] = measure(probe, count)
            except Exception as exc:
                results[name] = {"error": str(exc)}
    return {
        "recorded_at": datetime.now(UTC).isoformat(),
        "platform": platform.platform(),
        "mode": "sequential, one warmup per operation",
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8080")
    parser.add_argument("--dashboard", default="http://127.0.0.1:3000")
    parser.add_argument("--grafana", default="http://127.0.0.1:3001")
    parser.add_argument("--prometheus", default="http://127.0.0.1:9090")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default=os.getenv("ASOC_BENCHMARK_PASSWORD", "admin"))
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--pipeline-samples", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=45)
    options = parser.parse_args()
    if min(options.samples, options.pipeline_samples, options.timeout) <= 0:
        parser.error("sample counts and timeout must be positive")
    result = run(options)
    print(json.dumps(result, indent=2))
    return int(any("error" in entry for entry in result["results"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
