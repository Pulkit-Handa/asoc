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

from agents.blast_radius.agent import compute_blast_radius
from agents.forensics.clickhouse_client import get_client
from agents.shared.embedding import LocalHashingEmbedding
from agents.triage.models import SecBERTClassifier
from config.settings import cfg
from data.normalizers.cef_normalizer import normalize_cef
from data.normalizers.syslog_normalizer import normalize_syslog
from data.normalizers.windows_event import normalize_windows_event
from data.postgres.session import get_session
from ml.drift_detection.monitor import compute_psi
from scripts.seed_topology import build_example_topology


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


def pipeline(http, api_url, auth, *, forensic=False):
    """Submit a synthetic alert, wait for Redis SSE completion, and verify its decision."""
    log = "Synthetic SMB network share access fixture" if forensic else "Synthetic service heartbeat received"
    response = http.post(
        f"{api_url}/alerts", headers=auth,
        json={
            "raw_log": log,
            "src_ip": "192.0.2.40", "dst_ip": "192.0.2.41", "host_id": "app-01",
        },
    )
    response.raise_for_status()
    alert = response.json()
    completed = False
    nodes = set()
    with http.stream("GET", f"{api_url}{alert['stream_url']}", headers=auth) as events:
        events.raise_for_status()
        for line in events.iter_lines():
            if line == "event: done":
                completed = True
                break
            if line in ("event: error", "event: timeout"):
                raise RuntimeError(f"Pipeline stream failed for {alert['alert_id']}")
            if line.startswith("data: "):
                node = json.loads(line.removeprefix("data: ")).get("node")
                if node:
                    nodes.add(node)
    if not completed:
        raise RuntimeError(f"No completion event for {alert['alert_id']}")
    if forensic and not {"forensics", "blast_radius_agent", "decision_agent"}.issubset(nodes):
        raise RuntimeError(f"Expected forensic decision path, observed {sorted(nodes)}")
    result = http.get(f"{api_url}/incidents/{alert['alert_id']}", headers=auth)
    result.raise_for_status()
    if result.json()["decision"] not in {"ESCALATE", "MONITOR", "AUTO_CLOSE"}:
        raise RuntimeError("No valid incident decision")


def run(options):
    redis_client = redis.Redis.from_url(cfg.redis_url, socket_timeout=3, socket_connect_timeout=3)
    kafka = AdminClient({"bootstrap.servers": cfg.kafka_bootstrap})
    topology = build_example_topology()
    embeddings = LocalHashingEmbedding()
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
            "worker_forensic_path": lambda: pipeline(http, options.api, auth, forensic=True),
            "zookeeper_tcp_connection": zookeeper_probe,
            "blast_radius_snapshot": lambda: compute_blast_radius("app-01", topology, len(topology)),
            "cef_normalizer": lambda: normalize_cef("CEF:0|Vendor|Sensor|1|10|Alert|5|src=192.0.2.14"),
            "syslog_normalizer": lambda: normalize_syslog("<34>Oct  1 04:05:06 host app: status from 192.0.2.14"),
            "windows_event_normalizer": lambda: normalize_windows_event('{"winlog":{"event_id":4624}}'),
            "heuristic_classifier": lambda: SecBERTClassifier._heuristic_classify("Synthetic SMB activity"),
            "lexical_embedding": lambda: embeddings(["Synthetic SMB activity"]),
            "drift_psi": lambda: compute_psi([0.21, 0.45, 0.78] * 100, [0.22, 0.56, 0.81] * 100),
        }
        for name, probe in probes.items():
            try:
                count = options.pipeline_samples if name.startswith("worker_") else options.samples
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
