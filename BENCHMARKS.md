# ASOC benchmark results

Measured December 31, 2026 on a Windows host running Docker Desktop and the local Compose stack. ASOC used heuristic classification, lexical embeddings, and the local Critic. Each sequential probe had one untimed warmup. The worker lifecycle had 15 timed samples. Other probes had 30.

| Operation | Median | p95 |
| --- | ---: | ---: |
| API liveness | 5.25 ms | 6.60 ms |
| API readiness across data dependencies | 71.24 ms | 75.51 ms |
| API incident listing | 30.84 ms | 48.37 ms |
| ChromaDB heartbeat | 3.98 ms | 5.70 ms |
| ChromaDB lesson search via API | 30.91 ms | 61.20 ms |
| ClickHouse recent event count | 8.39 ms | 11.61 ms |
| Dashboard HTML from Nginx | 1.91 ms | 3.10 ms |
| Grafana health | 3.19 ms | 4.77 ms |
| Kafka metadata | 3.77 ms | 4.80 ms |
| PostgreSQL incident query | 8.71 ms | 15.93 ms |
| Prometheus query | 3.40 ms | 7.56 ms |
| Redis ping | 1.13 ms | 1.58 ms |
| Worker through completed SSE and persisted incident read | 1,083.63 ms | 1,132.24 ms |
| ZooKeeper TCP connection | 0.76 ms | 15.63 ms |

The sequential worker probe sends a synthetic heartbeat and measures the full API-to-worker path, including Kafka acknowledgement, Redis activity, and reading the persisted decision. It takes the low-confidence escalation path. Component probes measure the operation shown, such as an HTTP health read or a TCP connection.

## Forensic path and local processing

A second run measured the same services with 15 samples per probe and eight samples per worker path. The forensic fixture traversed Triage, Forensics, Blast Radius, and Decision before the incident read. [Raw results](benchmarks/local-compose.json)

| Operation | Median | p95 |
| --- | ---: | ---: |
| Low-confidence worker path | 1,140.14 ms | 1,230.35 ms |
| Full forensic worker path | 1,304.42 ms | 1,908.54 ms |
| Blast radius on example topology | 0.038 ms | 0.150 ms |
| CEF normalization | 0.019 ms | 0.037 ms |
| Syslog normalization | 0.010 ms | 0.018 ms |
| Windows event normalization | 0.004 ms | 0.013 ms |
| Heuristic classification | 0.009 ms | 0.020 ms |
| Lexical embedding | 0.922 ms | 1.309 ms |
| PSI drift calculation | 0.797 ms | 1.190 ms |

## Mixed load

A 15-second run at five iterations per second completed all 75 iterations. It accepted 45 alerts, checked 11 completed streams, and recorded zero HTTP failures, dropped iterations, or failed checks. Alert submission p95 was 42.19 ms and sampled pipeline p95 was 1.25 seconds.

## Reproduce

Run `docker compose up -d --build --wait` and install host dependencies with `poetry install --with dev`. Set `CLICKHOUSE_USER=asoc` and `CLICKHOUSE_PASSWORD=asoc_dev_password` in the host environment for the default Compose stack. Use `ASOC_BENCHMARK_PASSWORD` for an alternate development admin password.

```sh
poetry run python -m scripts.benchmark_stack --samples 30 --pipeline-samples 15
k6 run -e TARGET_RPS=5 -e DURATION=15s tests/load/load_test.js
```

These timings describe the local test configuration. The 10,000-alert-per-second target, sustained soak behavior, model accuracy, and production infrastructure performance remain unmeasured.

The final Python verification run passed 84 unit and integration tests and reached 71.07% statement coverage against the repository's 70% gate. The PostgreSQL migrations reached revision `0003_failed_alerts` on a fresh database.
