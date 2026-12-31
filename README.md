# ASOC

ASOC is a Security Operations Center workbench. It ingests logs through FastAPI or Kafka, classifies each alert, correlates forensic evidence in ClickHouse, computes exposure against the network topology, and stores the decision in PostgreSQL. Analysts can review incident activity, submit outcomes, and approve lessons for future triage.

## Run locally

Install Docker Desktop or Docker Engine with Compose v2. In the repository root, run:

```sh
docker compose up -d --build --wait
docker compose exec asoc-api python -m scripts.seed_topology
```

The default Compose profile uses a heuristic classifier, local lexical embeddings, and a template-based Critic. It runs without a model download or external credentials after the images are built. Sign in to the dashboard as `admin` with password `admin` on the loopback-only development stack.

| Service | URL |
| --- | --- |
| Dashboard | http://localhost:3000 |
| API documentation | http://localhost:8080/docs |
| API readiness | http://localhost:8080/health/ready |
| Grafana | http://localhost:3001 |
| Prometheus | http://localhost:9090 |
| Chroma heartbeat | http://localhost:8000/api/v1/heartbeat |

## Verify

```sh
poetry install --with dev
poetry run pytest tests/unit -o addopts="" -q
```

Run the integration suite with `ASOC_TEST_BASE_URL=http://127.0.0.1:8080` in the environment and the development Compose stack running.

```sh
poetry run pytest tests/integration -o addopts="" -q
```

To measure coverage across the API and worker code in the Python test process, unset
`ASOC_TEST_BASE_URL`, set `ASOC_DEV_MODE=true`, `LLM_PROVIDER=local`, and
`EMBEDDING_MODEL=local-hashing`, and use the host-side database credentials from
`env.example`. Keep the development stack running for the data dependencies.

```sh
poetry run pytest tests/unit tests/integration -o addopts="" --cov=. --cov-report=term --cov-fail-under=70 -q
```

Check that the running API and its data dependencies are ready with `make ready`.
Build the dashboard from its locked npm dependencies with `make dashboard-build`.

See [the benchmark report](BENCHMARKS.md) for reproducing the local benchmark and load tests, and [the architecture guide](ARCHITECTURE_AND_ANALYSIS.md) for configuration and operational limits.
