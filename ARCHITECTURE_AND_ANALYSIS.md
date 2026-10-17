# ASOC architecture

## Alert lifecycle

1. `POST /alerts` validates the input and waits for Kafka delivery. Direct producers can submit JSON objects to `security.raw_logs` using the field `log`.
2. The worker normalizes CEF, syslog, Windows, or raw text. It indexes the event in ClickHouse and invokes the LangGraph pipeline.
3. Triage assigns a category and confidence, looks up matching lessons in ChromaDB, and combines classifier severity with severity from the input format. The risk gate routes low-confidence cases to human escalation.
4. For high-confidence cases, Forensics builds an observed event graph from recent ClickHouse matches. Blast Radius follows reachable edges in the Redis topology and applies the configured weighting for sensitive assets.
5. Decision persists the incident in PostgreSQL. The worker publishes agent updates and completion to a Redis stream, then commits the Kafka batch. A retry uses the same incident identifier. Exhausted retries move to Kafka’s dead-letter topic and record the original replayable payload in PostgreSQL.
6. The dashboard reads incidents and streams agent status through the Nginx API proxy. Analyst feedback on false positives or false negatives queues a Critic lesson. An authorized reviewer can publish that lesson to ChromaDB and PostgreSQL.

There is no live endpoint remediation in the pipeline. The three decisions determine which cases an analyst needs to review and how the incident appears in the application.

## Stores and runtime boundaries

| Component | Role |
| --- | --- |
| Kafka and ZooKeeper | Holds input logs, coordinates the broker and consumer group, and retains dead-letter messages |
| PostgreSQL | Persists incidents, outcomes, lessons, reviews, refresh tokens, audit records, and replay payloads |
| ClickHouse | Indexes forensic logs and serves recent evidence queries |
| Redis | Holds topology, rate-limit counters, and bounded per-alert activity streams |
| ChromaDB | Holds vectors and lesson documents for similarity search |
| Prometheus and Grafana | Scrape and display API, worker, and ClickHouse metrics |
| Dashboard | Provides live incident browsing, alert submission, status events, outcome entry, and lesson search |

A Redis event stream retains the latest 100 entries and expires one hour after its last update. Incident decisions remain available from PostgreSQL after the stream expires.

## Operating modes

Compose binds published ports to the loopback interface and defaults to local template lessons, lexical vectors, and heuristic triage. A transformer embedding model uses a separate collection from lexical vectors. External Critic providers and fine-tuned SecBERT checkpoints need their own dependencies, model files, or credentials. The Kubernetes manifest is a deployment template. Set real image references, data-service endpoints, secrets, and network rules for the target cluster.

The drift monitor compares a recent seven-day confidence distribution with the preceding reference window. It requires 50 recent and 100 reference observations before publishing PSI. A configured gateway can receive PSI. A configured external pipeline can receive a fine-tuning notification when the drift threshold is exceeded.

A fresh database can be provisioned with `poetry run alembic upgrade head` against
its `DATABASE_URL`. Revision `0003_failed_alerts` adds the dead-letter replay table,
aligns timestamp defaults, and adds lesson activity for databases created by the
earlier Alembic revisions. For older development databases initialized through
SQLAlchemy rather than Alembic, inspect the current schema and migration revision
before applying migrations.

The benchmark results describe one local machine and synthetic input. Provider-specific model quality, production threat-detection rates, long-running load, and Kubernetes behavior require separate validation.
