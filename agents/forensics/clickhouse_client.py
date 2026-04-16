"""
ClickHouse Client for Forensic Event Correlation
=================================================
Uses clickhouse-driver for high-speed OLAP queries over the events table.
The MergeTree table ordered by (host_id, timestamp) enables sub-500ms
correlation over 10B+ rows.
"""
import logging
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from clickhouse_driver import Client

from config.settings import cfg

logger = logging.getLogger(__name__)


def get_client(database: str | None = None) -> Client:
    return Client(
        host=cfg.clickhouse_host,
        port=cfg.clickhouse_port,
        database=database or cfg.clickhouse_db,
        user=cfg.clickhouse_user,
        password=cfg.clickhouse_password.get_secret_value() if cfg.clickhouse_password else "",
        connect_timeout=3,
        send_receive_timeout=10,
    )


def init_schema():
    schema = Path(__file__).resolve().parents[2] / "data/clickhouse/migrations/001_init.sql"
    statements = schema.read_text(encoding="utf-8").replace("asoc.", f"{cfg.clickhouse_db}.")
    statements = statements.replace("CREATE DATABASE IF NOT EXISTS asoc;", f"CREATE DATABASE IF NOT EXISTS {cfg.clickhouse_db};")
    with get_client(database="default") as client:
        for statement in statements.split(";"):
            if statement.strip():
                client.execute(statement)
    logger.info("ClickHouse schema initialized")

CORRELATION_QUERY = """
SELECT
    event_id,
    toString(timestamp)   AS timestamp,
    host_id,
    toString(src_ip)      AS src_ip,
    toString(dst_ip)      AS dst_ip,
    dst_host,
    user_account,
    toStringCutToZero(process_hash) AS process_hash,
    mitre_id,
    raw_log
FROM events
WHERE
    timestamp >= %(since)s
    AND (
        (%(src_ip)s != '' AND events.src_ip = toIPv4OrNull(%(src_ip)s))
        OR (%(user)s != '' AND events.user_account = %(user)s)
        OR (%(process_hash)s != '' AND lower(toStringCutToZero(events.process_hash)) = %(process_hash)s)
    )
ORDER BY timestamp ASC
LIMIT 10000
"""


def query_correlated_events(
    src_ip:         Optional[str],
    user:           Optional[str],
    process_hash:   Optional[str],
    lookback_hours: int = 72,
) -> List[Dict[str, Any]]:
    """
    Fetch all events correlated with the alert within the lookback window.
    Returns a list of dicts matching the events table schema.
    """
    if not any((src_ip, user, process_hash)):
        return []

    since = (
        datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    ).strftime("%Y-%m-%d %H:%M:%S")

    params = {
        "since":        since,
        "src_ip":       src_ip or "",
        "user":         user or "",
        "process_hash": (process_hash or "").lower(),
    }

    client = None
    try:
        client = get_client()
        rows, columns = client.execute(
            CORRELATION_QUERY, params, with_column_types=True
        )
        col_names = [col[0] for col in columns]
        return [dict(zip(col_names, row)) for row in rows]
    finally:
        if client:
            client.disconnect()


def insert_events(events: List[Dict[str, Any]]) -> int:
    """Bulk insert normalized events into ClickHouse."""
    if not events:
        return 0
    client = None
    try:
        client = get_client()
        client.execute(
            "INSERT INTO events (event_id, timestamp, host_id, src_ip, dst_ip, dst_host, "
            "user_account, process_hash, mitre_id, raw_log) VALUES",
            [{"event_id": uuid4(), **event} for event in events],
        )
        return len(events)
    finally:
        if client:
            client.disconnect()
