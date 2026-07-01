"""SQLite storage. Schema is multi-tenant-shaped (org -> team -> agents/servers).

ponytail: SQLite over Postgres — real database, zero setup, runs the whole demo
locally. Swap the connection layer for Postgres when a second concurrent
writer actually exists.
"""

import json
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.environ.get("FLEETWATCH_DB", "fleetwatch.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES orgs(id),
    name TEXT NOT NULL,
    UNIQUE (org_id, name)
);
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY,
    team_id INTEGER NOT NULL REFERENCES teams(id),
    name TEXT NOT NULL UNIQUE,
    url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | revoked
    approved_at TEXT,
    last_verified TEXT
);
CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id),
    captured_at TEXT NOT NULL,
    tools_json TEXT NOT NULL           -- tool schemas as approved
);
CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY,
    team_id INTEGER NOT NULL REFERENCES teams(id),
    name TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_tools (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    server_name TEXT NOT NULL,
    tool_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS drift_events (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers(id),
    detected_at TEXT NOT NULL,
    diff_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'   -- open | acknowledged
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    score REAL NOT NULL,                  -- 0.0 benign .. 1.0 malicious
    verdict TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}'
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    # Every install has exactly one org for now; the schema supports more.
    conn.execute("INSERT OR IGNORE INTO orgs (id, name) VALUES (1, 'default')")
    conn.commit()
    return conn


def get_team(conn: sqlite3.Connection, name: str, org_id: int = 1) -> int:
    conn.execute("INSERT OR IGNORE INTO teams (org_id, name) VALUES (?, ?)", (org_id, name))
    conn.commit()
    return conn.execute(
        "SELECT id FROM teams WHERE org_id = ? AND name = ?", (org_id, name)
    ).fetchone()["id"]


def audit(conn: sqlite3.Connection, actor: str, action: str, subject: str, detail: dict | None = None):
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, subject, detail_json) VALUES (?, ?, ?, ?, ?)",
        (now(), actor, action, subject, json.dumps(detail or {})),
    )
    conn.commit()
