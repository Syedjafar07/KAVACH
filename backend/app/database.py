"""SQLite storage: requests, analysed windows (events), incidents, actions, blocks."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL,
    method TEXT, path TEXT, status INTEGER, bytes INTEGER, ua TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS idx_requests_ip ON requests(ip, ts);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_score REAL NOT NULL,
    score_breakdown TEXT,
    alert_count INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DETECTED',
    blocked_requests INTEGER NOT NULL DEFAULT 0,
    data_source TEXT,
    auto INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ip TEXT NOT NULL,
    endpoint TEXT,
    request_rate REAL, failed_logins INTEGER, session_duration REAL,
    unique_endpoints INTEGER, bytes_transferred REAL, login_attempts INTEGER,
    hour_of_day INTEGER,
    request_count INTEGER, blocked_requests INTEGER,
    lab_label TEXT, is_attack INTEGER,
    scenario TEXT, data_source TEXT,
    flagged INTEGER NOT NULL DEFAULT 0,
    alert_type TEXT, caught_by TEXT,
    ml_score REAL, ml_flag INTEGER,
    rule_hits TEXT, reasons TEXT,
    detected_at TEXT,
    incident_id INTEGER REFERENCES incidents(id)
);
CREATE INDEX IF NOT EXISTS idx_events_incident ON events(incident_id);
CREATE INDEX IF NOT EXISTS idx_events_scenario ON events(scenario);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    ts TEXT NOT NULL,
    phase TEXT NOT NULL,            -- INVESTIGATE, CONTAIN, ERADICATE, RECOVER, CLOSE, NOTE
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    effect TEXT NOT NULL DEFAULT 'recorded'   -- live, analysis or recorded
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents(id),
    blocked_at TEXT NOT NULL,
    released_at TEXT,
    enforced INTEGER NOT NULL DEFAULT 0
);
"""

JSON_COLUMNS = ("rule_hits", "reasons", "score_breakdown")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat() + "Z"


def now_iso() -> str:
    return to_iso(utcnow())


def from_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.rstrip("Z"))


@contextmanager
def get_conn():
    config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("PRAGMA journal_mode = WAL")
    except sqlite3.DatabaseError:
        pass
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)


def reset_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            "DROP TABLE IF EXISTS blocked_ips; DROP TABLE IF EXISTS actions;"
            "DROP TABLE IF EXISTS events; DROP TABLE IF EXISTS incidents;"
            "DROP TABLE IF EXISTS requests;"
        )
        conn.executescript(SCHEMA)


def row_to_dict(row) -> dict:
    d = dict(row)
    for col in JSON_COLUMNS:
        if col in d and isinstance(d[col], str):
            try:
                d[col] = json.loads(d[col])
            except ValueError:
                pass
    return d


def rows_to_dicts(rows) -> list:
    return [row_to_dict(r) for r in rows]
