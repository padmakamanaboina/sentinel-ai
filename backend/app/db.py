"""SQLite storage. Four tables: events, incidents, incident_events, collector_state."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    record_number INTEGER PRIMARY KEY,
    event_id      INTEGER NOT NULL,
    time_created  TEXT    NOT NULL,          -- ISO 8601 UTC
    user          TEXT,
    source_ip     TEXT,
    logon_type    INTEGER,
    workstation   TEXT,
    host          TEXT,
    raw_json      TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(time_created);
CREATE INDEX IF NOT EXISTS idx_events_ip   ON events(source_ip);

CREATE TABLE IF NOT EXISTS incidents (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    rule               TEXT NOT NULL,
    subject            TEXT NOT NULL,
    threat_type        TEXT NOT NULL,
    severity           TEXT NOT NULL,
    confidence         REAL NOT NULL,
    mitre              TEXT,
    event_id           INTEGER,               -- primary Windows event id (UI column)
    source             TEXT,                  -- source IP or host (UI column)
    user               TEXT,
    source_ip          TEXT,
    event_count        INTEGER NOT NULL,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'open',
    explanation        TEXT,
    recommended_action TEXT,
    analysis_source    TEXT NOT NULL DEFAULT 'rules',   -- rules | llm
    evidence_json      TEXT,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_subject ON incidents(rule, subject);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id   INTEGER NOT NULL REFERENCES incidents(id),
    record_number INTEGER NOT NULL REFERENCES events(record_number),
    PRIMARY KEY (incident_id, record_number)
);

CREATE TABLE IF NOT EXISTS collector_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect(path: str = "sentinel.db") -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row           # rows behave like dicts
    conn.execute("PRAGMA journal_mode=WAL")  # collector + API can share the file
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    return conn


def get_state(conn, key: str, default: str | None = None) -> str | None:
    row = conn.execute("SELECT value FROM collector_state WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_state(conn, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO collector_state(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
    conn.commit()
