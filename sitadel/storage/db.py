"""SQLite schema and connection helpers.

Why SQLite and not a service: the scanner is a single-process CLI. Adding a
server would make the tool harder to install for no benefit, and the standard
library already ships ``sqlite3``. The store is optional — a scan without
``--save`` behaves exactly as before.
"""
from __future__ import annotations

import sqlite3

SCHEMA_VERSION = 1

SCHEMA = """
PRAGMA user_version = 1;

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    target         TEXT    NOT NULL,
    started_at     TEXT    NOT NULL,
    finished_at    TEXT,
    risk_level     INTEGER,
    tool_name      TEXT,
    tool_version   TEXT,
    total_findings INTEGER,
    risk_score     REAL,
    risk_band      TEXT,
    duration_ms    REAL,
    request_count  INTEGER
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    plugin      TEXT,
    title       TEXT    NOT NULL,
    severity    TEXT,
    confidence  TEXT,
    cwe         TEXT,
    owasp       TEXT,
    wstg        TEXT,
    url         TEXT,
    parameter   TEXT,
    evidence    TEXT,
    remediation TEXT,
    occurrences INTEGER DEFAULT 1,
    score       REAL    DEFAULT 0,
    other_urls  TEXT
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_issue ON findings(title, parameter);

CREATE TABLE IF NOT EXISTS scan_urls (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url     TEXT    NOT NULL,
    PRIMARY KEY (scan_id, url)
);
"""


def connect(path):
    """Open a connection with row access by name and FK enforcement on."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path):
    """Create the schema if absent. Safe to call on every run."""
    with connect(path) as conn:
        conn.executescript(SCHEMA)


def schema_version(path):
    """Read the schema version; 0 when the file is not a Sitadel database."""
    try:
        with connect(path) as conn:
            row = conn.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row else 0
    except sqlite3.DatabaseError:
        return 0
