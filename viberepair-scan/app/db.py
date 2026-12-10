"""SQLite persistence for scans, authorization records, findings, and the
request audit log.

The request log is a first-class table: every HTTP request the tool makes is
recorded so the operator has an audit trail to show a site owner on request.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import DB_PATH

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url      TEXT NOT NULL,
    scope_host      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',   -- pending|running|done|error|refused
    config_json     TEXT NOT NULL,
    categories_json TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    finished_at     TEXT,
    error           TEXT
);

CREATE TABLE IF NOT EXISTS authorizations (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id            INTEGER NOT NULL REFERENCES scans(id),
    target_url         TEXT NOT NULL,
    scope_host         TEXT NOT NULL,
    confirmed          INTEGER NOT NULL,          -- 0/1 explicit attestation
    attestation_text   TEXT NOT NULL,
    operator_label     TEXT,                      -- free-text operator reference
    accept_destructive INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id),
    check_id      TEXT NOT NULL,
    category      TEXT NOT NULL,
    severity      TEXT NOT NULL,                  -- critical|high|medium|low|info
    title         TEXT NOT NULL,
    location      TEXT,
    evidence      TEXT,                           -- masked / sanitized
    impact        TEXT,
    fix           TEXT,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS request_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      INTEGER REFERENCES scans(id),
    check_id     TEXT,
    method       TEXT NOT NULL,
    url          TEXT NOT NULL,
    status_code  INTEGER,
    in_scope     INTEGER NOT NULL DEFAULT 1,
    bytes        INTEGER,
    note         TEXT,
    created_at   TEXT NOT NULL
);
"""

_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    path = Path(db_path) if db_path else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    with connect(db_path) as conn:
        conn.executescript(_SCHEMA)


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
def create_scan(target_url: str, scope_host: str, config: dict, categories: list[str],
                db_path: Path | None = None) -> int:
    with _lock, connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO scans (target_url, scope_host, status, config_json, "
            "categories_json, created_at) VALUES (?, ?, 'pending', ?, ?, ?)",
            (target_url, scope_host, json.dumps(config), json.dumps(categories), _now()),
        )
        return int(cur.lastrowid)


def set_scan_status(scan_id: int, status: str, error: str | None = None,
                    db_path: Path | None = None) -> None:
    finished = _now() if status in ("done", "error", "refused") else None
    with _lock, connect(db_path) as conn:
        conn.execute(
            "UPDATE scans SET status=?, error=?, finished_at=COALESCE(?, finished_at) "
            "WHERE id=?",
            (status, error, finished, scan_id),
        )


def get_scan(scan_id: int, db_path: Path | None = None) -> dict | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None


def list_scans(limit: int = 50, db_path: Path | None = None) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# --------------------------------------------------------------------------- #
# Authorization
# --------------------------------------------------------------------------- #
def record_authorization(scan_id: int, target_url: str, scope_host: str,
                         confirmed: bool, attestation_text: str,
                         operator_label: str | None, accept_destructive: bool,
                         db_path: Path | None = None) -> int:
    with _lock, connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO authorizations (scan_id, target_url, scope_host, confirmed, "
            "attestation_text, operator_label, accept_destructive, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, target_url, scope_host, int(confirmed), attestation_text,
             operator_label, int(accept_destructive), _now()),
        )
        return int(cur.lastrowid)


def get_authorization(scan_id: int, db_path: Path | None = None) -> dict | None:
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM authorizations WHERE scan_id=? ORDER BY id DESC LIMIT 1",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else None


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
def add_finding(scan_id: int, finding: dict, db_path: Path | None = None) -> int:
    with _lock, connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO findings (scan_id, check_id, category, severity, title, "
            "location, evidence, impact, fix, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, finding["check_id"], finding["category"], finding["severity"],
             finding["title"], finding.get("location"), finding.get("evidence"),
             finding.get("impact"), finding.get("fix"), _now()),
        )
        return int(cur.lastrowid)


def get_findings(scan_id: int, db_path: Path | None = None) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        return [dict(r) for r in rows]


# --------------------------------------------------------------------------- #
# Request audit log
# --------------------------------------------------------------------------- #
def log_request(scan_id: int | None, method: str, url: str, status_code: int | None,
                in_scope: bool, nbytes: int | None, check_id: str | None,
                note: str | None, db_path: Path | None = None) -> None:
    with _lock, connect(db_path) as conn:
        conn.execute(
            "INSERT INTO request_log (scan_id, check_id, method, url, status_code, "
            "in_scope, bytes, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, check_id, method, url, status_code, int(in_scope), nbytes,
             note, _now()),
        )


def get_request_log(scan_id: int, db_path: Path | None = None) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM request_log WHERE scan_id=? ORDER BY id ASC", (scan_id,)
        ).fetchall()
        return [dict(r) for r in rows]
