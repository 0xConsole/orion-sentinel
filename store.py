"""
SQLite-backed state store for the Sentinel agent. Stores monitored protocols,
alerts, and agent loop telemetry. Uses stdlib sqlite3 so there are zero paid
dependencies and it works in Vercel's serverless /tmp scratch space.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any

DEFAULT_DB_PATH = os.environ.get("SENTINEL_DB_PATH", "/tmp/sentinel.db")


def _connect(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or DEFAULT_DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | None = None) -> None:
    conn = _connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS protocols (
            address TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            added_at REAL NOT NULL,
            last_checked REAL,
            status TEXT DEFAULT 'active'
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detector TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            details_json TEXT,
            block INTEGER,
            tx_hash TEXT,
            created_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at REAL NOT NULL,
            finished_at REAL,
            blocks_scanned INTEGER,
            alerts_found INTEGER,
            status TEXT
        );
        CREATE TABLE IF NOT EXISTS block_baselines (
            block_number INTEGER PRIMARY KEY,
            gas_used INTEGER,
            tx_count INTEGER,
            transfer_count INTEGER,
            recorded_at REAL
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_block ON alerts(block);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
        """
    )
    conn.commit()
    conn.close()


def add_protocol(address: str, name: str, db_path: str | None = None) -> dict[str, Any]:
    conn = _connect(db_path)
    conn.execute(
        "INSERT OR REPLACE INTO protocols (address, name, added_at, status) VALUES (?,?,?, 'active')",
        (address.lower(), name, time.time()),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM protocols WHERE address=?", (address.lower(),)).fetchone()
    conn.close()
    return dict(row) if row else {}


def list_protocols(db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    rows = conn.execute("SELECT * FROM protocols ORDER BY added_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def remove_protocol(address: str, db_path: str | None = None) -> bool:
    conn = _connect(db_path)
    cur = conn.execute("DELETE FROM protocols WHERE address=?", (address.lower(),))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def store_alert(alert: dict[str, Any], db_path: str | None = None) -> int:
    conn = _connect(db_path)
    cur = conn.execute(
        "INSERT INTO alerts (detector, severity, title, details_json, block, tx_hash, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            alert.get("detector", "unknown"),
            alert.get("severity", "info"),
            alert.get("title", ""),
            json.dumps(alert.get("details", {})),
            alert.get("block", 0),
            alert.get("tx_hash", ""),
            time.time(),
        ),
    )
    conn.commit()
    aid = cur.lastrowid
    conn.close()
    return aid or 0


def list_alerts(limit: int = 50, severity: str | None = None, db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    if severity:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE severity=? ORDER BY created_at DESC LIMIT ?",
            (severity, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["details"] = json.loads(d.pop("details_json", "{}"))
        except Exception:
            d["details"] = {}
        out.append(d)
    return out


def record_block_baseline(block_number: int, gas_used: int, tx_count: int, transfer_count: int, db_path: str | None = None) -> None:
    conn = _connect(db_path)
    conn.execute(
        "INSERT OR REPLACE INTO block_baselines (block_number, gas_used, tx_count, transfer_count, recorded_at) "
        "VALUES (?,?,?,?,?)",
        (block_number, gas_used, tx_count, transfer_count, time.time()),
    )
    conn.commit()
    conn.close()


def get_baselines(limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    rows = conn.execute(
        "SELECT * FROM block_baselines ORDER BY block_number DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def start_agent_run(db_path: str | None = None) -> int:
    conn = _connect(db_path)
    cur = conn.execute(
        "INSERT INTO agent_runs (started_at, status) VALUES (?, 'running')", (time.time(),)
    )
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid or 0


def finish_agent_run(run_id: int, blocks_scanned: int, alerts_found: int, status: str = "ok", db_path: str | None = None) -> None:
    conn = _connect(db_path)
    conn.execute(
        "UPDATE agent_runs SET finished_at=?, blocks_scanned=?, alerts_found=?, status=? WHERE id=?",
        (time.time(), blocks_scanned, alerts_found, status, run_id),
    )
    conn.commit()
    conn.close()


def list_runs(limit: int = 20, db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    rows = conn.execute("SELECT * FROM agent_runs ORDER BY started_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats(db_path: str | None = None) -> dict[str, Any]:
    conn = _connect(db_path)
    protocol_count = conn.execute("SELECT COUNT(*) FROM protocols").fetchone()[0]
    alert_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    run_count = conn.execute("SELECT COUNT(*) FROM agent_runs").fetchone()[0]
    critical_count = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='critical'").fetchone()[0]
    warning_count = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='warning'").fetchone()[0]
    last_run = conn.execute("SELECT * FROM agent_runs ORDER BY started_at DESC LIMIT 1").fetchone()
    conn.close()
    return {
        "protocols_monitored": protocol_count,
        "total_alerts": alert_count,
        "critical_alerts": critical_count,
        "warning_alerts": warning_count,
        "agent_runs": run_count,
        "last_run": dict(last_run) if last_run else None,
    }
