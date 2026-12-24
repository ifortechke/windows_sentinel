"""SQLite persistence for current snapshots and event history."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS file_events(id INTEGER PRIMARY KEY, event_time TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, size INTEGER, sha256 TEXT, hash_status TEXT, changed INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_file_events_time ON file_events(event_time);
CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, size INTEGER, mtime REAL, sha256 TEXT, first_seen TEXT, last_seen TEXT, signature TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, time TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, process TEXT, pid INTEGER, path TEXT, rule TEXT, evidence TEXT, score INTEGER, recommendation TEXT, status TEXT DEFAULT 'New', notes TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(time);
CREATE TABLE IF NOT EXISTS resource_samples(id INTEGER PRIMARY KEY, time TEXT NOT NULL, cpu REAL, ram_percent REAL, ram_used_mb REAL, process_json TEXT);
CREATE TABLE IF NOT EXISTS open_files(path TEXT NOT NULL, pid INTEGER NOT NULL, process TEXT, exe TEXT, first_seen TEXT, last_seen TEXT, size INTEGER, sha256 TEXT, status TEXT, PRIMARY KEY(path,pid));
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(SCHEMA)

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def add_file_event(self, event: dict[str, Any]) -> None:
        with self.connect() as db:
            old = db.execute("SELECT sha256 FROM files WHERE path=?", (event["path"],)).fetchone()
            changed = bool(old and old["sha256"] and event.get("sha256") and old["sha256"] != event["sha256"])
            db.execute("INSERT INTO file_events(event_time,kind,path,size,sha256,hash_status,changed) VALUES(?,?,?,?,?,?,?)", (event["time"], event["kind"], event["path"], event.get("size"), event.get("sha256"), event.get("hash_status"), int(changed)))
            if event.get("kind") != "deleted":
                db.execute("INSERT INTO files(path,size,mtime,sha256,first_seen,last_seen) VALUES(?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET size=excluded.size,mtime=excluded.mtime,sha256=COALESCE(excluded.sha256,files.sha256),last_seen=excluded.last_seen", (event["path"], event.get("size"), event.get("mtime"), event.get("sha256"), event["time"], event["time"]))

    def add_alert(self, alert: dict[str, Any]) -> int:
        with self.connect() as db:
            cur = db.execute("INSERT INTO alerts(time,severity,title,process,pid,path,rule,evidence,score,recommendation) VALUES(?,?,?,?,?,?,?,?,?,?)", tuple(alert.get(k) for k in ("time", "severity", "title", "process", "pid", "path", "rule", "evidence", "score", "recommendation")))
            return int(cur.lastrowid)

    def rows(self, table: str, limit: int = 500) -> list[dict[str, Any]]:
        if table not in {"file_events", "files", "alerts", "resource_samples", "open_files"}:
            raise ValueError("Unsupported table")
        with self.connect() as db:
            return [dict(r) for r in db.execute(f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT ?", (limit,))]

    def export(self, table: str) -> list[dict[str, Any]]:
        if table not in {"files", "file_events"}:
            raise ValueError("Unsupported export")
        return self.rows(table, 100000)

