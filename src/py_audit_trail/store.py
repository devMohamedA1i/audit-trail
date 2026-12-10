"""SQLite audit event store and redaction helpers."""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT,
    request_id TEXT,
    ip_address TEXT,
    status_code INTEGER,
    duration_ms REAL,
    diff TEXT NOT NULL DEFAULT '{}',
    metadata TEXT NOT NULL DEFAULT '{}'
)
"""
SENSITIVE = {"password", "secret", "token", "api_key", "authorization", "card_number"}


def redact(obj):
    if isinstance(obj, dict):
        result = {}
        for key, value in obj.items():
            if key.lower() in SENSITIVE:
                if isinstance(value, dict) and set(value) == {"before", "after"}:
                    result[key] = {
                        side: ("[REDACTED]" if side_value is not None else None)
                        for side, side_value in value.items()
                    }
                else:
                    result[key] = "[REDACTED]"
            else:
                result[key] = redact(value)
        return result
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return copy.deepcopy(obj)


def make_diff(before, after):
    original_before = before or {}
    original_after = after or {}
    redacted_before = redact(original_before)
    redacted_after = redact(original_after)
    keys = sorted(set(original_before) | set(original_after))
    return {
        k: {"before": redacted_before.get(k), "after": redacted_after.get(k)}
        for k in keys
        if original_before.get(k) != original_after.get(k)
    }


class AuditStore:
    def __init__(self, path=":memory:"):
        self.path = str(path)
        self._lock = threading.Lock()
        self._memory = None
        if self.path == ":memory:":
            self._memory = sqlite3.connect(self.path, check_same_thread=False)
            self._memory.row_factory = sqlite3.Row
        conn = self._conn()
        conn.execute(SCHEMA)
        conn.commit()
        if self._memory is None:
            conn.close()

    def _conn(self):
        if self._memory is not None:
            return self._memory
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def record(
        self,
        actor,
        action,
        resource=None,
        request_id=None,
        ip_address=None,
        status_code=None,
        duration_ms=None,
        diff=None,
        metadata=None,
    ):
        now = time.time()
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO audit_events("
                "created_at,actor,action,resource,request_id,ip_address,"
                "status_code,duration_ms,diff,metadata"
                ") "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    now,
                    actor,
                    action,
                    resource,
                    request_id,
                    ip_address,
                    status_code,
                    duration_ms,
                    json.dumps(redact(diff or {})),
                    json.dumps(redact(metadata or {})),
                ),
            )
            return cur.lastrowid

    def query(self, actor=None, action=None, resource=None, limit=50):
        clauses = []
        params = []
        if actor:
            clauses.append("actor=?")
            params.append(actor)
        if action:
            clauses.append("action=?")
            params.append(action)
        if resource:
            clauses.append("resource=?")
            params.append(resource)
        sql = "SELECT * FROM audit_events"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        events = []
        for row in rows:
            item = dict(row)
            item["diff"] = json.loads(item["diff"])
            item["metadata"] = json.loads(item["metadata"])
            events.append(item)
        return events
