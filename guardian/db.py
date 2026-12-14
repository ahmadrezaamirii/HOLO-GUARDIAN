"""SQLite-backed memory: events, baselines, decisions, incidents, collector state."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from guardian.platform_utils import harden_path
from guardian.privacy import scrub

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    score REAL NOT NULL,
    summary TEXT NOT NULL,
    data_json TEXT NOT NULL,
    fingerprint TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_fingerprint ON events(fingerprint);

CREATE TABLE IF NOT EXISTS baselines (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_id TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    proposed TEXT,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS auth_failures (
    source_ip TEXT NOT NULL,
    username TEXT,
    count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (source_ip, username)
);

CREATE TABLE IF NOT EXISTS collector_offsets (
    collector TEXT PRIMARY KEY,
    inode INTEGER,
    offset INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    fingerprint TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS reputation (
    sha256 TEXT PRIMARY KEY,
    result_json TEXT NOT NULL,
    checked_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    entity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    score REAL NOT NULL,
    event_count INTEGER NOT NULL,
    title TEXT NOT NULL,
    event_ids_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_entity ON incidents(entity, status);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse(ts: str):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


class Memory:
    def __init__(self, path: str):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            harden_path(p.parent, directory=True)
        except OSError:
            pass
        self._lock = threading.RLock()
        self._batch_depth = 0
        self._batch_failed = False
        self.conn = sqlite3.connect(str(p), check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
        except sqlite3.Error:
            pass
        self.conn.executescript(SCHEMA)
        self._migrate()
        self.conn.commit()
        for suffix in ("", "-wal", "-shm"):  # telemetry holds command lines / auth data
            try:
                harden_path(str(p) + suffix)
            except OSError:
                pass

    # ── transactions ─────────────────────────────────────────────────────
    def _commit(self) -> None:
        if self._batch_depth == 0:
            self.conn.commit()

    @contextmanager
    def batch(self):
        """Group writes atomically; any nested failure rolls back the whole batch."""
        with self._lock:
            outermost = self._batch_depth == 0
            if outermost:
                self._batch_failed = False
            self._batch_depth += 1
            try:
                yield self
            except BaseException:
                self._batch_failed = True
                raise
            finally:
                self._batch_depth -= 1
                if outermost:
                    try:
                        if self._batch_failed:
                            self.conn.rollback()
                        else:
                            self.conn.commit()
                    finally:
                        self._batch_failed = False

    def _migrate(self) -> None:
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(events)").fetchall()}
        if "fingerprint" not in cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN fingerprint TEXT")
        dcols = {r[1] for r in self.conn.execute("PRAGMA table_info(decisions)").fetchall()}
        for col in ("proposed", "resolved_at"):
            if col not in dcols:
                self.conn.execute(f"ALTER TABLE decisions ADD COLUMN {col} TEXT")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_fingerprint ON events(fingerprint)")

    # ── events ───────────────────────────────────────────────────────────
    @staticmethod
    def fingerprint(event) -> str:
        d = event.data or {}
        et = event.event_type
        if et == "auth_log_line":
            value = f"auth|{d.get('path','')}|{d.get('line','').strip()}"
        elif et == "process_observed":
            value = f"proc|{d.get('pid')}|{d.get('create_time')}|{d.get('exe')}"
        elif et == "process_exec":
            # auditd events: identity is the audit record serial (unique per exec) when known
            value = f"exec|{d.get('audit_id') or ''}|{d.get('pid')}|{d.get('exe')}|{' '.join(d.get('cmdline') or [])}|{d.get('raw','')[:120]}"
        elif et == "network_connection":
            # Ephemeral local ports are excluded from the identity of client connections;
            # only listening sockets are identified by their local port.
            if d.get("status") == "LISTEN":
                value = f"net|{d.get('pid')}|LISTEN|{d.get('local_host')}|{d.get('local_port')}"
            else:
                value = f"net|{d.get('pid')}|{d.get('status')}|{d.get('remote_host')}|{d.get('remote_port')}"
        elif et == "file_observed":
            value = f"file|{d.get('path')}|{d.get('size')}|{d.get('mtime_ns')}|{d.get('sha256')}"
        elif et == "security_tool_status":
            value = f"tool|{d.get('tool')}|{d.get('returncode')}|{d.get('status')}|{d.get('stdout_hash')}"
        else:
            value = f"{event.source}|{et}|{json.dumps(d, sort_keys=True, default=str)}"
        return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()

    def has_fingerprint(self, event) -> bool:
        fp = self.fingerprint(event)
        with self._lock:
            return bool(self.conn.execute("SELECT 1 FROM events WHERE fingerprint=? LIMIT 1", (fp,)).fetchone())

    @staticmethod
    def _data_json(event) -> str:
        return json.dumps(scrub(event.data or {}), ensure_ascii=False, default=str)

    def add_event(self, event) -> bool:
        fp = self.fingerprint(event)
        with self._lock:
            if self.conn.execute("SELECT 1 FROM events WHERE fingerprint=? LIMIT 1", (fp,)).fetchone():
                return False
            self.conn.execute(
                "INSERT OR REPLACE INTO events(event_id,timestamp,source,event_type,severity,score,summary,data_json,fingerprint) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (event.event_id, event.timestamp, event.source, event.event_type, event.severity,
                 event.score, event.summary, self._data_json(event), fp))
            self._commit()
            return True

    def update_event(self, event) -> None:
        # The fingerprint is deliberately NOT recomputed: later enrichment of `data`
        # (scan results, ai_error, ...) must not change the event identity.
        with self._lock:
            self.conn.execute("UPDATE events SET severity=?,score=?,summary=?,data_json=? WHERE event_id=?",
                              (event.severity, event.score, event.summary, self._data_json(event), event.event_id))
            self._commit()

    @staticmethod
    def _row(r) -> dict:
        return {"event_id": r[0], "timestamp": r[1], "source": r[2], "event_type": r[3],
                "severity": r[4], "score": r[5], "summary": r[6], "data": json.loads(r[7])}

    _COLS = "event_id,timestamp,source,event_type,severity,score,summary,data_json"

    def recent(self, limit: int = 20) -> list[dict]:
        with self._lock:
            cur = self.conn.execute(f"SELECT {self._COLS} FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))  # noqa: S608  # nosec B608 - constant column list, values are bound parameters
            return [self._row(r) for r in cur.fetchall()]

    def events_since(self, since_iso: str, limit: int = 5000) -> list[dict]:
        """All events newer than `since_iso` (time based, not count based)."""
        with self._lock:
            cur = self.conn.execute(
                f"SELECT {self._COLS} FROM events WHERE timestamp>=? ORDER BY timestamp DESC LIMIT ?",  # noqa: S608  # nosec B608 - constant column list, values are bound parameters
                (since_iso, limit))
            return [self._row(r) for r in cur.fetchall()]

    def get_event(self, event_id: str) -> dict | None:
        with self._lock:
            r = self.conn.execute(f"SELECT {self._COLS} FROM events WHERE event_id=?", (event_id,)).fetchone()  # noqa: S608  # nosec B608 - constant column list, values are bound parameters
            return self._row(r) if r else None

    def prune(self, retention_days: int = 14) -> int:
        """Delete old low-value events/observations so the DB (and dedup memory) stays bounded."""
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._lock:
            n = self.conn.execute("DELETE FROM events WHERE timestamp<? AND severity IN ('info','low')", (cutoff,)).rowcount
            self.conn.execute("DELETE FROM observations WHERE last_seen<? AND fingerprint NOT LIKE 'meta:%'", (cutoff,))
            self.conn.execute("DELETE FROM baselines WHERE last_seen<?", (cutoff,))
            self.conn.execute("DELETE FROM auth_failures WHERE last_seen<?", (cutoff,))
            self._commit()
            return n

    # ── baselines ────────────────────────────────────────────────────────
    def baseline_observe(self, key: str, timestamp: str, metadata: dict | None = None) -> None:
        meta_json = json.dumps(scrub(metadata or {}), ensure_ascii=False, default=str)[:2000]
        with self._lock:
            row = self.conn.execute("SELECT count FROM baselines WHERE key=?", (key,)).fetchone()
            if row:
                self.conn.execute("UPDATE baselines SET count=count+1,last_seen=?,metadata_json=? WHERE key=?",
                                  (timestamp, meta_json, key))
            else:
                self.conn.execute("INSERT INTO baselines VALUES (?,?,?,?,?)", (key, 1, timestamp, timestamp, meta_json))
            self._commit()

    def baseline_count(self, key: str) -> int:
        with self._lock:
            row = self.conn.execute("SELECT count FROM baselines WHERE key=?", (key,)).fetchone()
            return int(row[0]) if row else 0

    def is_anomalous(self, key: str, min_observations: int = 20) -> bool:
        return self.baseline_count(key) < min_observations

    # ── decisions ────────────────────────────────────────────────────────
    def add_decision(self, timestamp: str, event_id: str, action: str, status: str, reason: str,
                     proposed: str | None = None) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO decisions(timestamp,event_id,action,status,reason,proposed) VALUES(?,?,?,?,?,?)",
                (timestamp, event_id, action, status, reason, proposed))
            self._commit()
            return int(cur.lastrowid)

    def list_decisions(self, status: str | None = None, limit: int = 50) -> list[dict]:
        q = "SELECT id,timestamp,event_id,action,status,reason,proposed,resolved_at FROM decisions"
        args: tuple = ()
        if status:
            q += " WHERE status=?"; args = (status,)
        q += " ORDER BY id DESC LIMIT ?"
        with self._lock:
            rows = self.conn.execute(q, args + (limit,)).fetchall()
        keys = ("id", "timestamp", "event_id", "action", "status", "reason", "proposed", "resolved_at")
        return [dict(zip(keys, r, strict=True)) for r in rows]

    def get_decision(self, decision_id: int) -> dict | None:
        with self._lock:
            r = self.conn.execute(
                "SELECT id,timestamp,event_id,action,status,reason,proposed,resolved_at FROM decisions WHERE id=?",
                (decision_id,)).fetchone()
        keys = ("id", "timestamp", "event_id", "action", "status", "reason", "proposed", "resolved_at")
        return dict(zip(keys, r, strict=True)) if r else None

    def resolve_decision(self, decision_id: int, status: str, reason: str) -> None:
        with self._lock:
            self.conn.execute("UPDATE decisions SET status=?,reason=?,resolved_at=? WHERE id=?",
                              (status, reason, _now(), decision_id))
            self._commit()

    # ── auth failures ────────────────────────────────────────────────────
    def expire_stale_pending(self, ttl_hours: float = 24.0) -> int:
        """Mark pending_confirmation decisions older than ttl as expired. Returns count expired."""
        if ttl_hours <= 0:
            return 0
        from datetime import timedelta
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=float(ttl_hours))).isoformat()
        with self._lock:
            cur = self.conn.execute(
                "UPDATE decisions SET status=?, reason=?, resolved_at=? "
                "WHERE status='pending_confirmation' AND timestamp<?",
                ("expired", f"auto-expired after {ttl_hours:g}h", _now(), cutoff),
            )
            self._commit()
            return int(cur.rowcount or 0)


    def record_auth_failure(self, source_ip: str, username: str | None, timestamp: str,
                            window_seconds: int = 3600) -> int:
        """Record a failed login; return failures from this IP inside the time window
        (across all usernames, so password spraying is visible)."""
        username = username or ""
        now = _parse(timestamp) or datetime.now(timezone.utc)
        with self._lock:
            row = self.conn.execute("SELECT count,last_seen FROM auth_failures WHERE source_ip=? AND username=?",
                                    (source_ip, username)).fetchone()
            last = _parse(row[1]) if row else None
            if row and last and (now - last).total_seconds() <= window_seconds:
                self.conn.execute("UPDATE auth_failures SET count=count+1,last_seen=? WHERE source_ip=? AND username=?",
                                  (timestamp, source_ip, username))
            elif row:
                self.conn.execute("UPDATE auth_failures SET count=1,first_seen=?,last_seen=? WHERE source_ip=? AND username=?",
                                  (timestamp, timestamp, source_ip, username))
            else:
                self.conn.execute("INSERT INTO auth_failures VALUES (?,?,?,?,?)",
                                  (source_ip, username, 1, timestamp, timestamp))
            floor = (now - timedelta(seconds=window_seconds)).isoformat()
            total = self.conn.execute("SELECT COALESCE(SUM(count),0) FROM auth_failures WHERE source_ip=? AND last_seen>=?",
                                      (source_ip, floor)).fetchone()[0]
            self._commit()
            return int(total)

    def get_auth_failure_count(self, source_ip: str, username: str | None = None) -> int:
        with self._lock:
            row = self.conn.execute("SELECT count FROM auth_failures WHERE source_ip=? AND username=?",
                                    (source_ip, username or "")).fetchone()
            return int(row[0]) if row else 0

    # ── collector state ──────────────────────────────────────────────────
    def get_offset(self, collector: str):
        with self._lock:
            return self.conn.execute("SELECT inode,offset FROM collector_offsets WHERE collector=?", (collector,)).fetchone()

    def set_offset(self, collector: str, inode: int, offset: int, timestamp: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO collector_offsets(collector,inode,offset,updated_at) VALUES(?,?,?,?) "
                "ON CONFLICT(collector) DO UPDATE SET inode=excluded.inode,offset=excluded.offset,updated_at=excluded.updated_at",
                (collector, inode, offset, timestamp))
            self._commit()

    def has_observation(self, fingerprint: str) -> bool:
        """Return whether a file/stat fingerprint has already been observed."""
        with self._lock:
            return bool(self.conn.execute(
                "SELECT 1 FROM observations WHERE fingerprint=? LIMIT 1", (fingerprint,)
            ).fetchone())

    def observe_once(self, fingerprint: str, timestamp: str) -> bool:
        with self._lock:
            row = self.conn.execute("SELECT count FROM observations WHERE fingerprint=?", (fingerprint,)).fetchone()
            if row:
                self.conn.execute("UPDATE observations SET last_seen=?,count=count+1 WHERE fingerprint=?",
                                  (timestamp, fingerprint))
                self._commit()
                return False
            self.conn.execute("INSERT INTO observations VALUES(?,?,?,?)", (fingerprint, timestamp, timestamp, 1))
            self._commit()
            return True

    def get_reputation(self, sha256: str) -> dict | None:
        with self._lock:
            r = self.conn.execute("SELECT result_json,checked_at FROM reputation WHERE sha256=?", (sha256,)).fetchone()
        return {"result": json.loads(r[0]), "checked_at": float(r[1])} if r else None

    def set_reputation(self, sha256: str, result: dict) -> None:
        import time
        with self._lock:
            self.conn.execute(
                "INSERT INTO reputation(sha256,result_json,checked_at) VALUES(?,?,?) "
                "ON CONFLICT(sha256) DO UPDATE SET result_json=excluded.result_json,checked_at=excluded.checked_at",
                (sha256, json.dumps(result, default=str), time.time()))
            self._commit()

    def get_kv(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            r = self.conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
            return r[0] if r else default

    def set_kv(self, key: str, value: str) -> None:
        with self._lock:
            self.conn.execute("INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                              (key, str(value)))
            self._commit()

    # ── incidents ────────────────────────────────────────────────────────
    def find_open_incident(self, entity: str, since_iso: str) -> dict | None:
        with self._lock:
            r = self.conn.execute(
                "SELECT incident_id,entity,status,first_seen,last_seen,score,event_count,title,event_ids_json "
                "FROM incidents WHERE entity=? AND status='open' AND last_seen>=? ORDER BY last_seen DESC LIMIT 1",
                (entity, since_iso)).fetchone()
        return self._incident(r) if r else None

    @staticmethod
    def _incident(r) -> dict:
        return {"incident_id": r[0], "entity": r[1], "status": r[2], "first_seen": r[3], "last_seen": r[4],
                "score": r[5], "event_count": r[6], "title": r[7], "event_ids": json.loads(r[8])}

    def save_incident(self, inc: dict) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO incidents(incident_id,entity,status,first_seen,last_seen,score,event_count,title,event_ids_json) "
                "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET status=excluded.status,"
                "last_seen=excluded.last_seen,score=excluded.score,event_count=excluded.event_count,"
                "title=excluded.title,event_ids_json=excluded.event_ids_json",
                (inc["incident_id"], inc["entity"], inc.get("status", "open"), inc["first_seen"], inc["last_seen"],
                 inc["score"], inc["event_count"], inc["title"], json.dumps(inc["event_ids"][-200:])))
            self._commit()

    def list_incidents(self, status: str | None = None, limit: int = 30) -> list[dict]:
        q = ("SELECT incident_id,entity,status,first_seen,last_seen,score,event_count,title,event_ids_json FROM incidents")
        args: tuple = ()
        if status:
            q += " WHERE status=?"; args = (status,)
        q += " ORDER BY last_seen DESC LIMIT ?"
        with self._lock:
            return [self._incident(r) for r in self.conn.execute(q, args + (limit,)).fetchall()]

    def close_incident(self, incident_id: str) -> bool:
        with self._lock:
            n = self.conn.execute("UPDATE incidents SET status='closed' WHERE incident_id=?", (incident_id,)).rowcount
            self._commit()
            return bool(n)

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.commit()
            finally:
                self.conn.close()
