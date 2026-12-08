"""SQLite-backed audit sessions.

A session groups one engagement: commands that ran, captures that were
written, events and findings. It is what the dashboard reads and what
``nox-auditor report --session`` renders, so an audit is reproducible.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .findings import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    interface TEXT NOT NULL,
    mode TEXT NOT NULL,
    dry_run INTEGER NOT NULL DEFAULT 1,
    notes TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    argv TEXT NOT NULL,
    returncode INTEGER,
    duration REAL DEFAULT 0,
    dry_run INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    bssid TEXT DEFAULT '',
    essid TEXT DEFAULT '',
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    size INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    target TEXT DEFAULT '',
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    evidence TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS attack_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    bssid TEXT NOT NULL,
    essid TEXT DEFAULT '',
    channel TEXT DEFAULT '',
    power INTEGER DEFAULT -100,
    encryption TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    updated_at TEXT,
    UNIQUE(session_id, bssid)
);
CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);
CREATE INDEX IF NOT EXISTS idx_attack_targets_session ON attack_targets(session_id);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Session:
    id: str
    started_at: str
    interface: str
    mode: str
    dry_run: bool
    notes: str = ""
    finished_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "interface": self.interface,
            "mode": self.mode,
            "dry_run": self.dry_run,
            "notes": self.notes,
        }


class SessionStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        """Open a connection, commit on success and always close it.

        ``sqlite3.Connection`` as a context manager commits but does not close,
        which leaks file descriptors and trips Python 3.13's resource warnings.
        """
        connection = sqlite3.connect(str(self.path), timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    # -- sessions ---------------------------------------------------------
    def create_session(self, interface: str, mode: str = "audit", dry_run: bool = True, notes: str = "") -> Session:
        session = Session(
            id=uuid.uuid4().hex[:12],
            started_at=now(),
            interface=interface,
            mode=mode,
            dry_run=dry_run,
            notes=notes,
        )
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessions (id, started_at, interface, mode, dry_run, notes) VALUES (?, ?, ?, ?, ?, ?)",
                (session.id, session.started_at, session.interface, session.mode, int(dry_run), notes),
            )
        return session

    def finish_session(self, session_id: str) -> None:
        with self._connect() as connection:
            connection.execute("UPDATE sessions SET finished_at = ? WHERE id = ?", (now(), session_id))

    def get_session(self, session_id: str) -> Optional[Session]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return self._session_from_row(row) if row else None

    def latest_session(self) -> Optional[Session]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM sessions ORDER BY started_at DESC LIMIT 1").fetchone()
        return self._session_from_row(row) if row else None

    def list_sessions(self, limit: int = 20) -> List[Session]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._session_from_row(row) for row in rows]

    @staticmethod
    def _session_from_row(row: sqlite3.Row) -> Session:
        return Session(
            id=row["id"],
            started_at=row["started_at"],
            interface=row["interface"],
            mode=row["mode"],
            dry_run=bool(row["dry_run"]),
            notes=row["notes"] or "",
            finished_at=row["finished_at"],
        )

    # -- events / commands ------------------------------------------------
    def log(self, session_id: str, message: str, level: str = "info") -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO events (session_id, ts, level, message) VALUES (?, ?, ?, ?)",
                (session_id, now(), level, message),
            )

    def events(self, session_id: str) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT ts, level, message FROM events WHERE session_id = ? ORDER BY id", (session_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    # -- attack plan ------------------------------------------------------
    def plan_attack_targets(self, session_id: str, targets: List[Any]) -> int:
        """Record the targets of an attack; already planned targets are kept."""
        added = 0
        with self._connect() as connection:
            for target in targets:
                data = target.to_dict() if hasattr(target, "to_dict") else dict(target)
                cursor = connection.execute(
                    "INSERT OR IGNORE INTO attack_targets "
                    "(session_id, bssid, essid, channel, power, encryption, status, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                    (
                        session_id,
                        data.get("bssid", ""),
                        data.get("essid", ""),
                        str(data.get("channel", "")),
                        int(data.get("power", -100)),
                        data.get("encryption", ""),
                        now(),
                    ),
                )
                added += cursor.rowcount
        return added

    def attack_targets(self, session_id: str) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT bssid, essid, channel, power, encryption, status, updated_at "
                "FROM attack_targets WHERE session_id = ? ORDER BY id",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def pending_attack_targets(self, session_id: str) -> List[Dict[str, Any]]:
        return [item for item in self.attack_targets(session_id) if item["status"] in ("pending", "running", "failed")]

    def mark_attack_target(self, session_id: str, bssid: str, status: str) -> None:
        if status not in ("pending", "running", "done", "failed", "skipped"):
            raise ValueError(f"unknown attack status: {status}")
        with self._connect() as connection:
            connection.execute(
                "UPDATE attack_targets SET status = ?, updated_at = ? WHERE session_id = ? AND bssid = ?",
                (status, now(), session_id, bssid),
            )

    def attack_progress(self, session_id: str) -> Dict[str, int]:
        counts = {"pending": 0, "running": 0, "done": 0, "failed": 0, "skipped": 0, "total": 0}
        for item in self.attack_targets(session_id):
            counts["total"] += 1
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return counts

    def record_command(self, session_id: str, argv: str, returncode: Optional[int], duration: float = 0.0, dry_run: bool = False) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO commands (session_id, ts, argv, returncode, duration, dry_run) VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, now(), argv, returncode, duration, int(dry_run)),
            )

    def commands(self, session_id: str) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT ts, argv, returncode, duration, dry_run FROM commands WHERE session_id = ? ORDER BY id",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # -- captures ---------------------------------------------------------
    def add_capture(self, session_id: str, kind: str, path: Path, bssid: str = "", essid: str = "") -> None:
        size = path.stat().st_size if path.exists() else 0
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO captures (session_id, ts, bssid, essid, kind, path, size) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, now(), bssid, essid, kind, str(path), size),
            )

    def captures(self, session_id: str) -> List[Dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT ts, bssid, essid, kind, path, size FROM captures WHERE session_id = ? ORDER BY id",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # -- findings ---------------------------------------------------------
    def add_finding(self, session_id: str, finding: Finding) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO findings (session_id, target, severity, title, detail, evidence) VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, finding.target, finding.severity, finding.title, finding.detail, finding.evidence),
            )

    def findings(self, session_id: str) -> List[Finding]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT target, severity, title, detail, evidence FROM findings WHERE session_id = ? ORDER BY id",
                (session_id,),
            ).fetchall()
        return [Finding.from_dict(dict(row)) for row in rows]

    # -- export -----------------------------------------------------------
    def export(self, session_id: str) -> Dict[str, Any]:
        session = self.get_session(session_id)
        if session is None:
            raise KeyError(f"unknown session: {session_id}")
        return {
            "session": session.to_dict(),
            "events": self.events(session_id),
            "commands": self.commands(session_id),
            "captures": self.captures(session_id),
            "findings": [finding.to_dict() for finding in self.findings(session_id)],
            "attack_targets": self.attack_targets(session_id),
            "attack_progress": self.attack_progress(session_id),
        }

    def export_json(self, session_id: str) -> str:
        return json.dumps(self.export(session_id), indent=2, ensure_ascii=False)
