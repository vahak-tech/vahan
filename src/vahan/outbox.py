"""A small SQLite file: results not yet reported, and the owner's request log."""

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    attempt_id TEXT PRIMARY KEY, body TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS started (
    attempt_id TEXT PRIMARY KEY, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending_uploads (
    page_id TEXT PRIMARY KEY, client_uid TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, attempt_id TEXT NOT NULL,
    url TEXT NOT NULL, outcome TEXT NOT NULL, http_status INTEGER, bytes_in INTEGER);
"""
KEPT_REQUESTS = 10_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / "state.db"
        if not path.exists():
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        self._db.close()

    # A request is marked before it is made, so a restart never makes it twice.
    def mark_started(self, attempt_id: str) -> None:
        self._db.execute("INSERT OR IGNORE INTO started VALUES (?, ?)", (attempt_id, _now()))

    def was_started(self, attempt_id: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM started WHERE attempt_id = ?", (attempt_id,)
        ).fetchone()
        return row is not None

    def add_result(self, attempt_id: str, body: str) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO outbox VALUES (?, ?, ?)", (attempt_id, body, _now())
        )

    def pending(self) -> list[tuple[str, str]]:
        return list(
            self._db.execute("SELECT attempt_id, body FROM outbox ORDER BY created_at, rowid")
        )

    def delivered(self, attempt_id: str) -> None:
        self._db.execute("DELETE FROM outbox WHERE attempt_id = ?", (attempt_id,))
        self._db.execute("DELETE FROM started WHERE attempt_id = ?", (attempt_id,))

    def add_upload(self, page_id: str, client_uid: str) -> None:
        self._db.execute(
            "INSERT OR IGNORE INTO pending_uploads VALUES (?, ?, ?)",
            (page_id, client_uid, _now()),
        )

    def pending_uploads(self) -> list[tuple[str, str]]:
        return list(
            self._db.execute(
                "SELECT page_id, client_uid FROM pending_uploads ORDER BY created_at, rowid"
            )
        )

    def uploaded(self, page_id: str) -> None:
        self._db.execute("DELETE FROM pending_uploads WHERE page_id = ?", (page_id,))

    def log_request(
        self, attempt_id: str, url: str, outcome: str, http_status: int | None, bytes_in: int
    ) -> None:
        cursor = self._db.execute(
            "INSERT INTO requests (at, attempt_id, url, outcome, http_status, bytes_in) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (_now(), attempt_id, url, outcome, http_status, bytes_in),
        )
        self._db.execute("DELETE FROM requests WHERE id <= ?", (cursor.lastrowid - KEPT_REQUESTS,))

    def recent_requests(self, limit: int = 50) -> list[tuple]:
        rows = self._db.execute(
            "SELECT at, outcome, http_status, bytes_in, url FROM requests ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return list(rows)[::-1]
