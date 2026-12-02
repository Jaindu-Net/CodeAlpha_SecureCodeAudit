"""SQLite connection manager with WAL concurrency and foreign-key enforcement."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from scaudit.storage.migrations import apply_migrations


class Database:
    """Thread-safe factory for SQLite connections targeting one local database file."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialized = False

    def initialize(self) -> None:
        """Apply pending schema migrations idempotently."""
        if self._initialized:
            return
        with self._raw_connect() as conn:
            apply_migrations(conn)
        self._initialized = True

    def _raw_connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield an initialized SQLite connection inside a committed/rolled-back transaction."""
        self.initialize()
        conn = self._raw_connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()
