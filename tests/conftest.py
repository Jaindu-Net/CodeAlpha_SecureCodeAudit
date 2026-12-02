"""Shared pytest fixtures for SecureCodeAudit tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from scaudit.storage.db import Database
from scaudit.storage.repository import ScanRepository


@pytest.fixture()
def tmp_sandbox_root(tmp_path: Path) -> Path:
    """Isolated sandbox parent directory inside pytest tmp_path."""
    sbx = tmp_path / "sbx"
    sbx.mkdir(parents=True, exist_ok=True)
    return sbx


@pytest.fixture()
def temp_repo(tmp_path: Path) -> ScanRepository:
    """Fresh SQLite Database + ScanRepository for isolated persistence tests."""
    db = Database(tmp_path / "test_scaudit.db")
    db.initialize()
    return ScanRepository(db)
