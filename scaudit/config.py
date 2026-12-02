"""Central configuration, security limits, and language mappings for SecureCodeAudit."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path


class ExitCode(IntEnum):
    """Standard CI-friendly CLI exit codes."""

    CLEAN = 0
    FINDINGS = 1
    ERROR = 2


@dataclass(frozen=True, slots=True)
class IngestLimits:
    """Hard resource bounds enforced on archive extraction and uploads."""

    max_archive_bytes: int = 50 * 1024 * 1024  # 50 MiB compressed upload
    max_total_bytes: int = 100 * 1024 * 1024  # 100 MiB total extracted size
    max_single_file_bytes: int = 5 * 1024 * 1024  # 5 MiB per file
    max_file_count: int = 5000
    max_compression_ratio: float = 50.0
    ratio_check_min_bytes: int = 1024 * 1024  # 1 MiB threshold avoids tiny-file false alarms
    max_path_depth: int = 24
    max_relpath_length: int = 220  # Leaves headroom under Windows MAX_PATH (260)


def _default_data_dir() -> Path:
    """Resolve user-local data directory without requiring third-party libs at import."""
    env_dir = os.environ.get("SCAUDIT_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "SecureCodeAudit"
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data) / "SecureCodeAudit"
    return Path.home() / ".local" / "share" / "SecureCodeAudit"


def _default_sandbox_root() -> Path:
    """Short directory path for temp extraction sandboxes (protects Windows MAX_PATH)."""
    env_sbx = os.environ.get("SCAUDIT_SANDBOX_DIR")
    if env_sbx:
        return Path(env_sbx).expanduser()
    return Path(tempfile.gettempdir()) / "scaudit_sbx"


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Runtime configuration shared by CLI and web dashboard."""

    db_path: Path = field(default_factory=lambda: _default_db_path())
    sandbox_root: Path = field(default_factory=_default_sandbox_root)
    tool_timeout_seconds: int = 120
    osv_cache_ttl_seconds: int = 24 * 60 * 60
    default_host: str = "127.0.0.1"
    default_port: int = 8080
    ingest: IngestLimits = field(default_factory=IngestLimits)


def _default_db_path() -> Path:
    env_db = os.environ.get("SCAUDIT_DB")
    if env_db:
        return Path(env_db).expanduser()
    return _default_data_dir() / "scaudit.db"


LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "Python",
    ".pyw": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".java": "Java",
    ".php": "PHP",
    ".phtml": "PHP",
    ".go": "Go",
    ".c": "C/C++",
    ".h": "C/C++",
    ".cc": "C/C++",
    ".cpp": "C/C++",
    ".cxx": "C/C++",
    ".hpp": "C/C++",
    ".hh": "C/C++",
    ".rb": "Ruby",
    ".erb": "Ruby",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".ini": "Config",
    ".cfg": "Config",
    ".conf": "Config",
    ".env": "Config",
    ".xml": "XML",
    ".html": "HTML",
    ".htm": "HTML",
    ".sql": "SQL",
    ".sh": "Shell",
    ".ps1": "PowerShell",
}

LANGUAGE_BY_FILENAME: dict[str, str] = {
    "dockerfile": "Dockerfile",
    "makefile": "Makefile",
    "requirements.txt": "Dependencies",
    "requirements-dev.txt": "Dependencies",
    "pyproject.toml": "TOML",
    "poetry.lock": "Lockfile",
    "uv.lock": "Lockfile",
    "pipfile": "TOML",
    "pipfile.lock": "Lockfile",
    "package.json": "JSON",
    "package-lock.json": "Lockfile",
    "go.mod": "Go",
    "go.sum": "Lockfile",
    "gemfile": "Ruby",
    "gemfile.lock": "Lockfile",
    "composer.json": "JSON",
    "composer.lock": "Lockfile",
    "pom.xml": "XML",
}

MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-prod.txt",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "package.json",
        "package-lock.json",
        "go.mod",
        "composer.lock",
    }
)

IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        ".tox",
        "dist",
        "build",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".bmp",
        ".webp",
        ".pdf",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".pyc",
        ".pyo",
        ".whl",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".7z",
        ".rar",
        ".jar",
        ".class",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
    }
)

SUPPORTED_ARCHIVE_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tgz", ".tar", ".zip")

# Windows reserves these device names even when paired with an extension (e.g., NUL.py).
WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)
