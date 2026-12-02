"""Static file tree inventory, language auto-detection, LOC counting, and skip tracking."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from scaudit.config import (
    BINARY_EXTENSIONS,
    IGNORED_DIR_NAMES,
    LANGUAGE_BY_EXTENSION,
    LANGUAGE_BY_FILENAME,
    MANIFEST_FILENAMES,
    IngestLimits,
)
from scaudit.normalize.schema import FileEntry, SkippedFile


@dataclass(slots=True)
class InventoryResult:
    """Complete file and language inventory of an ingested target."""

    files: list[FileEntry] = field(default_factory=list)
    skipped_files: list[SkippedFile] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    total_files: int = 0
    total_loc: int = 0
    manifest_rel_paths: list[str] = field(default_factory=list)


def detect_language(path: Path) -> str:
    """Auto-detect language or file type from filename and extension."""
    lower_name = path.name.lower()
    if lower_name.startswith("requirements") and lower_name.endswith(".txt"):
        return "Dependencies"
    if lower_name in LANGUAGE_BY_FILENAME:
        return LANGUAGE_BY_FILENAME[lower_name]
    if lower_name.startswith(".env"):
        return "Config"
    if lower_name.startswith("dockerfile"):
        return "Dockerfile"
    return LANGUAGE_BY_EXTENSION.get(path.suffix.lower(), "Unknown")


def is_manifest_file(path: Path) -> bool:
    """Return True if the file is a supported dependency manifest or lockfile."""
    lower_name = path.name.lower()
    if lower_name in MANIFEST_FILENAMES:
        return True
    return lower_name.startswith("requirements") and lower_name.endswith(".txt")


def _looks_binary(file_path: Path) -> bool:
    """Read up to 8 KiB to detect null-byte binary payloads without loading entire files."""
    try:
        with file_path.open("rb") as fp:
            chunk = fp.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def _count_loc(file_path: Path) -> int:
    """Count non-blank lines in a UTF-8/latin-safe text file."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    return sum(1 for line in text.splitlines() if line.strip())


def build_inventory(root_dir: Path, limits: IngestLimits | None = None) -> InventoryResult:
    """Walk `root_dir` safely without following symlinks and catalog all files."""
    active_limits = limits or IngestLimits()
    resolved_root = root_dir.resolve()
    result = InventoryResult()

    for dirpath, dirnames, filenames in os.walk(resolved_root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            candidate = current_dir / dname
            rel_dir = candidate.relative_to(resolved_root).as_posix()
            if candidate.is_symlink():
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_dir,
                        reason="symlink_rejected",
                        detail="Directory symlink skipped for safety.",
                    )
                )
                continue
            if dname in IGNORED_DIR_NAMES:
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_dir,
                        reason="ignored_vendor_dir",
                        detail=f"Excluded standard directory '{dname}'.",
                    )
                )
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_dir / fname
            rel_path = fpath.relative_to(resolved_root).as_posix()

            if fpath.is_symlink():
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_path,
                        reason="symlink_rejected",
                        detail="File symlink skipped for safety.",
                    )
                )
                continue

            try:
                size_bytes = fpath.stat().st_size
            except OSError as exc:
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_path,
                        reason="unreadable_file",
                        detail=str(exc),
                    )
                )
                continue

            if size_bytes > active_limits.max_single_file_bytes:
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_path,
                        reason="oversized",
                        detail=f"{size_bytes} bytes exceeds single-file cap.",
                    )
                )
                continue

            if fpath.suffix.lower() in BINARY_EXTENSIONS or _looks_binary(fpath):
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_path,
                        reason="binary_file",
                        detail="Binary asset skipped.",
                    )
                )
                continue

            if fpath.name.lower().endswith((".min.js", ".min.css")):
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_path,
                        reason="minified_asset",
                        detail="Minified bundle skipped.",
                    )
                )
                continue

            language = detect_language(fpath)
            if language == "Unknown":
                result.skipped_files.append(
                    SkippedFile(
                        rel_path=rel_path,
                        reason="unsupported_extension",
                        detail=f"Extension '{fpath.suffix or '(none)'}' is unsupported.",
                    )
                )
                continue

            loc = _count_loc(fpath)
            result.files.append(
                FileEntry(
                    rel_path=rel_path,
                    language=language,
                    loc=loc,
                    size_bytes=size_bytes,
                )
            )
            result.languages[language] = result.languages.get(language, 0) + 1
            result.total_files += 1
            result.total_loc += loc
            if is_manifest_file(fpath):
                result.manifest_rel_paths.append(rel_path)

    return result
