"""Safe code ingestion with zip-slip, zip-bomb, symlink, and Windows path protections.

Uploaded or archived targets are extracted strictly into isolated temporary sandbox
directories and NEVER imported or executed.
"""

from __future__ import annotations

import os
import shutil
import stat
import tarfile
import time
import uuid
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import TracebackType

from scaudit.config import (
    SUPPORTED_ARCHIVE_SUFFIXES,
    WINDOWS_RESERVED_NAMES,
    IngestLimits,
    _default_sandbox_root,
)
from scaudit.normalize.schema import SkippedFile, TargetType

_CHUNK_SIZE = 64 * 1024  # 64 KiB streaming read window
_DOS_REPARSE_POINT_ATTR = 0x400


class IngestError(Exception):
    """Raised when an uploaded file, archive, or target path violates safety constraints."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


@dataclass(slots=True)
class IngestResult:
    """Prepared scan workspace with deterministic sandbox lifecycle management."""

    scan_root: Path
    project_name: str
    target_type: TargetType
    target_display: str
    is_sandboxed_temp: bool
    rejected_entries: list[SkippedFile] = field(default_factory=list)
    _cleaned: bool = field(default=False, init=False, repr=False)

    def cleanup(self) -> None:
        """Remove temporary sandbox directory ONLY if created by SecureCodeAudit."""
        if self._cleaned:
            return
        self._cleaned = True
        if self.is_sandboxed_temp and self.scan_root.exists():
            shutil.rmtree(self.scan_root, ignore_errors=True)

    def __enter__(self) -> IngestResult:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.cleanup()


def is_supported_archive(path: Path) -> bool:
    """Return True if path has a supported archive extension."""
    lowered = path.name.lower()
    return any(lowered.endswith(suffix) for suffix in SUPPORTED_ARCHIVE_SUFFIXES)


def sanitize_rel_path(raw_path: str, limits: IngestLimits) -> PurePosixPath:
    """Validate and normalize an untrusted archive or upload relative path.

    Rejects traversal (`..`), absolute paths, Windows drive letters, UNC paths,
    null bytes, excessive depth/length, and Windows reserved device names.
    """
    if not raw_path or "\x00" in raw_path:
        raise IngestError("zip_slip", f"Invalid or null-byte path in input: {raw_path!r}")

    normalized = raw_path.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        raise IngestError("zip_slip", f"Absolute or UNC path rejected: {raw_path!r}")

    # Reject Windows drive letters like C:foo or C:/foo.
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        raise IngestError("zip_slip", f"Windows drive path rejected: {raw_path!r}")

    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        raise IngestError("zip_slip", f"Empty relative path rejected: {raw_path!r}")

    if len(parts) > limits.max_path_depth:
        raise IngestError(
            "path_depth_exceeded",
            f"Path depth {len(parts)} exceeds limit {limits.max_path_depth}: {raw_path!r}",
        )

    for part in parts:
        if part == "..":
            raise IngestError("zip_slip", f"Path traversal component '..' rejected: {raw_path!r}")
        if part.endswith(" ") or part.endswith("."):
            raise IngestError(
                "reserved_filename",
                f"Trailing space/dot path segment invalid on Windows: {raw_path!r}",
            )
        stem = part.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise IngestError(
                "reserved_filename",
                f"Windows reserved filename '{part}' rejected: {raw_path!r}",
            )

    clean_posix = PurePosixPath(*parts)
    if len(clean_posix.as_posix()) > limits.max_relpath_length:
        raise IngestError(
            "path_length_exceeded",
            f"Relative path exceeds {limits.max_relpath_length} chars: {raw_path!r}",
        )
    return clean_posix


def create_sandbox_dir(sandbox_root: Path | None = None) -> Path:
    """Create a short-named isolated temporary directory for one scan."""
    base = sandbox_root if sandbox_root is not None else _default_sandbox_root()
    base.mkdir(parents=True, exist_ok=True)
    sandbox = base / f"sbx_{uuid.uuid4().hex[:10]}"
    sandbox.mkdir(parents=True, exist_ok=False)
    return sandbox


def cleanup_stale_sandboxes(
    sandbox_root: Path | None = None,
    max_age_hours: int = 24,
) -> int:
    """Sweep orphaned sandbox directories left behind by terminated processes."""
    base = sandbox_root if sandbox_root is not None else _default_sandbox_root()
    if not base.exists() or not base.is_dir():
        return 0

    cutoff = time.time() - (max_age_hours * 3600)
    removed = 0
    for entry in base.iterdir():
        if entry.is_dir() and entry.name.startswith("sbx_"):
            try:
                if entry.stat().st_mtime < cutoff:
                    shutil.rmtree(entry, ignore_errors=True)
                    removed += 1
            except OSError:
                continue
    return removed


def _resolve_contained_path(sandbox_dir: Path, rel_path: PurePosixPath) -> Path:
    """Resolve destination path inside sandbox_dir and assert strict containment."""
    resolved_root = sandbox_dir.resolve()
    dest = resolved_root.joinpath(*rel_path.parts).resolve()
    if not dest.is_relative_to(resolved_root):
        raise IngestError("zip_slip", f"Resolved path escapes sandbox: {rel_path.as_posix()}")
    return dest


def _check_zip_entry_type(info: zipfile.ZipInfo) -> None:
    """Reject symlinks and non-regular file types stored in zip metadata."""
    unix_mode = info.external_attr >> 16
    file_type = stat.S_IFMT(unix_mode)
    if file_type != 0:
        if stat.S_ISLNK(unix_mode):
            raise IngestError("symlink_rejected", f"Symlink entry rejected in zip: {info.filename}")
        if not info.is_dir() and not stat.S_ISREG(unix_mode):
            raise IngestError(
                "invalid_archive",
                f"Non-regular file mode ({oct(unix_mode)}) rejected in zip: {info.filename}",
            )
    if info.create_system == 0 and (info.external_attr & _DOS_REPARSE_POINT_ATTR):
        raise IngestError(
            "symlink_rejected",
            f"Windows reparse point rejected in zip: {info.filename}",
        )


def _stream_copy_checked(
    src,
    dest_path: Path,
    *,
    limits: IngestLimits,
    archive_size: int,
    total_written_so_far: int,
    entry_name: str,
) -> int:
    """Copy a decompressed entry chunk-by-chunk while enforcing real byte & ratio limits."""
    entry_bytes = 0
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with dest_path.open("wb") as out_fp:
        while True:
            chunk = src.read(_CHUNK_SIZE)
            if not chunk:
                break
            chunk_len = len(chunk)
            entry_bytes += chunk_len
            if entry_bytes > limits.max_single_file_bytes:
                raise IngestError(
                    "size_limit_exceeded",
                    f"Entry '{entry_name}' exceeds single-file limit "
                    f"({limits.max_single_file_bytes} bytes).",
                )

            cumulative = total_written_so_far + entry_bytes
            if cumulative > limits.max_total_bytes:
                raise IngestError(
                    "size_limit_exceeded",
                    f"Archive uncompressed total exceeds {limits.max_total_bytes} bytes.",
                )

            if cumulative > limits.ratio_check_min_bytes:
                ratio = cumulative / max(1, archive_size)
                if ratio > limits.max_compression_ratio:
                    raise IngestError(
                        "zip_bomb",
                        f"Decompression ratio {ratio:.1f}:1 exceeds maximum "
                        f"{limits.max_compression_ratio:.1f}:1.",
                    )

            out_fp.write(chunk)
    return entry_bytes


def _safe_extract_zip(archive_path: Path, sandbox_dir: Path, limits: IngestLimits) -> None:
    archive_size = archive_path.stat().st_size
    file_count = 0
    total_written = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > limits.max_file_count * 4:
                raise IngestError(
                    "file_count_exceeded",
                    f"Archive entry count ({len(infos)}) exceeds safety threshold.",
                )
            for info in infos:
                _check_zip_entry_type(info)
                if info.is_dir():
                    raw_stripped = info.filename.rstrip("/\\")
                    if raw_stripped and raw_stripped != ".":
                        rel = sanitize_rel_path(raw_stripped, limits)
                        _resolve_contained_path(sandbox_dir, rel).mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > limits.max_file_count:
                    raise IngestError(
                        "file_count_exceeded",
                        f"Archive contains more than {limits.max_file_count} files.",
                    )

                rel = sanitize_rel_path(info.filename, limits)
                if info.file_size > limits.max_single_file_bytes:
                    raise IngestError(
                        "size_limit_exceeded",
                        f"Entry '{info.filename}' declared size exceeds single-file limit.",
                    )

                dest_path = _resolve_contained_path(sandbox_dir, rel)
                with zf.open(info, "r") as src:
                    written = _stream_copy_checked(
                        src,
                        dest_path,
                        limits=limits,
                        archive_size=archive_size,
                        total_written_so_far=total_written,
                        entry_name=info.filename,
                    )
                total_written += written
    except zipfile.BadZipFile as exc:
        raise IngestError("invalid_archive", f"Corrupt or invalid ZIP archive: {exc}") from exc


def _safe_extract_tar(archive_path: Path, sandbox_dir: Path, limits: IngestLimits) -> None:
    archive_size = archive_path.stat().st_size
    file_count = 0
    total_written = 0

    try:
        with tarfile.open(archive_path, "r:*") as tf:
            seen_entries = 0
            max_entries = limits.max_file_count * 4
            for member in tf:
                seen_entries += 1
                if seen_entries > max_entries:
                    raise IngestError(
                        "file_count_exceeded",
                        f"Archive entry count exceeds safety threshold ({max_entries}).",
                    )
                if member.issym() or member.islnk():
                    raise IngestError(
                        "symlink_rejected",
                        f"Symlink or hardlink rejected in tar archive: {member.name}",
                    )
                if not (member.isfile() or member.isdir()):
                    raise IngestError(
                        "invalid_archive",
                        f"Special file type rejected in tar archive: {member.name}",
                    )

                if member.isdir():
                    raw_stripped = member.name.rstrip("/\\")
                    if raw_stripped and raw_stripped != ".":
                        rel = sanitize_rel_path(raw_stripped, limits)
                        _resolve_contained_path(sandbox_dir, rel).mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > limits.max_file_count:
                    raise IngestError(
                        "file_count_exceeded",
                        f"Archive contains more than {limits.max_file_count} files.",
                    )

                rel = sanitize_rel_path(member.name, limits)
                if member.size > limits.max_single_file_bytes:
                    raise IngestError(
                        "size_limit_exceeded",
                        f"Entry '{member.name}' declared size exceeds single-file limit.",
                    )

                dest_path = _resolve_contained_path(sandbox_dir, rel)
                src = tf.extractfile(member)
                if src is None:
                    raise IngestError(
                        "invalid_archive",
                        f"Cannot read file stream for tar entry: {member.name}",
                    )
                with src:
                    written = _stream_copy_checked(
                        src,
                        dest_path,
                        limits=limits,
                        archive_size=archive_size,
                        total_written_so_far=total_written,
                        entry_name=member.name,
                    )
                total_written += written
    except (tarfile.TarError, EOFError, OSError) as exc:
        if isinstance(exc, IngestError):
            raise
        raise IngestError("invalid_archive", f"Corrupt or invalid TAR archive: {exc}") from exc


def ingest_archive(
    archive_path: Path,
    *,
    project_name: str | None = None,
    limits: IngestLimits | None = None,
    sandbox_root: Path | None = None,
) -> IngestResult:
    """Safely extract a .zip or .tar/.tar.gz archive into an isolated temp sandbox."""
    active_limits = limits or IngestLimits()
    if not archive_path.exists() or not archive_path.is_file():
        raise IngestError("target_not_found", f"Archive does not exist: {archive_path}")
    if archive_path.is_symlink():
        raise IngestError("symlink_rejected", f"Archive path itself is a symlink: {archive_path}")
    if not is_supported_archive(archive_path):
        raise IngestError(
            "unsupported_archive",
            f"Unsupported archive format: {archive_path.name}",
        )

    archive_size = archive_path.stat().st_size
    if archive_size > active_limits.max_archive_bytes:
        raise IngestError(
            "size_limit_exceeded",
            f"Archive size ({archive_size} bytes) exceeds limit "
            f"({active_limits.max_archive_bytes} bytes).",
        )

    sandbox_dir = create_sandbox_dir(sandbox_root)
    lowered = archive_path.name.lower()
    try:
        if lowered.endswith(".zip"):
            _safe_extract_zip(archive_path, sandbox_dir, active_limits)
        else:
            _safe_extract_tar(archive_path, sandbox_dir, active_limits)
    except Exception:
        shutil.rmtree(sandbox_dir, ignore_errors=True)
        raise

    derived_name = project_name or archive_path.name
    for suffix in SUPPORTED_ARCHIVE_SUFFIXES:
        if derived_name.lower().endswith(suffix):
            derived_name = derived_name[: -len(suffix)] or archive_path.name
            break

    return IngestResult(
        scan_root=sandbox_dir,
        project_name=derived_name,
        target_type=TargetType.ARCHIVE,
        target_display=archive_path.name,
        is_sandboxed_temp=True,
    )


def ingest_uploaded_files(
    files: Sequence[tuple[str, bytes]],
    *,
    project_name: str = "uploaded-project",
    target_type: TargetType = TargetType.FILES,
    limits: IngestLimits | None = None,
    sandbox_root: Path | None = None,
) -> IngestResult:
    """Stage uploaded files or folder trees into an isolated sandbox directory."""
    active_limits = limits or IngestLimits()
    if not files:
        raise IngestError("invalid_upload", "No files were provided for ingestion.")
    if len(files) > active_limits.max_file_count:
        raise IngestError(
            "file_count_exceeded",
            f"Upload file count ({len(files)}) exceeds limit ({active_limits.max_file_count}).",
        )

    sandbox_dir = create_sandbox_dir(sandbox_root)
    total_bytes = 0
    seen_paths: set[str] = set()

    try:
        for raw_name, content in files:
            size = len(content)
            if size > active_limits.max_single_file_bytes:
                raise IngestError(
                    "size_limit_exceeded",
                    f"Uploaded file '{raw_name}' exceeds {active_limits.max_single_file_bytes} bytes.",
                )
            total_bytes += size
            if total_bytes > active_limits.max_total_bytes:
                raise IngestError(
                    "size_limit_exceeded",
                    f"Total uploaded payload exceeds {active_limits.max_total_bytes} bytes.",
                )

            rel = sanitize_rel_path(raw_name, active_limits)
            key = rel.as_posix().lower() if os.name == "nt" else rel.as_posix()
            if key in seen_paths:
                raise IngestError(
                    "duplicate_path",
                    f"Duplicate normalized path in upload: {rel.as_posix()}",
                )
            seen_paths.add(key)

            dest = _resolve_contained_path(sandbox_dir, rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
    except Exception:
        shutil.rmtree(sandbox_dir, ignore_errors=True)
        raise

    return IngestResult(
        scan_root=sandbox_dir,
        project_name=project_name,
        target_type=target_type,
        target_display=project_name,
        is_sandboxed_temp=True,
    )


def ingest_local_path(
    target_path: Path,
    *,
    limits: IngestLimits | None = None,
    sandbox_root: Path | None = None,
) -> IngestResult:
    """Prepare a local file, folder, git repository, or archive for static scanning.

    Single files are staged into an isolated temp sandbox so directory-based
    analyzers never touch neighboring files. Existing local folders are scanned
    in place (read-only) with `is_sandboxed_temp=False` so cleanup never removes
    user files.
    """
    active_limits = limits or IngestLimits()
    expanded = target_path.expanduser()
    if not expanded.exists():
        raise IngestError("target_not_found", f"Target path does not exist: {target_path}")
    if expanded.is_symlink():
        raise IngestError("symlink_rejected", f"Target path is a symlink: {target_path}")

    resolved = expanded.resolve()
    if resolved.is_file():
        if is_supported_archive(resolved):
            return ingest_archive(resolved, limits=active_limits, sandbox_root=sandbox_root)

        size = resolved.stat().st_size
        if size > active_limits.max_single_file_bytes:
            raise IngestError(
                "size_limit_exceeded",
                f"File '{resolved.name}' exceeds {active_limits.max_single_file_bytes} bytes.",
            )
        rel = sanitize_rel_path(resolved.name, active_limits)
        sandbox_dir = create_sandbox_dir(sandbox_root)
        try:
            dest = _resolve_contained_path(sandbox_dir, rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(resolved, dest)
        except Exception:
            shutil.rmtree(sandbox_dir, ignore_errors=True)
            raise

        return IngestResult(
            scan_root=sandbox_dir,
            project_name=resolved.stem or resolved.name,
            target_type=TargetType.FILE,
            target_display=str(resolved),
            is_sandboxed_temp=True,
        )

    if resolved.is_dir():
        target_type = TargetType.GIT_REPO if (resolved / ".git").exists() else TargetType.FOLDER
        return IngestResult(
            scan_root=resolved,
            project_name=resolved.name or "local-directory",
            target_type=target_type,
            target_display=str(resolved),
            is_sandboxed_temp=False,
        )

    raise IngestError("target_not_found", f"Unsupported path type: {target_path}")
