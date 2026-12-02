"""Security and boundary tests for scaudit.core.ingest."""

from __future__ import annotations

import io
import os
import stat
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

from scaudit.config import IngestLimits
from scaudit.core.ingest import (
    IngestError,
    cleanup_stale_sandboxes,
    ingest_archive,
    ingest_local_path,
    ingest_uploaded_files,
)
from scaudit.normalize.schema import TargetType


def _make_zip(path: Path, entries: list[tuple[str, bytes, int, int]]) -> None:
    """Create a zip archive with explicit external_attr and create_system control."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, ext_attr, create_sys in entries:
            zi = zipfile.ZipInfo(name)
            zi.filename = name  # Preserve raw bytes (including null-byte test cases)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = create_sys
            zi.external_attr = ext_attr
            zf.writestr(zi, data)


def test_safe_zip_extract_and_cleanup(tmp_path: Path, tmp_sandbox_root: Path) -> None:
    zip_path = tmp_path / "sample-app.zip"
    _make_zip(
        zip_path,
        [
            ("app/main.py", b"print('ok')\n", 0o644 << 16, 3),
            ("app/utils/helpers.py", b"def add(a, b): return a + b\n", 0o644 << 16, 3),
        ],
    )

    with ingest_archive(zip_path, sandbox_root=tmp_sandbox_root) as res:
        assert res.is_sandboxed_temp is True
        assert res.project_name == "sample-app"
        assert res.target_type == TargetType.ARCHIVE
        assert (res.scan_root / "app" / "main.py").read_text(encoding="utf-8") == "print('ok')\n"
        sandbox_path = res.scan_root

    assert not sandbox_path.exists()


def test_safe_targz_extract_and_cleanup(tmp_path: Path, tmp_sandbox_root: Path) -> None:
    tgz_path = tmp_path / "repo.tar.gz"
    payload = b"x = 1\n"
    with tarfile.open(tgz_path, "w:gz") as tf:
        info = tarfile.TarInfo("src/app.py")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))

    with ingest_archive(tgz_path, sandbox_root=tmp_sandbox_root) as res:
        assert res.project_name == "repo"
        assert (res.scan_root / "src" / "app.py").read_bytes() == payload
        sandbox_path = res.scan_root

    assert not sandbox_path.exists()


@pytest.mark.parametrize(
    "evil_name",
    [
        "../../etc/passwd",
        "..\\..\\Windows\\win.ini",
        "/etc/shadow",
        "\\temp\\evil.py",
        "C:\\evil.py",
        "D:evil.py",
        "//server/share/evil.py",
        "subdir/../../escape.py",
        "sub/NUL.py",
        "COM1",
        "trailing_dot.",
        "trailing_space ",
    ],
)
def test_zip_rejects_traversal_and_reserved_names(
    tmp_path: Path,
    tmp_sandbox_root: Path,
    evil_name: str,
) -> None:
    zip_path = tmp_path / "evil.zip"
    _make_zip(zip_path, [(evil_name, b"evil", 0o644 << 16, 3)])

    with pytest.raises(IngestError) as exc_info:
        ingest_archive(zip_path, sandbox_root=tmp_sandbox_root)

    assert exc_info.value.reason_code in {"zip_slip", "reserved_filename"}
    # Ensure failed archive leaves zero temp sandbox dirs behind.
    assert list(tmp_sandbox_root.iterdir()) == []


def test_zip_rejects_unix_and_windows_symlinks(tmp_path: Path, tmp_sandbox_root: Path) -> None:
    unix_zip = tmp_path / "unix_sym.zip"
    _make_zip(
        unix_zip,
        [("link.py", b"/etc/passwd", (stat.S_IFLNK | 0o777) << 16, 3)],
    )
    with pytest.raises(IngestError) as exc_u:
        ingest_archive(unix_zip, sandbox_root=tmp_sandbox_root)
    assert exc_u.value.reason_code == "symlink_rejected"

    win_zip = tmp_path / "win_sym.zip"
    _make_zip(
        win_zip,
        [("junction.py", b"target", 0x400, 0)],
    )
    with pytest.raises(IngestError) as exc_w:
        ingest_archive(win_zip, sandbox_root=tmp_sandbox_root)
    assert exc_w.value.reason_code == "symlink_rejected"
    assert list(tmp_sandbox_root.iterdir()) == []


def test_tar_rejects_symlink_and_hardlink(tmp_path: Path, tmp_sandbox_root: Path) -> None:
    sym_tar = tmp_path / "sym.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        ti = tarfile.TarInfo("evil_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)

    with pytest.raises(IngestError) as exc_sym:
        ingest_archive(sym_tar, sandbox_root=tmp_sandbox_root)
    assert exc_sym.value.reason_code == "symlink_rejected"

    hard_tar = tmp_path / "hard.tar.gz"
    with tarfile.open(hard_tar, "w:gz") as tf:
        ti = tarfile.TarInfo("evil_hard")
        ti.type = tarfile.LNKTYPE
        ti.linkname = "other"
        tf.addfile(ti)

    with pytest.raises(IngestError) as exc_hard:
        ingest_archive(hard_tar, sandbox_root=tmp_sandbox_root)
    assert exc_hard.value.reason_code == "symlink_rejected"
    assert list(tmp_sandbox_root.iterdir()) == []


def test_zip_bomb_rejected_by_ratio_and_streaming_limits(
    tmp_path: Path,
    tmp_sandbox_root: Path,
) -> None:
    # 2 MiB of zeros compresses down to a few KiB -> > 50:1 compression ratio.
    bomb_zip = tmp_path / "bomb.zip"
    payload = b"\x00" * (2 * 1024 * 1024)
    _make_zip(bomb_zip, [("zeros.txt", payload, 0o644 << 16, 3)])

    tight_limits = IngestLimits(
        max_single_file_bytes=10 * 1024 * 1024,
        max_total_bytes=20 * 1024 * 1024,
        max_compression_ratio=20.0,
        ratio_check_min_bytes=256 * 1024,
    )
    with pytest.raises(IngestError) as exc_info:
        ingest_archive(bomb_zip, limits=tight_limits, sandbox_root=tmp_sandbox_root)

    assert exc_info.value.reason_code == "zip_bomb"
    assert list(tmp_sandbox_root.iterdir()) == []


def test_zip_file_count_and_single_file_size_limits(
    tmp_path: Path,
    tmp_sandbox_root: Path,
) -> None:
    many_zip = tmp_path / "many.zip"
    _make_zip(
        many_zip,
        [(f"f{i}.py", b"a = 1\n", 0o644 << 16, 3) for i in range(6)],
    )
    with pytest.raises(IngestError) as exc_cnt:
        ingest_archive(
            many_zip,
            limits=IngestLimits(max_file_count=5),
            sandbox_root=tmp_sandbox_root,
        )
    assert exc_cnt.value.reason_code == "file_count_exceeded"

    big_zip = tmp_path / "big.zip"
    _make_zip(big_zip, [("big.py", b"x" * 2048, 0o644 << 16, 3)])
    with pytest.raises(IngestError) as exc_sz:
        ingest_archive(
            big_zip,
            limits=IngestLimits(max_single_file_bytes=1024),
            sandbox_root=tmp_sandbox_root,
        )
    assert exc_sz.value.reason_code == "size_limit_exceeded"


def test_uploaded_files_reject_traversal_and_duplicate_paths(tmp_sandbox_root: Path) -> None:
    with pytest.raises(IngestError) as exc_trav:
        ingest_uploaded_files(
            [("../escape.py", b"x=1")],
            sandbox_root=tmp_sandbox_root,
        )
    assert exc_trav.value.reason_code == "zip_slip"

    with pytest.raises(IngestError) as exc_null:
        ingest_uploaded_files(
            [("bad\x00file.py", b"x=1")],
            sandbox_root=tmp_sandbox_root,
        )
    assert exc_null.value.reason_code == "zip_slip"

    with pytest.raises(IngestError) as exc_dup:
        ingest_uploaded_files(
            [("app/Main.py", b"a=1"), ("app/main.py" if os.name == "nt" else "app/Main.py", b"b=2")],
            sandbox_root=tmp_sandbox_root,
        )
    assert exc_dup.value.reason_code == "duplicate_path"
    assert list(tmp_sandbox_root.iterdir()) == []


def test_ingest_local_path_preserves_user_folder_on_cleanup(
    tmp_path: Path,
    tmp_sandbox_root: Path,
) -> None:
    user_dir = tmp_path / "my_project"
    user_dir.mkdir()
    user_file = user_dir / "app.py"
    user_file.write_text("print('hello')\n", encoding="utf-8")

    # Directory scans in place and MUST NOT delete user_dir on cleanup.
    with ingest_local_path(user_dir, sandbox_root=tmp_sandbox_root) as dir_res:
        assert dir_res.is_sandboxed_temp is False
        assert dir_res.scan_root == user_dir.resolve()
    assert user_dir.exists()
    assert user_file.exists()

    # Single file stages into temp sandbox and cleans ONLY the temp sandbox.
    with ingest_local_path(user_file, sandbox_root=tmp_sandbox_root) as file_res:
        assert file_res.is_sandboxed_temp is True
        assert file_res.scan_root != user_dir
        assert (file_res.scan_root / "app.py").exists()
        sbx_dir = file_res.scan_root
    assert not sbx_dir.exists()
    assert user_file.exists()


def test_cleanup_stale_sandboxes(tmp_sandbox_root: Path) -> None:
    old_sbx = tmp_sandbox_root / "sbx_old123456"
    new_sbx = tmp_sandbox_root / "sbx_new123456"
    other_dir = tmp_sandbox_root / "keep_me"
    for d in (old_sbx, new_sbx, other_dir):
        d.mkdir()

    past = time.time() - (48 * 3600)
    os.utime(old_sbx, (past, past))

    removed = cleanup_stale_sandboxes(tmp_sandbox_root, max_age_hours=24)
    assert removed == 1
    assert not old_sbx.exists()
    assert new_sbx.exists()
    assert other_dir.exists()
