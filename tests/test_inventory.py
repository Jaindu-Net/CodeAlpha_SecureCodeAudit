"""Tests for file inventory, language detection, manifest parsing, and skip tracking."""

from __future__ import annotations

from pathlib import Path

from scaudit.config import IngestLimits
from scaudit.core.inventory import build_inventory
from scaudit.core.manifests import parse_manifests


def test_inventory_detects_languages_and_records_skips(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n\ny = 2\n", encoding="utf-8")
    (tmp_path / "index.ts").write_text("const a: number = 1;\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.13-slim\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00binary")
    (tmp_path / "notes.xyz").write_text("unsupported extension text\n", encoding="utf-8")
    (tmp_path / "huge.py").write_text("a = 1\n" * 500, encoding="utf-8")

    vendor = tmp_path / "node_modules"
    vendor.mkdir()
    (vendor / "pkg.js").write_text("console.log(1);\n", encoding="utf-8")

    inv = build_inventory(tmp_path, IngestLimits(max_single_file_bytes=512))
    paths = {f.rel_path for f in inv.files}
    assert paths == {"app.py", "index.ts", "Dockerfile", "requirements.txt"}
    assert inv.languages["Python"] == 1
    assert inv.languages["TypeScript"] == 1
    assert inv.total_loc == 5
    assert inv.manifest_rel_paths == ["requirements.txt"]

    reasons = {sf.rel_path: sf.reason for sf in inv.skipped_files}
    assert reasons["logo.png"] == "binary_file"
    assert reasons["notes.xyz"] == "unsupported_extension"
    assert reasons["huge.py"] == "oversized"
    assert reasons["node_modules"] == "ignored_vendor_dir"


def test_static_manifest_parsers(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "# comment\nrequests==2.19.0\nflask>=2.0\n-r dev.txt\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["pyyaml==5.3", "httpx>=0.27"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}}',
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text(
        "module example.com/app\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
        encoding="utf-8",
    )

    deps = parse_manifests(
        tmp_path,
        ["requirements.txt", "pyproject.toml", "package-lock.json", "go.mod"],
    )
    by_name = {(d.ecosystem, d.name): d for d in deps}
    assert by_name[("PyPI", "requests")].pinned is True
    assert by_name[("PyPI", "requests")].version == "2.19.0"
    assert by_name[("PyPI", "flask")].pinned is False
    assert by_name[("PyPI", "pyyaml")].version == "5.3"
    assert by_name[("npm", "lodash")].version == "4.17.15"
    assert by_name[("Go", "github.com/gin-gonic/gin")].version == "v1.9.1"
