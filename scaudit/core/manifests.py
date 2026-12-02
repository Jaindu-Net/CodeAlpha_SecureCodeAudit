"""Pure-Python static dependency manifest and lockfile parsers.

Never imports or executes setup.py, PEP 517 build hooks, or package managers.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement


@dataclass(frozen=True, slots=True)
class ParsedDependency:
    """Single dependency parsed statically from a manifest or lockfile."""

    ecosystem: str  # PyPI | npm | Go | Packagist
    name: str
    version: str | None
    pinned: bool
    rel_path: str
    line: int
    raw_spec: str


_SIMPLE_PIN_RE = re.compile(r"^==\s*([A-Za-z0-9_.+-]+)$")
_POETRY_PIN_RE = re.compile(r"^\s*==?\s*([0-9][A-Za-z0-9_.+-]*)\s*$")
_GO_REQUIRE_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-/]+)\s+(v[0-9][^\s]+)")


def parse_manifests(root_dir: Path, manifest_rel_paths: list[str]) -> list[ParsedDependency]:
    """Parse all recognized manifests under root_dir statically."""
    deps: list[ParsedDependency] = []
    for rel_path in manifest_rel_paths:
        fpath = root_dir / rel_path
        if not fpath.is_file():
            continue
        lname = fpath.name.lower()
        if lname.startswith("requirements") and lname.endswith(".txt"):
            deps.extend(_parse_requirements_txt(fpath, rel_path))
        elif lname == "pyproject.toml":
            deps.extend(_parse_pyproject_toml(fpath, rel_path))
        elif lname == "poetry.lock":
            deps.extend(_parse_poetry_lock(fpath, rel_path))
        elif lname == "uv.lock":
            deps.extend(_parse_uv_lock(fpath, rel_path))
        elif lname == "pipfile.lock":
            deps.extend(_parse_pipfile_lock(fpath, rel_path))
        elif lname == "package-lock.json":
            deps.extend(_parse_package_lock_json(fpath, rel_path))
        elif lname == "package.json":
            deps.extend(_parse_package_json(fpath, rel_path))
        elif lname == "go.mod":
            deps.extend(_parse_go_mod(fpath, rel_path))
    return deps


def _extract_req_spec(spec_text: str, rel_path: str, line_no: int) -> ParsedDependency | None:
    try:
        req = Requirement(spec_text)
    except InvalidRequirement:
        # Handle bare URL/git/local entries gracefully as unpinned warnings.
        name_part = re.split(r"[<>=!~;\s@#]", spec_text, maxsplit=1)[0].strip()
        if not name_part:
            return None
        return ParsedDependency(
            ecosystem="PyPI",
            name=name_part,
            version=None,
            pinned=False,
            rel_path=rel_path,
            line=line_no,
            raw_spec=spec_text,
        )

    exact_version: str | None = None
    specs = list(req.specifier)
    if len(specs) == 1 and specs[0].operator in ("==", "==="):
        exact_version = specs[0].version

    return ParsedDependency(
        ecosystem="PyPI",
        name=req.name,
        version=exact_version,
        pinned=exact_version is not None,
        rel_path=rel_path,
        line=line_no,
        raw_spec=spec_text,
    )


def _parse_requirements_txt(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "--")):
            continue
        # Strip inline environment/hash continuations conservatively.
        if "\\" in stripped:
            stripped = stripped.rstrip("\\").strip()
        parsed = _extract_req_spec(stripped, rel_path, idx)
        if parsed is not None:
            deps.append(parsed)
    return deps


def _parse_pyproject_toml(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = tomllib.loads(raw_text)
    except (OSError, tomllib.TOMLDecodeError):
        return deps

    line_map = _build_line_index(raw_text)
    project = data.get("project", {})
    if isinstance(project, dict):
        for spec in project.get("dependencies", []) or []:
            if isinstance(spec, str):
                parsed = _extract_req_spec(spec, rel_path, line_map.get(spec, 1))
                if parsed is not None:
                    deps.append(parsed)
        opt = project.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for group_specs in opt.values():
                for spec in group_specs or []:
                    if isinstance(spec, str):
                        parsed = _extract_req_spec(spec, rel_path, line_map.get(spec, 1))
                        if parsed is not None:
                            deps.append(parsed)

    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict):
        poetry_deps = poetry.get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for name, constraint in poetry_deps.items():
                if name.lower() == "python":
                    continue
                spec_str = constraint if isinstance(constraint, str) else str(constraint)
                m = _POETRY_PIN_RE.match(spec_str)
                deps.append(
                    ParsedDependency(
                        ecosystem="PyPI",
                        name=name,
                        version=m.group(1) if m else None,
                        pinned=m is not None,
                        rel_path=rel_path,
                        line=line_map.get(name, 1),
                        raw_spec=f"{name} {spec_str}",
                    )
                )
    return deps


def _parse_poetry_lock(path: Path, rel_path: str) -> list[ParsedDependency]:
    return _parse_toml_package_array(path, rel_path)


def _parse_uv_lock(path: Path, rel_path: str) -> list[ParsedDependency]:
    return _parse_toml_package_array(path, rel_path)


def _parse_toml_package_array(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = tomllib.loads(raw_text)
    except (OSError, tomllib.TOMLDecodeError):
        return deps

    line_map = _build_line_index(raw_text)
    for pkg in data.get("package", []) or []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if isinstance(name, str) and isinstance(version, str):
            deps.append(
                ParsedDependency(
                    ecosystem="PyPI",
                    name=name,
                    version=version,
                    pinned=True,
                    rel_path=rel_path,
                    line=line_map.get(name, 1),
                    raw_spec=f"{name}=={version}",
                )
            )
    return deps


def _parse_pipfile_lock(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError):
        return deps

    line_map = _build_line_index(raw_text)
    for section in ("default", "develop"):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for name, meta in entries.items():
            if not isinstance(meta, dict):
                continue
            ver_spec = str(meta.get("version", ""))
            m = _SIMPLE_PIN_RE.match(ver_spec)
            deps.append(
                ParsedDependency(
                    ecosystem="PyPI",
                    name=name,
                    version=m.group(1) if m else None,
                    pinned=m is not None,
                    rel_path=rel_path,
                    line=line_map.get(name, 1),
                    raw_spec=f"{name}{ver_spec}",
                )
            )
    return deps


def _parse_package_lock_json(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError):
        return deps

    line_map = _build_line_index(raw_text)
    seen: set[tuple[str, str]] = set()

    # Lockfile v2/v3 `packages` map
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_key, meta in packages.items():
            if not pkg_key or not isinstance(meta, dict):
                continue
            name = pkg_key.split("node_modules/")[-1]
            version = meta.get("version")
            if name and isinstance(version, str) and (name, version) not in seen:
                seen.add((name, version))
                deps.append(
                    ParsedDependency(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        pinned=True,
                        rel_path=rel_path,
                        line=line_map.get(name, 1),
                        raw_spec=f"{name}@{version}",
                    )
                )

    # Fallback lockfile v1 `dependencies` map
    if not deps and isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                ver = meta["version"]
                deps.append(
                    ParsedDependency(
                        ecosystem="npm",
                        name=name,
                        version=ver,
                        pinned=True,
                        rel_path=rel_path,
                        line=line_map.get(name, 1),
                        raw_spec=f"{name}@{ver}",
                    )
                )
    return deps


def _parse_package_json(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError):
        return deps

    line_map = _build_line_index(raw_text)
    exact_semver = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
    for section in ("dependencies", "devDependencies"):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            if not isinstance(spec, str):
                continue
            is_exact = bool(exact_semver.match(spec.strip()))
            deps.append(
                ParsedDependency(
                    ecosystem="npm",
                    name=name,
                    version=spec.strip() if is_exact else None,
                    pinned=is_exact,
                    rel_path=rel_path,
                    line=line_map.get(name, 1),
                    raw_spec=f"{name}: {spec}",
                )
            )
    return deps


def _parse_go_mod(path: Path, rel_path: str) -> list[ParsedDependency]:
    deps: list[ParsedDependency] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    in_require_block = False
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("//", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and stripped == ")":
            in_require_block = False
            continue
        candidate = stripped.removeprefix("require ").strip() if stripped.startswith("require ") else (stripped if in_require_block else "")
        if not candidate:
            continue
        m = _GO_REQUIRE_LINE_RE.match(candidate)
        if m:
            mod_name, version = m.groups()
            deps.append(
                ParsedDependency(
                    ecosystem="Go",
                    name=mod_name,
                    version=version,
                    pinned=True,
                    rel_path=rel_path,
                    line=idx,
                    raw_spec=f"{mod_name} {version}",
                )
            )
    return deps


def _build_line_index(text: str) -> dict[str, int]:
    """Quick best-effort lookup mapping token substrings to their first line number."""
    index: dict[str, int] = {}
    for line_no, line in enumerate(text.splitlines(), start=1):
        for token in re.findall(r"[A-Za-z0-9_.\-@/]+", line):
            index.setdefault(token, line_no)
    return index
