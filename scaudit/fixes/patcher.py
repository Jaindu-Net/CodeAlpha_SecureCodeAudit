"""Unified diff patch generator (`--dry-run` default) and explicit `--apply` applier."""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from pathlib import Path

from scaudit.fixes.templates import suggest_line_replacement
from scaudit.normalize.schema import Finding, ScanResult, TriageStatus


@dataclass(frozen=True, slots=True)
class PatchSuggestion:
    """Suggested unified diff for one finding or file."""

    finding_id: str
    rel_path: str
    line: int
    rationale: str
    unified_diff: str
    original_line: str
    replacement_line: str


def generate_patch_for_finding(
    finding: Finding,
    target_root: Path | None = None,
) -> PatchSuggestion | None:
    """Build a unified diff preview from disk source (or masked snippet fallback)."""
    if finding.triage_status in {TriageStatus.FALSE_POSITIVE, TriageStatus.ACCEPTED_RISK}:
        return None

    rel = finding.location.rel_path
    line_no = finding.location.start_line
    original_line: str | None = None
    file_lines: list[str] | None = None

    if target_root is not None:
        fpath = (target_root / rel).resolve()
        if fpath.is_relative_to(target_root.resolve()) and fpath.is_file():
            try:
                file_lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                if 1 <= line_no <= len(file_lines):
                    original_line = file_lines[line_no - 1].rstrip("\r\n")
            except OSError:
                file_lines = None

    if original_line is None and finding.location.snippet_masked:
        for raw_line in finding.location.snippet_masked.splitlines():
            prefix = f"{line_no}: "
            if raw_line.startswith(prefix):
                original_line = raw_line[len(prefix) :]
                break

    if original_line is None:
        return None

    res = suggest_line_replacement(original_line, finding)
    if res is None:
        return None
    replacement_line, rationale = res

    if file_lines is not None and 1 <= line_no <= len(file_lines):
        ending = "\r\n" if file_lines[line_no - 1].endswith("\r\n") else ("\n" if file_lines[line_no - 1].endswith("\n") else "")
        updated_lines = list(file_lines)
        updated_lines[line_no - 1] = replacement_line + ending
        diff_lines = list(
            difflib.unified_diff(
                file_lines,
                updated_lines,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                n=2,
            )
        )
    else:
        diff_lines = list(
            difflib.unified_diff(
                [original_line + "\n"],
                [replacement_line + "\n"],
                fromfile=f"a/{rel}:{line_no}",
                tofile=f"b/{rel}:{line_no}",
                n=1,
            )
        )

    return PatchSuggestion(
        finding_id=finding.id,
        rel_path=rel,
        line=line_no,
        rationale=rationale,
        unified_diff="".join(diff_lines),
        original_line=original_line,
        replacement_line=replacement_line,
    )


def generate_patches_for_scan(
    scan: ScanResult,
    target_root: Path | None = None,
) -> list[PatchSuggestion]:
    """Generate all deterministic patch suggestions for active findings in a scan."""
    patches: list[PatchSuggestion] = []
    for finding in scan.findings:
        patch = generate_patch_for_finding(finding, target_root=target_root)
        if patch is not None:
            patches.append(patch)
    return patches


def apply_patches(target_root: Path, patches: list[PatchSuggestion]) -> list[str]:
    """Apply generated line replacements ONLY when explicitly confirmed by caller."""
    resolved_root = target_root.resolve()
    applied_files: list[str] = []

    by_file: dict[str, list[PatchSuggestion]] = {}
    for p in patches:
        by_file.setdefault(p.rel_path, []).append(p)

    for rel_path, file_patches in by_file.items():
        fpath = (resolved_root / rel_path).resolve()
        if not fpath.is_relative_to(resolved_root) or not fpath.is_file() or fpath.is_symlink():
            continue
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        changed = False
        for patch in file_patches:
            idx = patch.line - 1
            if 0 <= idx < len(lines) and lines[idx].rstrip("\r\n") == patch.original_line:
                ending = "\r\n" if lines[idx].endswith("\r\n") else ("\n" if lines[idx].endswith("\n") else "")
                lines[idx] = patch.replacement_line + ending
                changed = True
        if changed:
            fpath.write_text("".join(lines), encoding="utf-8")
            applied_files.append(rel_path)

    return applied_files
