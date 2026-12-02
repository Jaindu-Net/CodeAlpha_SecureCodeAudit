"""Deterministic safe patch suggestion generators (dry-run by default)."""

from __future__ import annotations

from scaudit.fixes.patcher import PatchSuggestion, apply_patches, generate_patches_for_scan

__all__ = ["PatchSuggestion", "apply_patches", "generate_patches_for_scan"]
