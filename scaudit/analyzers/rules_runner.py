"""Custom Semgrep rule pack test runner (`scaudit rules test`)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from scaudit.analyzers.base import run_tool_subprocess
from scaudit.analyzers.semgrep_adapter import _resolve_semgrep_binary, default_rules_dir


@dataclass(frozen=True, slots=True)
class RuleTestReport:
    """Summary of positive/negative custom Semgrep rule assertions."""

    passed: bool
    checks_run: int
    failures: list[str]
    raw_output: str = ""


def run_custom_rule_tests(rules_dir: Path | None = None, timeout_s: int = 60) -> RuleTestReport:
    """Execute `semgrep --test` on custom rules and test files in rules/."""
    target_dir = rules_dir or default_rules_dir()
    resolved = _resolve_semgrep_binary()
    if resolved is None:
        return RuleTestReport(
            passed=False,
            checks_run=0,
            failures=["Semgrep/Opengrep executable not found."],
        )
    exe_path, _ = resolved
    if not target_dir.exists():
        return RuleTestReport(
            passed=False,
            checks_run=0,
            failures=[f"Rules directory not found: {target_dir}"],
        )

    cmd = [
        exe_path,
        "--test",
        "--json",
        "--metrics=off",
        "--disable-version-check",
        str(target_dir),
    ]
    try:
        outcome = run_tool_subprocess(cmd, cwd=target_dir, timeout_s=timeout_s)
    except OSError as exc:
        return RuleTestReport(
            passed=False,
            checks_run=0,
            failures=[f"Failed to invoke Semgrep test runner: {exc}"],
        )

    if outcome.timed_out:
        return RuleTestReport(
            passed=False,
            checks_run=0,
            failures=[f"Rule tests timed out after {timeout_s}s."],
            raw_output=outcome.stderr,
        )

    try:
        data = json.loads(outcome.stdout)
    except json.JSONDecodeError:
        return RuleTestReport(
            passed=outcome.returncode == 0,
            checks_run=0,
            failures=[] if outcome.returncode == 0 else [outcome.stderr or outcome.stdout or "Unknown test failure"],
            raw_output=outcome.stdout or outcome.stderr,
        )

    failures: list[str] = []
    checks_run = 0
    results = data.get("results", {})
    if isinstance(results, dict):
        for rule_id, rule_res in results.items():
            if isinstance(rule_res, dict) and isinstance(rule_res.get("checks"), dict):
                for check_name, check_res in rule_res["checks"].items():
                    checks_run += 1
                    if isinstance(check_res, dict) and not check_res.get("passed", True):
                        failures.append(f"Rule test mismatch for {check_name}: {check_res}")
            else:
                checks_run += 1
                passed_flag = rule_res.get("passed", True) if isinstance(rule_res, dict) else True
                if not passed_flag:
                    failures.append(f"Rule test mismatch for {rule_id}: {rule_res}")

    for err in data.get("fixtest_results", []) or []:
        if isinstance(err, dict) and not err.get("passed", True):
            failures.append(f"Fixtest failed: {err}")

    if outcome.returncode != 0 and not failures:
        failures.append((outcome.stderr or f"Semgrep --test exited with {outcome.returncode}").strip())

    return RuleTestReport(
        passed=outcome.returncode == 0 and not failures,
        checks_run=checks_run,
        failures=failures,
        raw_output=outcome.stdout,
    )
