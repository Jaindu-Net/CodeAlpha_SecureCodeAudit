"""Zero-execution dependency vulnerability scanner backed by Google OSV Batch API."""

from __future__ import annotations

import time
from pathlib import Path

import httpx

from scaudit.analyzers.base import RawFinding, ToolExecutionResult, read_snippet_context
from scaudit.config import AppConfig
from scaudit.core.inventory import InventoryResult
from scaudit.core.manifests import ParsedDependency, parse_manifests
from scaudit.normalize.schema import Confidence, Severity, ToolStatus
from scaudit.storage.repository import ScanRepository

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"


def _severity_from_osv_vuln(vuln: dict) -> tuple[Severity, str, float | None, str]:
    """Extract CVSS version/score/vector and map to canonical Severity."""
    cvss_version = ""
    cvss_vector = ""
    cvss_score: float | None = None

    for sev_entry in vuln.get("severity", []) or []:
        stype = str(sev_entry.get("type", ""))
        vec = str(sev_entry.get("score", ""))
        if stype == "CVSS_V4" or vec.startswith("CVSS:4.0"):
            cvss_version = "4.0"
            cvss_vector = vec
            break
        if stype == "CVSS_V3" or vec.startswith("CVSS:3."):
            cvss_version = "3.1"
            cvss_vector = vec

    db_spec = vuln.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity", "")).upper()
    if isinstance(db_spec.get("cvss"), dict):
        maybe_score = db_spec["cvss"].get("score")
        if isinstance(maybe_score, (int, float)):
            cvss_score = float(maybe_score)

    sev_map = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MODERATE": Severity.MEDIUM,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    severity = sev_map.get(raw_sev, Severity.MEDIUM)
    return severity, cvss_version, cvss_score, cvss_vector


def _extract_fixed_version(vuln: dict, pkg_name: str) -> str:
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if pkg.get("name", "").lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    return str(ev["fixed"])
    return ""


def _extract_cwe(vuln: dict) -> str:
    db_spec = vuln.get("database_specific") or {}
    cwes = db_spec.get("cwe_ids") or []
    if cwes:
        return str(cwes[0]).upper()
    return "CWE-1395"


class DepsAdapter:
    """Static manifest parser + OSV advisory lookup (skips cleanly in --offline mode)."""

    name = "deps"
    supports_offline = False

    def __init__(self, osv_cache_ttl_seconds: int | None = None) -> None:
        self.cache_ttl = osv_cache_ttl_seconds or AppConfig().osv_cache_ttl_seconds

    def check_available(self) -> tuple[bool, str, str]:
        return True, "static-manifest + OSV API v1", ""

    def run(
        self,
        scan_root: Path,
        inventory: InventoryResult,
        *,
        timeout_s: int,
        offline: bool,
        repo: ScanRepository | None = None,
    ) -> ToolExecutionResult:
        t0 = time.perf_counter()
        _, version_str, _ = self.check_available()

        if offline:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="Skipped dependency vulnerability scan (--offline mode).",
            )

        if not inventory.manifest_rel_paths:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="No dependency manifests or lockfiles detected.",
            )

        parsed = parse_manifests(scan_root, inventory.manifest_rel_paths)
        if not parsed:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="No dependencies found inside detected manifests.",
            )

        findings: list[RawFinding] = []
        pinned_deps: list[ParsedDependency] = []
        for dep in parsed:
            if dep.pinned and dep.version:
                pinned_deps.append(dep)
            else:
                findings.append(
                    RawFinding(
                        tool_name=self.name,
                        rule_id="deps.unpinned-specifier",
                        title=f"Unpinned dependency '{dep.name}' cannot be verified statically",
                        vuln_family="unpinned-dependency",
                        severity=Severity.INFO,
                        confidence=Confidence.LOW,
                        rel_path=dep.rel_path,
                        start_line=dep.line,
                        end_line=dep.line,
                        snippet_masked=read_snippet_context(scan_root, dep.rel_path, dep.line, dep.line, context_lines=1),
                        cwe_id="CWE-1104",
                        owasp_hint="A03:2025",
                        description=(
                            f"Dependency '{dep.raw_spec}' in {dep.rel_path} uses a non-exact version specifier. "
                            "SecureCodeAudit never executes setup.py/pip resolution on untrusted targets; pin exact versions or include a lockfile."
                        ),
                        package_name=dep.name,
                        package_version=dep.version or "unpinned",
                    )
                )

        if not pinned_deps:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SUCCESS,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                findings=findings,
            )

        try:
            vuln_map = self._query_osv_for_pinned(pinned_deps, timeout_s=min(timeout_s, 30), repo=repo)
        except httpx.HTTPError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.FAILED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                findings=findings,
                error_message=f"OSV API lookup failed (network error; retry with --offline): {exc}",
            )

        for dep in pinned_deps:
            cache_key = f"{dep.ecosystem}:{dep.name.lower()}:{dep.version}"
            for vuln in vuln_map.get(cache_key, []):
                vuln_id = str(vuln.get("id", "OSV-UNKNOWN"))
                aliases = [str(a) for a in (vuln.get("aliases") or [])]
                cve = next((a for a in aliases if a.startswith("CVE-")), vuln_id)
                severity, cvss_ver, cvss_score, cvss_vec = _severity_from_osv_vuln(vuln)
                fixed_ver = _extract_fixed_version(vuln, dep.name)
                summary = str(vuln.get("summary") or vuln.get("details") or f"Known vulnerability {cve}")
                cwe_id = _extract_cwe(vuln)

                findings.append(
                    RawFinding(
                        tool_name=self.name,
                        rule_id=f"osv.{vuln_id}",
                        title=f"Vulnerable dependency {dep.name}=={dep.version} ({cve})",
                        vuln_family="vulnerable-dependency",
                        severity=severity,
                        confidence=Confidence.HIGH,
                        rel_path=dep.rel_path,
                        start_line=dep.line,
                        end_line=dep.line,
                        snippet_masked=read_snippet_context(scan_root, dep.rel_path, dep.line, dep.line, context_lines=1),
                        cwe_id=cwe_id,
                        owasp_hint="A03:2025",
                        cvss_version=cvss_ver,
                        cvss_score=cvss_score,
                        cvss_vector=cvss_vec,
                        description=summary[:600],
                        package_name=dep.name,
                        package_version=dep.version or "",
                        fixed_version=fixed_ver,
                        advisory_id=cve,
                    )
                )

        return ToolExecutionResult(
            tool_name=self.name,
            status=ToolStatus.SUCCESS,
            tool_version=version_str,
            duration_ms=int((time.perf_counter() - t0) * 1000),
            findings=findings,
        )

    def _query_osv_for_pinned(
        self,
        deps: list[ParsedDependency],
        *,
        timeout_s: int,
        repo: ScanRepository | None,
    ) -> dict[str, list[dict]]:
        unique_deps: dict[str, ParsedDependency] = {}
        for dep in deps:
            key = f"{dep.ecosystem}:{dep.name.lower()}:{dep.version}"
            unique_deps.setdefault(key, dep)

        results_by_key: dict[str, list[dict]] = {}
        uncached_keys: list[str] = []

        for key in unique_deps:
            if repo is not None:
                cached = repo.get_osv_cache(f"pkg:{key}", self.cache_ttl)
                if cached is not None:
                    results_by_key[key] = cached.get("vulns", [])
                    continue
            uncached_keys.append(key)

        if not uncached_keys:
            return results_by_key

        with httpx.Client(timeout=timeout_s) as client:
            for offset in range(0, len(uncached_keys), 100):
                batch_keys = uncached_keys[offset : offset + 100]
                queries = [
                    {
                        "package": {
                            "ecosystem": unique_deps[k].ecosystem,
                            "name": unique_deps[k].name,
                        },
                        "version": unique_deps[k].version,
                    }
                    for k in batch_keys
                ]
                resp = client.post(_OSV_BATCH_URL, json={"queries": queries})
                resp.raise_for_status()
                batch_results = resp.json().get("results", [])

                for key, item in zip(batch_keys, batch_results, strict=False):
                    vuln_stubs = item.get("vulns", []) or []
                    full_vulns: list[dict] = []
                    for stub in vuln_stubs[:10]:
                        vid = stub.get("id")
                        if not vid:
                            continue
                        full_vulns.append(self._fetch_vuln_detail(client, str(vid), repo=repo))
                    results_by_key[key] = full_vulns
                    if repo is not None:
                        repo.set_osv_cache(f"pkg:{key}", {"vulns": full_vulns})

        return results_by_key

    def _fetch_vuln_detail(
        self,
        client: httpx.Client,
        vuln_id: str,
        *,
        repo: ScanRepository | None,
    ) -> dict:
        if repo is not None:
            cached = repo.get_osv_cache(f"vuln:{vuln_id}", self.cache_ttl)
            if cached is not None:
                return cached
        resp = client.get(_OSV_VULN_URL.format(vuln_id=vuln_id))
        resp.raise_for_status()
        payload = resp.json()
        if repo is not None:
            repo.set_osv_cache(f"vuln:{vuln_id}", payload)
        return payload
