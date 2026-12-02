"""Deterministic CVSS v3.1 Base Score calculator and CVSS v4.0 advisory parser."""

from __future__ import annotations

import math

from scaudit.normalize.schema import Severity

# FIRST.org CVSS v3.1 Base metric numeric weights
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _roundup_1(val: float) -> float:
    return math.ceil(round(val * 100000) / 10000) / 10.0


def calculate_cvss31_base(vector: str) -> float:
    """Compute exact CVSS v3.1 Base Score from a `CVSS:3.1/...` vector string."""
    parts: dict[str, str] = {}
    for token in vector.split("/"):
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k] = v

    av = _AV.get(parts.get("AV", "N"), 0.85)
    ac = _AC.get(parts.get("AC", "L"), 0.77)
    scope = parts.get("S", "U")
    pr_map = _PR_CHANGED if scope == "C" else _PR_UNCHANGED
    pr = pr_map.get(parts.get("PR", "N"), 0.85)
    ui = _UI.get(parts.get("UI", "N"), 0.85)

    c = _CIA.get(parts.get("C", "N"), 0.0)
    i = _CIA.get(parts.get("I", "N"), 0.0)
    a = _CIA.get(parts.get("A", "N"), 0.0)

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0

    raw = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    return min(10.0, _roundup_1(raw))


_DEFAULT_CVSS_PROFILES: dict[str, tuple[str, str]] = {
    "command-injection": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.",
    ),
    "code-injection": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS v3.1: Dynamic code evaluation allows arbitrary code execution on the server.",
    ),
    "insecure-deserialization": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS v3.1: Untrusted object deserialization typically yields remote code execution.",
    ),
    "sql-injection": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.",
    ),
    "hardcoded-secret": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "CVSS v3.1: Embedded credentials grant direct unauthorized access to protected services/data.",
    ),
    "path-traversal": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "CVSS v3.1: Unvalidated file paths expose arbitrary readable/writable filesystem resources.",
    ),
    "ssrf": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
        "CVSS v3.1: Server-side requests can pivot into internal network services or cloud metadata.",
    ),
    "xss": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "CVSS v3.1: Reflected/stored script execution impacts victim browser sessions on user interaction.",
    ),
    "tls-verification-disabled": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "CVSS v3.1: Disabled TLS verification enables active on-path interception and tampering.",
    ),
    "xxe": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
        "CVSS v3.1: External XML entities enable local file disclosure and SSRF.",
    ),
    "debug-enabled": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "CVSS v3.1: Active interactive debuggers expose internal state and potential remote execution.",
    ),
    "weak-crypto": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS v3.1: Broken hash/cipher primitives weaken password and signature confidentiality.",
    ),
    "weak-randomness": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "CVSS v3.1: Predictable PRNG output weakens security tokens or session identifiers.",
    ),
    "insecure-temp-file": (
        "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
        "CVSS v3.1: Predictable temporary paths permit local TOCTOU symlink race attacks.",
    ),
    "security-misconfiguration": (
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L",
        "CVSS v3.1: Over-privileged container/service configuration expands blast radius upon compromise.",
    ),
    "memory-safety": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS v3.1: Unbounded memory copy risks crash or control-flow hijack.",
    ),
    "vulnerable-dependency": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "CVSS v3.1: Known vulnerable package version exposes inherited security flaws.",
    ),
    "unpinned-dependency": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.",
    ),
}

_SEVERITY_FALLBACK_VECTORS: dict[Severity, str] = {
    Severity.CRITICAL: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    Severity.HIGH: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    Severity.MEDIUM: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    Severity.LOW: "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
    Severity.INFO: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
}


def resolve_cvss(
    *,
    vuln_family: str,
    severity: Severity,
    existing_version: str = "",
    existing_score: float = 0.0,
    existing_vector: str = "",
) -> tuple[str, float, str, str]:
    """Return `(cvss_version, cvss_score, cvss_vector, justification)`."""
    if existing_vector.startswith("CVSS:4.0"):
        score = existing_score if existing_score > 0 else _approx_score_from_severity(severity)
        return (
            "4.0",
            score,
            existing_vector,
            f"CVSS v4.0 vector supplied by upstream OSV advisory (severity: {severity.value}).",
        )

    if existing_vector.startswith("CVSS:3."):
        score = existing_score if existing_score > 0 else calculate_cvss31_base(existing_vector)
        return (
            "3.1",
            score,
            existing_vector,
            f"CVSS v3.1 score computed from upstream vector (severity: {severity.value}).",
        )

    if vuln_family in _DEFAULT_CVSS_PROFILES:
        vector, justification = _DEFAULT_CVSS_PROFILES[vuln_family]
        return "3.1", calculate_cvss31_base(vector), vector, justification

    fallback_vec = _SEVERITY_FALLBACK_VECTORS[severity]
    return (
        existing_version or "3.1",
        calculate_cvss31_base(fallback_vec),
        fallback_vec,
        f"CVSS v3.1 baseline estimate derived from {severity.value} severity class.",
    )


def _approx_score_from_severity(severity: Severity) -> float:
    return {
        Severity.CRITICAL: 9.4,
        Severity.HIGH: 7.8,
        Severity.MEDIUM: 5.5,
        Severity.LOW: 3.1,
        Severity.INFO: 0.0,
    }[severity]
