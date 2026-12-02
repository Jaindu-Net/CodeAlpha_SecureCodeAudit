"""OWASP Top 10:2025 risk categories and CWE mappings (with 2021 alias cross-references)."""

from __future__ import annotations

OWASP_2025_CATEGORIES: dict[str, tuple[str, str]] = {
    "A01:2025": (
        "Broken Access Control",
        "Restrictions on authenticated users are not properly enforced (includes SSRF).",
    ),
    "A02:2025": (
        "Security Misconfiguration",
        "Insecure default configurations, active debug modes, overly permissive privileges, or exposed headers.",
    ),
    "A03:2025": (
        "Software Supply Chain Failures",
        "Vulnerable, outdated, unpinned, or compromised third-party packages and build pipelines.",
    ),
    "A04:2025": (
        "Cryptographic Failures",
        "Weak hashing/encryption algorithms, hardcoded cryptographic keys, or disabled TLS certificate checks.",
    ),
    "A05:2025": (
        "Injection",
        "Untrusted input concatenated or evaluated in SQL, OS shells, code interpreters, templates, or DOM.",
    ),
    "A06:2025": (
        "Insecure Design",
        "Missing security controls or unsafe design patterns (e.g., unbounded memory copies, weak randomness).",
    ),
    "A07:2025": (
        "Authentication Failures",
        "Broken credential validation, hardcoded credentials, or flawed session/token handling.",
    ),
    "A08:2025": (
        "Software or Data Integrity Failures",
        "Insecure deserialization or trusting unsigned/unverified serialized data and artifacts.",
    ),
    "A09:2025": (
        "Security Logging & Alerting Failures",
        "Insufficient logging, monitoring, or alerting to detect and investigate abuse.",
    ),
    "A10:2025": (
        "Mishandling of Exceptional Conditions",
        "Swallowed exceptions, fail-open error paths, or leaking stack traces and internal state.",
    ),
}

# Maps canonical CWE ID -> (OWASP Top 10:2025 ID, legacy OWASP Top 10:2021 alias)
CWE_TO_OWASP: dict[str, tuple[str, str]] = {
    "CWE-22": ("A01:2025", "A01:2021"),
    "CWE-23": ("A01:2025", "A01:2021"),
    "CWE-284": ("A01:2025", "A01:2021"),
    "CWE-352": ("A01:2025", "A01:2021"),
    "CWE-639": ("A01:2025", "A01:2021"),
    "CWE-862": ("A01:2025", "A01:2021"),
    "CWE-863": ("A01:2025", "A01:2021"),
    "CWE-918": ("A01:2025", "A10:2021"),  # SSRF merged into A01 in OWASP 2025
    "CWE-16": ("A02:2025", "A05:2021"),
    "CWE-215": ("A02:2025", "A05:2021"),
    "CWE-250": ("A02:2025", "A05:2021"),
    "CWE-276": ("A02:2025", "A05:2021"),
    "CWE-489": ("A02:2025", "A05:2021"),
    "CWE-611": ("A02:2025", "A05:2021"),
    "CWE-732": ("A02:2025", "A05:2021"),
    "CWE-942": ("A02:2025", "A05:2021"),
    "CWE-1104": ("A03:2025", "A06:2021"),
    "CWE-1395": ("A03:2025", "A06:2021"),
    "CWE-829": ("A03:2025", "A08:2021"),
    "CWE-295": ("A04:2025", "A02:2021"),
    "CWE-319": ("A04:2025", "A02:2021"),
    "CWE-326": ("A04:2025", "A02:2021"),
    "CWE-327": ("A04:2025", "A02:2021"),
    "CWE-328": ("A04:2025", "A02:2021"),
    "CWE-330": ("A04:2025", "A02:2021"),
    "CWE-78": ("A05:2025", "A03:2021"),
    "CWE-79": ("A05:2025", "A03:2021"),
    "CWE-89": ("A05:2025", "A03:2021"),
    "CWE-94": ("A05:2025", "A03:2021"),
    "CWE-95": ("A05:2025", "A03:2021"),
    "CWE-119": ("A06:2025", "A04:2021"),
    "CWE-120": ("A06:2025", "A04:2021"),
    "CWE-125": ("A06:2025", "A04:2021"),
    "CWE-242": ("A06:2025", "A04:2021"),
    "CWE-377": ("A06:2025", "A04:2021"),
    "CWE-416": ("A06:2025", "A04:2021"),
    "CWE-787": ("A06:2025", "A04:2021"),
    "CWE-259": ("A07:2025", "A07:2021"),
    "CWE-287": ("A07:2025", "A07:2021"),
    "CWE-798": ("A07:2025", "A07:2021"),
    "CWE-502": ("A08:2025", "A08:2021"),
    "CWE-345": ("A08:2025", "A08:2021"),
    "CWE-532": ("A09:2025", "A09:2021"),
    "CWE-778": ("A09:2025", "A09:2021"),
    "CWE-390": ("A10:2025", "A04:2021"),
    "CWE-391": ("A10:2025", "A04:2021"),
    "CWE-703": ("A10:2025", "A04:2021"),
    "CWE-755": ("A10:2025", "A04:2021"),
}

_FAMILY_FALLBACK_OWASP: dict[str, tuple[str, str]] = {
    "sql-injection": ("A05:2025", "A03:2021"),
    "command-injection": ("A05:2025", "A03:2021"),
    "code-injection": ("A05:2025", "A03:2021"),
    "xss": ("A05:2025", "A03:2021"),
    "path-traversal": ("A01:2025", "A01:2021"),
    "tarfile-traversal": ("A01:2025", "A01:2021"),
    "ssrf": ("A01:2025", "A10:2021"),
    "xxe": ("A02:2025", "A05:2021"),
    "insecure-deserialization": ("A08:2025", "A08:2021"),
    "hardcoded-secret": ("A07:2025", "A07:2021"),
    "weak-crypto": ("A04:2025", "A02:2021"),
    "weak-randomness": ("A04:2025", "A02:2021"),
    "tls-verification-disabled": ("A04:2025", "A02:2021"),
    "debug-enabled": ("A02:2025", "A05:2021"),
    "security-misconfiguration": ("A02:2025", "A05:2021"),
    "vulnerable-dependency": ("A03:2025", "A06:2021"),
    "unpinned-dependency": ("A03:2025", "A06:2021"),
    "except-pass": ("A10:2025", "A04:2021"),
    "except-continue": ("A10:2025", "A04:2021"),
    "memory-safety": ("A06:2025", "A04:2021"),
}


def resolve_owasp(cwe_id: str, vuln_family: str, existing_hint: str = "") -> tuple[str, str]:
    """Return `(owasp_2025_label, owasp_2021_alias)` for a finding."""
    norm_cwe = cwe_id.strip().upper()
    if norm_cwe in CWE_TO_OWASP:
        cat25, cat21 = CWE_TO_OWASP[norm_cwe]
        name25 = OWASP_2025_CATEGORIES[cat25][0]
        return f"{cat25} - {name25}", cat21

    if vuln_family in _FAMILY_FALLBACK_OWASP:
        cat25, cat21 = _FAMILY_FALLBACK_OWASP[vuln_family]
        name25 = OWASP_2025_CATEGORIES[cat25][0]
        return f"{cat25} - {name25}", cat21

    if existing_hint and "2025" in existing_hint:
        return existing_hint, ""
    return "A06:2025 - Insecure Design", "A04:2021"
