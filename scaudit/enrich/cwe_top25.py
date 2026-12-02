"""2025 MITRE CWE Top 25 catalog and extended CWE metadata lookup."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CweInfo:
    """Metadata for a Common Weakness Enumeration entry."""

    cwe_id: str
    name: str
    top25_2025_rank: int | None = None


CWE_CATALOG: dict[str, CweInfo] = {
    "CWE-79": CweInfo("CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)", 1),
    "CWE-89": CweInfo("CWE-89", "Improper Neutralization of Special Elements in an SQL Command (SQLi)", 2),
    "CWE-352": CweInfo("CWE-352", "Cross-Site Request Forgery (CSRF)", 3),
    "CWE-862": CweInfo("CWE-862", "Missing Authorization", 4),
    "CWE-787": CweInfo("CWE-787", "Out-of-bounds Write", 5),
    "CWE-22": CweInfo("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", 6),
    "CWE-416": CweInfo("CWE-416", "Use After Free", 7),
    "CWE-125": CweInfo("CWE-125", "Out-of-bounds Read", 8),
    "CWE-78": CweInfo("CWE-78", "Improper Neutralization of Special Elements in an OS Command (OS Command Injection)", 9),
    "CWE-94": CweInfo("CWE-94", "Improper Control of Generation of Code (Code Injection)", 10),
    "CWE-502": CweInfo("CWE-502", "Deserialization of Untrusted Data", 13),
    "CWE-918": CweInfo("CWE-918", "Server-Side Request Forgery (SSRF)", 19),
    "CWE-798": CweInfo("CWE-798", "Use of Hard-coded Credentials", 18),
    "CWE-287": CweInfo("CWE-287", "Improper Authentication", 14),
    "CWE-434": CweInfo("CWE-434", "Unrestricted Upload of File with Dangerous Type", 12),
    "CWE-269": CweInfo("CWE-269", "Improper Privilege Management", 16),
    "CWE-95": CweInfo("CWE-95", "Improper Neutralization of Directives in Dynamically Evaluated Code (Eval Injection)"),
    "CWE-120": CweInfo("CWE-120", "Buffer Copy without Checking Size of Input (Classic Buffer Overflow)"),
    "CWE-215": CweInfo("CWE-215", "Insertion of Sensitive Information Into Debugging Code"),
    "CWE-250": CweInfo("CWE-250", "Execution with Unnecessary Privileges"),
    "CWE-295": CweInfo("CWE-295", "Improper Certificate Validation"),
    "CWE-327": CweInfo("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"),
    "CWE-328": CweInfo("CWE-328", "Use of Weak Hash"),
    "CWE-330": CweInfo("CWE-330", "Use of Insufficiently Random Values"),
    "CWE-377": CweInfo("CWE-377", "Insecure Temporary File"),
    "CWE-489": CweInfo("CWE-489", "Active Debug Code"),
    "CWE-611": CweInfo("CWE-611", "Improper Restriction of XML External Entity Reference (XXE)"),
    "CWE-703": CweInfo("CWE-703", "Improper Check or Handling of Exceptional Conditions"),
    "CWE-755": CweInfo("CWE-755", "Improper Handling of Exceptional Conditions"),
    "CWE-1104": CweInfo("CWE-1104", "Use of Unmaintained or Unpinned Third-Party Components"),
    "CWE-1395": CweInfo("CWE-1395", "Dependency on Vulnerable Third-Party Component"),
}


def lookup_cwe(cwe_id: str) -> CweInfo | None:
    """Look up CWE name and 2025 Top-25 rank if cataloged."""
    if not cwe_id:
        return None
    return CWE_CATALOG.get(cwe_id.strip().upper())
