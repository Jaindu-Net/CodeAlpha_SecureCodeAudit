"""Rule-keyed deterministic single-line security remediation transformations."""

from __future__ import annotations

import re

from scaudit.normalize.schema import Finding

_YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(([^,)]+)\)")
_VERIFY_FALSE_RE = re.compile(r"\bverify\s*=\s*False\b")
_DEBUG_TRUE_RE = re.compile(r"\bdebug\s*=\s*True\b")
_HOST_ALL_RE = re.compile(r"""host\s*=\s*["']0\.0\.0\.0["']""")
_MKTEMP_RE = re.compile(r"\btempfile\.mktemp\s*\(([^)]*)\)")
_MD5_CALL_RE = re.compile(r"\bhashlib\.md5\s*\(")
_SHA1_CALL_RE = re.compile(r"\bhashlib\.sha1\s*\(")


def suggest_line_replacement(line: str, finding: Finding) -> tuple[str, str] | None:
    """Return `(patched_line, rationale)` for safe deterministic patterns, else None."""
    fam = finding.vuln_family

    if fam == "insecure-deserialization" and "yaml.load" in line and "SafeLoader" not in line:
        new_line = _YAML_LOAD_RE.sub(r"yaml.safe_load(\1)", line)
        if new_line != line:
            return new_line, "Replace unsafe yaml.load() with yaml.safe_load()."

    if fam == "tls-verification-disabled" and _VERIFY_FALSE_RE.search(line):
        new_line = _VERIFY_FALSE_RE.sub("verify=True", line)
        if new_line != line:
            return new_line, "Re-enable TLS certificate verification (verify=True)."

    if fam == "debug-enabled":
        new_line = line
        if _DEBUG_TRUE_RE.search(new_line):
            new_line = _DEBUG_TRUE_RE.sub("debug=False", new_line)
        if _HOST_ALL_RE.search(new_line):
            new_line = _HOST_ALL_RE.sub('host="127.0.0.1"', new_line)
        if new_line != line:
            return new_line, "Disable active debugger and bind to loopback 127.0.0.1."

    if fam == "insecure-temp-file" and _MKTEMP_RE.search(line):
        new_line = _MKTEMP_RE.sub("tempfile.NamedTemporaryFile(delete=False).name", line)
        if new_line != line:
            return new_line, "Replace TOCTOU-prone tempfile.mktemp() with NamedTemporaryFile."

    if fam == "weak-crypto":
        if _MD5_CALL_RE.search(line) and "usedforsecurity" not in line:
            return _MD5_CALL_RE.sub("hashlib.sha256(", line), "Upgrade MD5 digest to SHA-256 (review if password hashing needs Argon2/bcrypt)."
        if _SHA1_CALL_RE.search(line) and "usedforsecurity" not in line:
            return _SHA1_CALL_RE.sub("hashlib.sha256(", line), "Upgrade SHA-1 digest to SHA-256."

    if fam == "vulnerable-dependency" and finding.package_name and finding.fixed_version:
        pkg_re = re.compile(rf"^({re.escape(finding.package_name)}\s*==\s*)([^\s;#]+)", re.IGNORECASE)
        if pkg_re.search(line):
            new_line = pkg_re.sub(rf"\1{finding.fixed_version}", line)
            if new_line != line:
                return new_line, f"Pin {finding.package_name} to patched version {finding.fixed_version}."

    return None
