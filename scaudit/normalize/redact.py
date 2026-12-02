"""Centralized secret masking and log/snippet redaction utilities.

All detected secret literals, credentials in URIs, PEM private keys, and known
API token formats are masked before writing to logs, SQLite, UI payloads, or reports.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)

_URL_CREDS_RE = re.compile(
    r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@\"']+?:)(?!\[REDACTED\])([^@\s\"']+)(@)"
)

_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16,}"
    r"|ASIA[0-9A-Z]{16,}"
    r"|AIza[0-9A-Za-z\-_]{20,}"
    r"|sk_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z\-]{10,}"
    r"|glpat-[A-Za-z0-9_\-]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_\-]{20,}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r")\b"
)

_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)"
    r"([A-Za-z0-9_]*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|"
    r"private_?key|client_?secret|signing_?key)[A-Za-z0-9_]*\s*[:=]\s*[\"'])"
    r"(?!\[REDACTED\])"
    r"([^\"'\r\n]{4,})"
    r"([\"'])"
)


def mask_literal(secret: str) -> str:
    """Return an irreversible masked representation of a secret literal."""
    if not secret:
        return "[REDACTED]"
    if secret.startswith("[REDACTED") or "***" in secret:
        return secret
    if len(secret) < 16:
        return "[REDACTED]"
    return f"{secret[:4]}***{secret[-2:]}"


def _mask_token_match(match: re.Match[str]) -> str:
    return mask_literal(match.group(0))


def _mask_kv_match(match: re.Match[str]) -> str:
    prefix, value, suffix = match.group(1), match.group(2), match.group(3)
    return f"{prefix}{mask_literal(value)}{suffix}"


def redact_text(text: str, extra_literals: Iterable[str] = ()) -> str:
    """Mask known secrets, private keys, URI passwords, and explicit literals in text."""
    if not text:
        return text

    result = text

    # Replace longest explicit detected literals first so partial substrings don't leak.
    literals = sorted(
        {lit for lit in extra_literals if lit and len(lit) >= 4},
        key=len,
        reverse=True,
    )
    for literal in literals:
        if literal in result:
            result = result.replace(literal, mask_literal(literal))

    result = _PEM_KEY_RE.sub("[REDACTED PRIVATE KEY]", result)
    result = _URL_CREDS_RE.sub(r"\1[REDACTED]\3", result)
    result = _KNOWN_TOKEN_RE.sub(_mask_token_match, result)
    result = _KEY_VALUE_SECRET_RE.sub(_mask_kv_match, result)
    return result
