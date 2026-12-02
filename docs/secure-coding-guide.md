# Secure Coding Guide (Reference & Generated Sample)

This document pairs SecureCodeAudit's core Python/Web secure coding standards with a real guide generated automatically from our Vulpy audit findings (see `samples/vulpy-coding-guide.md`).

## Core Principles Applied Across This Audit

1. **Parameterize All SQL (`CWE-89`):** Never use `%`, `.format()`, f-strings, or `+` concatenation to insert values into SQL statements. Always pass bound parameters (`?`) and keep dynamic identifiers (table/sort names) behind strict static allowlists.
2. **Externalize & Hash Secrets (`CWE-798`, `CWE-256`):** Load `SECRET_KEY` and API credentials from environment variables or OS secret stores; generate ephemeral secrets with `secrets.token_urlsafe()` / `secrets.token_hex()` (never `random`); hash stored passwords with salted `hashlib.scrypt` or `Argon2id` and verify with `hmac.compare_digest`.
3. **Sign Sessions & Protect State Changes (`CWE-287`, `CWE-352`):** Never trust unsigned base64 cookies. Use HMAC-signed or server-backed sessions with `HttpOnly`, `SameSite=Lax|Strict`, and `Secure` (over HTTPS). Require `POST` + CSRF validation on state changes such as disabling MFA.
4. **Disable Debug & Avoid Predictable `/tmp` Paths (`CWE-489`, `CWE-377`):** Run production WSGI/ASGI servers with `debug=False` and avoid world-writable `/tmp/` paths or glob wildcards in auth lookups.
5. **Auto-Escape Templates & Bound Network Calls (`CWE-79`, `CWE-400`):** Never apply `| safe` to untrusted user strings in Jinja2 templates; specify explicit `timeout=` values on outbound HTTP requests.

> For a project-specific guide auto-generated directly from scan results, see [samples/vulpy-coding-guide.md](../samples/vulpy-coding-guide.md) or run `scaudit report <scan-id> --format guide`.
