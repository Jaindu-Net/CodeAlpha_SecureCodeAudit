# Real Security Audit Report — Vulpy, TrafficScope, SentinelIDS & Self-Audit

## 1. Executive Summary

To validate **SecureCodeAudit (`scaudit`)** end-to-end on real codebases, we audited:

1. **`fportantier/vulpy` (`bad/` directory)** — an open-source, intentionally vulnerable Python/Flask/SQLite web application (MIT License, pinned commit `5249cc8b05a1c37f6b2f757b1cf16a509c327122`), run strictly locally.
2. **`CodeAlpha_TrafficScope`** (`D:\CodeAlpha_TrafficScope`) — Python/JS packet inspection & flow analytics platform.
3. **`CodeAlpha_SentinelIDS`** (`D:\CodeAlpha_SentinelIDS`) — Windows host/network IDS & SOC correlation system.
4. **`SecureCodeAudit` (`scaudit/`)** — self-audit of this platform's own source code.

Across `vulpy/bad`, SecureCodeAudit assigned an initial **Grade F (5.6/100)** with **21 unique findings** (`9 High`, `8 Medium`, `3 Low`, `1 Info`), supplemented by **7 additional architectural/logic flaws** uncovered during manual OWASP Top 10:2025 / ASVS review. After writing **13 independent remediation fixes** (without consulting `vulpy/good/` beforehand), re-scanning `vulpy_remediated` raised the security score from **5.6 (F)** to **97.1 (A)** (`+91.5`, **20 findings fixed**). On `TrafficScope` and `SentinelIDS`, targeted fixes improved `TrafficScope` to **100.0 (Grade A, 52/52 tests green)** and eliminated dynamic table interpolation and `PRAGMA` f-strings in `SentinelIDS` (`35/35 tests green`).

---

## 2. Scope & Pinned Targets

| Target | Location / Commit | License | Files / LOC Analyzed |
| :--- | :--- | :--- | :--- |
| **Vulpy (`bad/`)** | `https://github.com/fportantier/vulpy` @ `5249cc8b05a1c37f6b2f757b1cf16a509c327122` (`bad/` only) | MIT | 35 files / 785 LOC (6 skipped) |
| **CodeAlpha_TrafficScope** | `D:\CodeAlpha_TrafficScope` (local git repo) | MIT | 74 files / 13,955 LOC |
| **CodeAlpha_SentinelIDS** | `D:\CodeAlpha_SentinelIDS` (local git repo) | MIT | 68 files / 8,166 LOC |
| **SecureCodeAudit** | `D:\CodeAlpha_SecureCodeAudit\scaudit` | MIT | 68 files / 7,979 LOC |

---

## 3. Vulpy (`bad/`) Baseline Findings & Tool Comparison Matrix

### 3.1 Tool Comparison Matrix vs. Manual Review Ground Truth (`vulpy/bad`)

Manual OWASP Top 10:2025 / ASVS inspection identified **28 distinct security issues** (18 syntactic/static issues + 10 architectural/template/logic issues) across `vulpy/bad`. The matrix below records what each analyzer detected vs. manual review:

| Vulnerability Class (Location) | CWE / OWASP 2025 | Bandit | Semgrep | Secrets | Python AST | Manual Review |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| SQL Injection (`db.py:19`, `db_init.py:20`, `libuser.py:12,25,53`) — **5 hits** | `CWE-89` / `A05:2025` | 5/5 | 5/5 | — | 5/5 | 5/5 |
| Flask `debug=True` (`vulpy.py:55`, `vulpy-ssl.py:29`) — **2 hits** | `CWE-489` / `A02:2025` | 2/2 | 2/2 | — | 2/2 | 2/2 |
| Hardcoded `SECRET_KEY` (`vulpy.py:16`, `vulpy-ssl.py:13`) — **2 hits** | `CWE-798` / `A07:2025` | 2/2 | — | 2/2 | — | 2/2 |
| Weak PRNG for API keys (`libapi.py:14`) | `CWE-330` / `A04:2025` | 1/1 | — | — | — | 1/1 |
| Predictable `/tmp/` paths (`api_post.py:6`, `libapi.py:16,20,33`, `vulpy-ssl.py:29`) — **5 hits** | `CWE-377` / `A06:2025` | 5/5 | — | — | — | 5/5 |
| Missing `requests` timeout (`api_list.py:10`, `api_post.py:16,30`) — **3 hits** | `CWE-400` / `A06:2025` | 3/3 | — | — | — | 3/3 |
| Swallowed exception in session parser (`libsession.py:21`) | `CWE-703` / `A10:2025` | 1/1 | — | — | — | 1/1 |
| Subprocess without explicit `shell=False` (`brute.py:3,21`) | `CWE-78` / `A05:2025` | 2/2 | — | — | — | 1/1 (1 Info noise) |
| **Unsigned Base64 Session Cookie + Missing Cookie Flags** (`libsession.py`) | `CWE-287` / `A07:2025` | Missed | Missed | Missed | Missed | **Found** |
| **Plaintext Passwords Stored & Compared** (`db_init.py`, `libuser.py`) | `CWE-256` / `A04:2025` | Missed | Missed | Missed | Missed | **Found** |
| **Stored XSS via `\| safe` Jinja Filter** (`templates/posts.view.html`) | `CWE-79` / `A05:2025` | Missed | Missed | Missed | Missed | **Found** |
| **Glob Wildcard API Key Auth Bypass (`X-APIKEY: *`)** (`libapi.py:33`) | `CWE-287` / `A01:2025` | Missed | Missed | Missed | Missed | **Found** |
| **Missing Login Check on `/user/chpasswd` & Stub Complexity** (`mod_user.py`, `libuser.py`) | `CWE-862` / `A01:2025` | Missed | Missed | Missed | Missed | **Found** |
| **State-Changing MFA Disable via HTTP `GET` / Missing CSRF** (`mod_mfa.py`) | `CWE-352` / `A01:2025` | Missed | Missed | Missed | Missed | **Found** |
| **SQLite `set_trace_callback(print)` Credential Logging** (`libuser.py`, `libmfa.py`, `libposts.py`) | `CWE-532` / `A09:2025` | Missed | Missed | Missed | Missed | **Found** |

### 3.2 Honest False-Positive Tally

| Project | Total Findings Reviewed | Confirmed True/Valid Findings | False Positives / Benign Noise | Notes on False Positives Observed |
| :--- | :---: | :---: | :---: | :--- |
| **Vulpy (`bad/`)** | 21 | 19 | **2** (`brute.py:3` import `subprocess`, `brute.py:21` safe list-arg `subprocess.run`) | `brute.py` uses an argument list without `shell=True`, making `CWE-78` Info/Low conservative noise. |
| **TrafficScope (Initial -> Tuned)** | 158 -> 24 | 1 (`capturer.py:264`) | **1** High initial FP (`dashboard.js:896` regex `.exec()`), **15** test/internal `assert` Info rows | Fixing Semgrep `scaudit.js.child-process-exec` and filtering `B101` in `tests/` eliminated the JS RegExp FP and 130+ test `assert` lines! |
| **SentinelIDS (Post-Fix)** | 38 | 3 real + 11 unpinned dep advisories | **24** conservative warnings (`3` static SQL helper clauses in `repository.py`, `4` `"0.0.0.0"` IP literal constants in `normalizer.py`, `2` test `"0.0.0.0"` assertions, `15` `assert`/mock-URL warnings) | `normalizer.py` uses `"0.0.0.0"` as a fallback IP literal, not a server socket bind; `simulate_attacks.py` enforces `validate_lab_target()` before `urlopen`. |
| **SecureCodeAudit (`scaudit/`)** | 11 | 0 exploitable bugs | **11** defensive/pattern FPs (`3` allowlisted SQL `IN (?)` / `ORDER BY` queries in `repository.py`, `2` intentional `Markup()` helpers in `web/app.py`, `1` `"hardcoded-secret": "CWE-798"` dict entry in `mappers.py`, `1` `host == "0.0.0.0"` detection string in `ast_python.py`, `4` subprocess/md5-for-fingerprint wrappers) | Dogfooding `scaudit/` directly revealed an `innerHTML` cleanup (`sse.js:20`) and a Chart.js vendor FP that we fixed immediately. |

---

## 4. Verified Fixes & Before/After Proof

### 4.1 Vulpy (`bad/` -> `vulpy_remediated`) — 13 Verified Fixes

Before inspecting `vulpy/good/`, we wrote and verified 13 security fixes in `%TEMP%\vulpy_remediated`:

1. **`db.py:19` (`CWE-89`):** Replaced `%` formatting with parameterized `executemany(..., (?, ?, ?))` and salted `scrypt` password hashes.
2. **`db_init.py:20` (`CWE-89`, `CWE-256`):** Parameterized `INSERT` and replaced hardcoded plaintext passwords (`SuperSecret`, `123123123`, `12345678`) with env-seeded `scrypt` hashes.
3. **`libuser.py:12` (`CWE-89`, `CWE-256`, `CWE-532`):** Parameterized `login()` SQL, added `hmac.compare_digest` `scrypt` verification, removed `set_trace_callback(print)`.
4. **`libuser.py:25` (`CWE-89`):** Parameterized `create()` SQL and stored salted `scrypt` password hash.
5. **`libuser.py:53` & `mod_user.py` (`CWE-89`, `CWE-862`):** Parameterized `password_change()`, enforced 10+ char mixed complexity, added authentication and current-password checks on `/user/chpasswd`.
6. **`vulpy.py:16` & `vulpy-ssl.py:13` (`CWE-798`):** Replaced hardcoded `SECRET_KEY = 'aaaaaaa'` with `os.environ.get("VULPY_SECRET_KEY") or secrets.token_hex(32)`.
7. **`vulpy.py:55` & `vulpy-ssl.py:29` (`CWE-489`, `CWE-377`):** Set `debug=False`, bound `127.0.0.1`, moved TLS cert paths out of `/tmp/` to env-configured paths.
8. **`libapi.py:14,16,20,33` (`CWE-330`, `CWE-377`, `CWE-287`):** Replaced `random.getrandbits` with `secrets.token_urlsafe(32)`, eliminated `/tmp/` key files and the `X-APIKEY: *` glob wildcard bypass by storing SHA-256 key hashes in SQLite `api_keys` verified via `hmac.compare_digest`.
9. **`libsession.py:5-24` (`CWE-287`, `CWE-703`):** Added HMAC-SHA256 session cookie signing with `HttpOnly` + `SameSite=Lax` and explicit exception logging.
10. **`api_list.py:10` & `api_post.py:6,16,30` (`CWE-400`, `CWE-377`):** Added `timeout=10` to all `requests` calls and moved key file out of `/tmp/`.
11. **`templates/posts.view.html` (`CWE-79`):** Removed `| safe` filter on user posts so Jinja2 auto-escapes HTML.
12. **`mod_mfa.py` (`CWE-352`):** Changed `/mfa/disable` from `GET` to `POST`.
13. **`libmfa.py` & `libposts.py` (`CWE-532`):** Removed `set_trace_callback(print)` SQL query tracing.

**Before / After Proof (`scaudit compare scn_b3f11e9bdb71 scn_5c864e8b2126`):**

- **Before (`samples/vulpy-bad-before.md`):** Grade **F** (`5.6 / 100`) — `9 High`, `8 Medium`, `3 Low`, `1 Info`
- **After (`samples/vulpy-bad-after.md`):** Grade **A** (`97.1 / 100`) — `0 High`, `0 Medium`, `1 Low`, `1 Info`
- **Delta (`samples/vulpy-compare.txt`):** **+91.5 points**, **20 findings fixed**, `1` benign `Info`/`Low` remaining (`brute.py`)

### 4.2 Post-Fix Learning Comparison vs. `vulpy/good/`

After completing our fixes and running `scaudit compare`, we reviewed `vulpy/good/` as a learning check:

- `vulpy/good/` introduced Fernet encryption (`libsession.py`) and PyJWT (`libapi.py`), **but left hardcoded keys in source code** (`secret = 'MYSUPERSECRETKEY'`, `key = 'JHtM1wEt...'`, `SECRET_KEY = '123aa8a9...'`, `vulpy-ssl.py` `debug=True`, `set_trace_callback(print)`).
- Our own fixes avoided hardcoded keys via `os.environ` + `secrets` CSPRNG fallbacks, verified session integrity with `hmac.compare_digest`, hashed API keys in SQLite rather than plain files/keys, and eliminated `set_trace_callback` leaks.

### 4.3 `CodeAlpha_TrafficScope` & `CodeAlpha_SentinelIDS` Hardening

| Project | Fix Applied | Verification Proof | Before -> After Score |
| :--- | :--- | :--- | :--- |
| **TrafficScope** | Replaced silent `except Exception: pass` on socket close in `capture/capturer.py:264` with explicit `OSError` debug logging. | `pytest` **52/52 passed** (`1.85s`) | `99.8 (A, 1 Low)` -> **`100.0 (A, 0 Low/Med/High/Crit)`** (`samples/trafficscope-after.md`) |
| **SentinelIDS** | Replaced dynamic `f"SELECT * FROM {table_name}"` in `storage/repository.py` with allowlisted static query table `_TABLE_DESC_QUERIES` and removed `f"PRAGMA busy_timeout=..."` interpolation. | `pytest` **35/35 passed** (`9.14s`) | `77.0` active pts -> **`61.0` active pts** (`5 High` -> `3` allowlisted query flags; `0` Semgrep hits; `samples/sentinelids-after.md`) |

---

## 5. Limitations & Recommendations

1. **Runtime Verification:** Because SecureCodeAudit strictly never executes uploaded code, fixes should always be verified alongside runtime functional/integration tests (as performed on TrafficScope & SentinelIDS above).
2. **Pinning Production Dependencies:** Both `TrafficScope` and `SentinelIDS` currently declare open `>=` ranges in `requirements.txt`. Generating pinned lockfiles (`uv.lock` or `pip-compile`) enables deterministic offline/online CVE scanning via OSV.
3. **CSRF Middleware for Vulpy Templates:** Beyond changing `/mfa/disable` to `POST`, deploying `Flask-WTF` `CSRFProtect` across HTML forms is recommended before any lab network exposure.
