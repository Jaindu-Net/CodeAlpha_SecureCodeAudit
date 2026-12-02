# SecureCodeAudit Report — scaudit

- **Scan ID:** `scn_cc4e9f184151`
- **Target:** `D:\CodeAlpha_SecureCodeAudit\scaudit` (folder)
- **Timestamp (UTC):** 2026-12-02T08:25:05+00:00
- **Security Grade:** **C** (74.0/100)
- **Files Analyzed:** 68 (7979 LOC) | **Skipped:** 16
- **Mode:** Online

## Severity Summary

| Critical | High | Medium | Low | Info |
| :---: | :---: | :---: | :---: | :---: |
| 0 | 6 | 2 | 2 | 1 |

## Scoring Transparency

- **Active Weighted Points:** 52.5 across 7.979 KLOC
- **Calculated Penalty:** 15.17
- **Grade Caps Applied:** active_high_cap:C (max 74.0)

## Analyzer Execution

| Analyzer | Status | Version | Findings | Duration (ms) | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `bandit` | success | `__main__.py 1.9.4` | 10 | 1384 | - |
| `semgrep` | success | `semgrep 1.187.0` | 2 | 5227 | - |
| `secrets` | success | `detect-secrets installed + regex/entropy` | 1 | 1760 | - |
| `deps` | skipped | `static-manifest + OSV API v1` | 0 | 0 | No dependency manifests or lockfiles detected. |
| `ast_python` | success | `stdlib ast (Python 3.13.13)` | 5 | 105 | - |

## Top Riskiest Files

| File | Language | LOC | Findings | Risk Score |
| :--- | :--- | ---: | ---: | ---: |
| `storage/repository.py` | Python | 484 | 3 | 96.0 |
| `web/app.py` | Python | 137 | 2 | 64.0 |
| `normalize/mappers.py` | Python | 78 | 1 | 24.0 |
| `analyzers/ast_python.py` | Python | 418 | 1 | 9.0 |
| `cli/cmd_dashboard.py` | Python | 53 | 1 | 9.0 |
| `analyzers/base.py` | Python | 144 | 2 | 4.0 |
| `analyzers/secrets_adapter.py` | Python | 261 | 1 | 4.0 |

## Detailed Findings

### 1. [HIGH] Sql String Formatting (`fnd_6bc487c5c1ec`)

- **Location:** `storage/repository.py:424`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
422:         with self.db.connect() as conn:
423:             placeholders = ",".join("?" for _ in finding_ids)
424:             rows = conn.execute(
425:                 f"SELECT id, scan_id, fingerprint FROM findings WHERE id IN ({placeholders})",
426:                 finding_ids,
427:             ).fetchall()
428:             if not rows:
429:                 return 0
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 2. [HIGH] Sql String Formatting (`fnd_74fc1f1887d6`)

- **Location:** `storage/repository.py:431`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
429:                 return 0
430: 
431:             conn.execute(
432:                 f"UPDATE findings SET triage_status = ?, triage_comment = ? WHERE id IN ({placeholders})",
433:                 [status.value, safe_comment, *finding_ids],
434:             )
435:             conn.executemany(
436:                 """
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 3. [HIGH] Hardcoded Sql Expressions (`fnd_e8cafd62be32`)

- **Location:** `storage/repository.py:388`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (2 tool(s): bandit, ast_python)
- **Triage Status:** `open`

```text
386: 
387:         order_sql = _SORT_ALLOWLIST.get(sort_by, _SORT_ALLOWLIST["severity"])
388:         sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY {order_sql}"
389: 
390:         with self.db.connect() as conn:
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 4. [HIGH] Potential XSS / Template Injection via Markup() (`fnd_5ad733b6043b`)

- **Location:** `web/app.py:38`
- **Classification:** `CWE-79` (Improper Neutralization of Input During Web Page Generation (XSS)) | **A05:2025 - Injection**
- **CVSS v3.1:** 6.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Reflected/stored script execution impacts victim browser sessions on user interaction.
- **Confidence & Consensus:** high (2 tool(s): ast_python, bandit)
- **Triage Status:** `open`

```text
36:     """Serialize JSON safely for <script type='application/json'> preventing </script> breakout."""
37:     raw = json.dumps(value)
38:     return Markup(raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))
39: 
40: 
```

**Why this is dangerous:** Unescaped user input rendered into HTML templates or DOM sinks (innerHTML, mark_safe, render_template_string) executes attacker JavaScript in victim browsers.

**How to fix:**

- Rely on auto-escaping template engines (Jinja2 render_template with context variables).
- Avoid mark_safe(), Markup(), and element.innerHTML with untrusted values; use textContent.
- Enforce a strict Content-Security-Policy (CSP) header.

### 5. [HIGH] Potential XSS / Template Injection via Markup() (`fnd_a5584822cefe`)

- **Location:** `web/app.py:84`
- **Classification:** `CWE-79` (Improper Neutralization of Input During Web Page Generation (XSS)) | **A05:2025 - Injection**
- **CVSS v3.1:** 6.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Reflected/stored script execution impacts victim browser sessions on user interaction.
- **Confidence & Consensus:** high (2 tool(s): ast_python, bandit)
- **Triage Status:** `open`

```text
82:         )
83:     rows.append("</div>")
84:     return Markup("".join(rows))
85: 
86: 
```

**Why this is dangerous:** Unescaped user input rendered into HTML templates or DOM sinks (innerHTML, mark_safe, render_template_string) executes attacker JavaScript in victim browsers.

**How to fix:**

- Rely on auto-escaping template engines (Jinja2 render_template with context variables).
- Avoid mark_safe(), Markup(), and element.innerHTML with untrusted values; use textContent.
- Enforce a strict Content-Security-Policy (CSP) header.

### 6. [HIGH] Hardcoded secret (Secret Keyword) (`fnd_84182a8442f1`)

- **Location:** `normalize/mappers.py:21`
- **Classification:** `CWE-798` (Use of Hard-coded Credentials) | **A07:2025 - Authentication Failures**
- **CVSS v3.1:** 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
  - *Justification:* CVSS v3.1: Embedded credentials grant direct unauthorized access to protected services/data.
- **Confidence & Consensus:** medium (1 tool(s): secrets)
- **Triage Status:** `open`

```text
19:     "xxe": "CWE-611",
20:     "insecure-deserialization": "CWE-502",
21:     "hardcoded-secret": "[REDACTED]",
22:     "weak-crypto": "CWE-328",
23:     "weak-randomness": "CWE-330",
```

**Why this is dangerous:** Credentials, private keys, or API tokens committed to source code can be extracted from repositories, build artifacts, and logs to hijack external services.

**How to fix:**

- Revoke and rotate the exposed credential immediately.
- Load secrets exclusively from environment variables or a dedicated secrets manager.
- Add pre-commit secret scanning hooks to block future commits.

### 7. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_409a4ad8af94`)

- **Location:** `analyzers/ast_python.py:359`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
357: 
358:         # 7. Flask debug=True or bind 0.0.0.0
359:         if attr == "run" and (_kw_bool(node, "debug") is True or _kw_str(node, "host") == "0.0.0.0"):
360:             self._emit(
361:                 rule_id="ast.python.flask-debug-or-host",
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 8. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_89478ce77c1a`)

- **Location:** `cli/cmd_dashboard.py:61`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
59:     fastapi_app = create_app(config=cfg, allow_local_path_scan=loopback)
60: 
61:     display_host = "127.0.0.1" if host == "0.0.0.0" else host  # noqa: S104
62:     url = f"http://{display_host}:{port}"
63:     console.print(f"[bold cyan]SecureCodeAudit Dashboard[/bold cyan] running at [link={url}]{url}[/link]")
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 9. [LOW] Subprocess Without Shell Equals True (`fnd_9f3666a3c445`)

- **Location:** `analyzers/base.py:117`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
115:             errors="replace",
116:             timeout=timeout_s,
117:             shell=False,  # noqa: S603
118:             check=False,
119:         )
120:         return SubprocessOutcome(
121:             returncode=completed.returncode,
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 10. [LOW] Try Except Continue (`fnd_612187a441ad`)

- **Location:** `analyzers/secrets_adapter.py:142`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 2.5 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from low severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
140:                 try:
141:                     collection.scan_file(abs_f)
142:                 except Exception:
143:                     continue
144: 
145:         for raw_file, secret_set in collection.data.items():
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 11. [INFO] Blacklist (`fnd_8cae27d75c12`)

- **Location:** `analyzers/base.py:6`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
4: 
5: import os
6: import subprocess
7: from dataclasses import dataclass
8: from pathlib import Path
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

## Skipped / Unsupported Files

- `__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `analyzers/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `cli/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `core/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `enrich/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `fixes/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `normalize/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `reports/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `scoring/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `storage/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `web/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `web/static/vendor` — `ignored_vendor_dir` (Excluded standard directory 'vendor'.)
- `web/static/css/app.css` — `unsupported_extension` (Extension '.css' is unsupported.)
- `web/static/css/pygments-dark.css` — `unsupported_extension` (Extension '.css' is unsupported.)
- `web/static/css/pygments-light.css` — `unsupported_extension` (Extension '.css' is unsupported.)
- `web/static/css/tokens.css` — `unsupported_extension` (Extension '.css' is unsupported.)
