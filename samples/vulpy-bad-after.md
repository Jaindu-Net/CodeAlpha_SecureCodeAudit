# SecureCodeAudit Report — vulpy_remediated

- **Scan ID:** `scn_cfc04cc8aa3b`
- **Target:** `%TEMP%\vulpy_remediated` (folder)
- **Timestamp (UTC):** 2026-12-02T08:27:13+00:00
- **Security Grade:** **A** (97.1/100)
- **Files Analyzed:** 35 (844 LOC) | **Skipped:** 7
- **Mode:** Online

## Severity Summary

| Critical | High | Medium | Low | Info |
| :---: | :---: | :---: | :---: | :---: |
| 0 | 0 | 0 | 1 | 1 |

## Scoring Transparency

- **Active Weighted Points:** 1.0 across 0.844 KLOC
- **Calculated Penalty:** 2.92
- **Grade Caps Applied:** None

## Analyzer Execution

| Analyzer | Status | Version | Findings | Duration (ms) | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `bandit` | success | `__main__.py 1.9.4` | 2 | 781 | - |
| `semgrep` | success | `semgrep 1.187.0` | 0 | 4657 | - |
| `secrets` | success | `detect-secrets installed + regex/entropy` | 0 | 354 | - |
| `deps` | skipped | `static-manifest + OSV API v1` | 0 | 0 | No dependency manifests or lockfiles detected. |
| `ast_python` | success | `stdlib ast (Python 3.13.13)` | 0 | 6 | - |

## Top Riskiest Files

| File | Language | LOC | Findings | Risk Score |
| :--- | :--- | ---: | ---: | ---: |
| `brute.py` | Python | 20 | 2 | 4.0 |

## Detailed Findings

### 1. [LOW] Subprocess Without Shell Equals True (`fnd_0d98bc3f6986`)

- **Location:** `brute.py:21`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
19: 
20: for password in passwords:
21:     result = subprocess.run([program, username, password], stdout=subprocess.DEVNULL, shell=False)
22:     if result.returncode == 0:
23:         print("cracked! user: {} password: {}".format(username, password))
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 2. [INFO] Blacklist (`fnd_aa63758b087d`)

- **Location:** `brute.py:3`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
1: ﻿#!/usr/bin/env python3
2: 
3: import subprocess
4: import sys
5: 
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

## Skipped / Unsupported Files

- `__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `.gitignore` — `unsupported_extension` (Extension '(none)' is unsupported.)
- `csp.txt` — `unsupported_extension` (Extension '.txt' is unsupported.)
- `static/background.png` — `binary_file` (Binary asset skipped.)
- `static/background.xcf` — `binary_file` (Binary asset skipped.)
- `static/font-awesome.min.css` — `minified_asset` (Minified bundle skipped.)
- `static/w3.css` — `unsupported_extension` (Extension '.css' is unsupported.)
