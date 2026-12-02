# SecureCodeAudit Report — CodeAlpha_SentinelIDS

- **Scan ID:** `scn_81c32a335724`
- **Target:** `D:\CodeAlpha_SentinelIDS` (git_repo)
- **Timestamp (UTC):** 2026-12-02T08:31:43+00:00
- **Security Grade:** **C** (74.0/100)
- **Files Analyzed:** 68 (8166 LOC) | **Skipped:** 52
- **Mode:** Online

## Severity Summary

| Critical | High | Medium | Low | Info |
| :---: | :---: | :---: | :---: | :---: |
| 0 | 3 | 14 | 4 | 15 |

## Scoring Transparency

- **Active Weighted Points:** 61.0 across 8.166 KLOC
- **Calculated Penalty:** 17.03
- **Grade Caps Applied:** active_high_cap:C (max 74.0)

## Analyzer Execution

| Analyzer | Status | Version | Findings | Duration (ms) | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `bandit` | success | `__main__.py 1.9.4` | 24 | 1765 | - |
| `semgrep` | success | `semgrep 1.187.0` | 0 | 5263 | - |
| `secrets` | success | `detect-secrets installed + regex/entropy` | 0 | 3014 | - |
| `deps` | success | `static-manifest + OSV API v1` | 11 | 85 | - |
| `ast_python` | success | `stdlib ast (Python 3.13.13)` | 3 | 117 | - |

## Top Riskiest Files

| File | Language | LOC | Findings | Risk Score |
| :--- | :--- | ---: | ---: | ---: |
| `storage/repository.py` | Python | 517 | 6 | 100.0 |
| `scripts/simulate_attacks.py` | Python | 279 | 6 | 52.0 |
| `correlation/normalizer.py` | Python | 207 | 4 | 36.0 |
| `scripts/sim_traffic_baseline.py` | Python | 47 | 1 | 12.0 |
| `tests/test_honeypot.py` | Python | 68 | 1 | 9.0 |
| `tests/test_simulate_safety.py` | Python | 11 | 1 | 9.0 |
| `response/allowlist.py` | Python | 153 | 2 | 4.0 |
| `response/firewall.py` | Python | 118 | 2 | 4.0 |
| `tests/test_ml_anomaly.py` | Python | 102 | 1 | 4.0 |
| `requirements.txt` | Dependencies | 17 | 11 | 0.0 |

## Detailed Findings

### 1. [HIGH] SQL Injection via dynamic query construction (`fnd_2776f962098e`)

- **Location:** `storage/repository.py:407`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (1 tool(s): ast_python)
- **Triage Status:** `open`

```text
405:             params.append(limit)
406:         with self._connect(write=False) as conn:
407:             rows = conn.execute(sql, params).fetchall()
408:         return [dict(r) for r in rows]
409: 
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 2. [HIGH] SQL Injection via dynamic query construction (`fnd_f388d0f0dc8c`)

- **Location:** `storage/repository.py:431`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (1 tool(s): ast_python)
- **Triage Status:** `open`

```text
429:         sql += " ORDER BY timestamp ASC"
430:         with self._connect(write=False) as conn:
431:             rows = conn.execute(sql, params).fetchall()
432:         return [dict(r) for r in rows]
433: 
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 3. [HIGH] SQL Injection via dynamic query construction (`fnd_9edc31e509ca`)

- **Location:** `storage/repository.py:520`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (1 tool(s): ast_python)
- **Triage Status:** `open`

```text
518:             params.append(limit)
519:         with self._connect(write=False) as conn:
520:             return [dict(r) for r in conn.execute(queries[idx], params).fetchall()]
521: 
522: 
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 4. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_90dff12f417d`)

- **Location:** `correlation/normalizer.py:93`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
91:         source=EventSource.HONEYPOT,
92:         event_type="honeypot_hit",
93:         src_ip=str(raw.get("src_ip", "0.0.0.0")),
94:         dest_ip=str(raw.get("dest_ip", "127.0.0.1")),
95:         src_port=_safe_int(raw.get("src_port")),
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 5. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_ab049858667b`)

- **Location:** `correlation/normalizer.py:148`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
146:         event_type="ml_anomaly",
147:         src_ip=anomaly.src_ip,
148:         dest_ip="0.0.0.0",
149:         src_port=None,
150:         dest_port=None,
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 6. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_bb835fd9a420`)

- **Location:** `correlation/normalizer.py:195`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
193: 
194:         attacker_ip = src_ip
195:         victim_ip = dest_ip or "0.0.0.0"
196:         attacker_port = src_port
197:         victim_port = dest_port
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 7. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_09cc3ff71fa5`)

- **Location:** `correlation/normalizer.py:228`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
226:             event_type=event_type,
227:             src_ip=src_ip,
228:             dest_ip=dest_ip or "0.0.0.0",
229:             src_port=src_port,
230:             dest_port=dest_port,
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 8. [MEDIUM] Blacklist (`fnd_8c3a419c511b`)

- **Location:** `scripts/sim_traffic_baseline.py:37`
- **Classification:** `CWE-22` (Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)) | **A01:2025 - Broken Access Control**
- **CVSS v3.1:** 9.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`)
  - *Justification:* CVSS v3.1: Server-side requests can pivot into internal network services or cloud metadata.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
35:     try:
36:         while time.monotonic() < deadline:
37:             with urllib.request.urlopen(url, timeout=2.0) as resp:
38:                 resp.read()
39:             requests_sent += 1
```

**Why this is dangerous:** Passing user-controlled URLs to server-side HTTP clients allows probing internal services, localhost ports, or cloud instance metadata endpoints.

**How to fix:**

- Allowlist permitted URL schemes (https only) and hostnames.
- Resolve destination IP addresses and block private, loopback, and link-local ranges (169.254.169.254) before connecting.

### 9. [MEDIUM] Blacklist (`fnd_be59a2121057`)

- **Location:** `scripts/simulate_attacks.py:143`
- **Classification:** `CWE-22` (Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)) | **A01:2025 - Broken Access Control**
- **CVSS v3.1:** 9.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`)
  - *Justification:* CVSS v3.1: Server-side requests can pivot into internal network services or cloud metadata.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
141:         req = urllib.request.Request(url, headers={"User-Agent": "SentinelScanner/1.0 (nikto)"})
142:         try:
143:             with urllib.request.urlopen(req, timeout=2.0) as resp:
144:                 resp.read()
145:         except urllib.error.URLError as exc:
```

**Why this is dangerous:** Passing user-controlled URLs to server-side HTTP clients allows probing internal services, localhost ports, or cloud instance metadata endpoints.

**How to fix:**

- Allowlist permitted URL schemes (https only) and hostnames.
- Resolve destination IP addresses and block private, loopback, and link-local ranges (169.254.169.254) before connecting.

### 10. [MEDIUM] Blacklist (`fnd_1bda51c65913`)

- **Location:** `scripts/simulate_attacks.py:158`
- **Classification:** `CWE-22` (Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)) | **A01:2025 - Broken Access Control**
- **CVSS v3.1:** 9.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`)
  - *Justification:* CVSS v3.1: Server-side requests can pivot into internal network services or cloud metadata.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
156:         req = urllib.request.Request(url, data=body, method="POST")
157:         try:
158:             with urllib.request.urlopen(req, timeout=2.0) as resp:
159:                 resp.read()
160:         except urllib.error.URLError as exc:
```

**Why this is dangerous:** Passing user-controlled URLs to server-side HTTP clients allows probing internal services, localhost ports, or cloud instance metadata endpoints.

**How to fix:**

- Allowlist permitted URL schemes (https only) and hostnames.
- Resolve destination IP addresses and block private, loopback, and link-local ranges (169.254.169.254) before connecting.

### 11. [MEDIUM] Blacklist (`fnd_929946f79fad`)

- **Location:** `scripts/simulate_attacks.py:197`
- **Classification:** `CWE-22` (Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)) | **A01:2025 - Broken Access Control**
- **CVSS v3.1:** 9.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`)
  - *Justification:* CVSS v3.1: Server-side requests can pivot into internal network services or cloud metadata.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
195:             print(f"[T1190] Requesting {url}...")
196:             try:
197:                 with urllib.request.urlopen(url, timeout=2.0) as resp:
198:                     resp.read()
199:             except urllib.error.URLError:
```

**Why this is dangerous:** Passing user-controlled URLs to server-side HTTP clients allows probing internal services, localhost ports, or cloud instance metadata endpoints.

**How to fix:**

- Allowlist permitted URL schemes (https only) and hostnames.
- Resolve destination IP addresses and block private, loopback, and link-local ranges (169.254.169.254) before connecting.

### 12. [MEDIUM] Blacklist (`fnd_217baa80fd09`)

- **Location:** `scripts/simulate_attacks.py:226`
- **Classification:** `CWE-22` (Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)) | **A01:2025 - Broken Access Control**
- **CVSS v3.1:** 9.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`)
  - *Justification:* CVSS v3.1: Server-side requests can pivot into internal network services or cloud metadata.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
224:             method="POST",
225:         )
226:         with urllib.request.urlopen(req, timeout=2.0) as resp:
227:             resp.read()
228:     except urllib.error.HTTPError as exc:
```

**Why this is dangerous:** Passing user-controlled URLs to server-side HTTP clients allows probing internal services, localhost ports, or cloud instance metadata endpoints.

**How to fix:**

- Allowlist permitted URL schemes (https only) and hostnames.
- Resolve destination IP addresses and block private, loopback, and link-local ranges (169.254.169.254) before connecting.

### 13. [MEDIUM] Hardcoded Sql Expressions (`fnd_4b8d851f8ffd`)

- **Location:** `storage/repository.py:395`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** low (1 tool(s): bandit)
- **Triage Status:** `open`

```text
393:         where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
394:         limit_sql = "LIMIT ?" if limit is not None else ""
395:         sql = f"""
396:             SELECT timestamp, session_id, event_category, severity, src_ip, title,
397:                    mitre_tactic_id, mitre_tactic_name, mitre_technique_id,
398:                    mitre_technique_name, record_id
399:             FROM unified_timeline
400:             {where_sql}
401:             ORDER BY timestamp ASC
402:             {limit_sql}
403:         """
404:         if limit is not None:
405:             params.append(limit)
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 14. [MEDIUM] Hardcoded Sql Expressions (`fnd_0b52937692ef`)

- **Location:** `storage/repository.py:421`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** low (1 tool(s): bandit)
- **Triage Status:** `open`

```text
419:         """Return all un-reverted quarantine rows without arbitrary row-count caps."""
420:         statuses = "('executed', 'dry_run')" if include_dry_run else "('executed')"
421:         sql = f"""
422:             SELECT * FROM responses_taken
423:             WHERE status IN {statuses} AND action = 'quarantine'
424:         """
425:         params: list[Any] = []
426:         if session_id:
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 15. [MEDIUM] Hardcoded Sql Expressions (`fnd_0c3ee9a121d2`)

- **Location:** `storage/repository.py:455`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** low (1 tool(s): bandit)
- **Triage Status:** `open`

```text
453: 
454:         where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
455:         sql = f"""
456:             SELECT mitre_tactic_id, mitre_tactic_name, mitre_technique_id,
457:                    mitre_technique_name, COUNT(*) AS hit_count
458:             FROM (
459:                 SELECT session_id, src_ip, severity, mitre_tactic_id, mitre_tactic_name,
460:                        mitre_technique_id, mitre_technique_name FROM raw_alerts
461:                 UNION ALL
462:                 SELECT session_id, src_ip, severity, mitre_tactic_id, mitre_tactic_name,
463:                        mitre_technique_id, mitre_technique_name FROM correlated_alerts
464:                 UNION ALL
465:                 SELECT session_id, src_ip, 'HIGH' AS severity, mitre_tactic_id, mitre_tactic_name,
466:                        mitre_technique_id, mitre_technique_name FROM honeypot_hits
467:             )
468:             {where_clause}
469:             GROUP BY mitre_tactic_id, mitre_tactic_name, mitre_technique_id, mitre_technique_name
470:             ORDER BY hit_count DESC
471:         """
472:         with self._connect(write=False) as conn:
473:             rows = conn.execute(sql, params).fetchall()
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 16. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_ff1bd6d5839a`)

- **Location:** `tests/test_honeypot.py:28`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
26: 
27: def test_honeypot_refuses_wildcard_or_public_bind(tmp_path: Path) -> None:
28:     for bad_ip in ("0.0.0.0", "8.8.8.8"):
29:         cfg = _test_hp_config(bind_host=bad_ip)
30:         with pytest.raises(ConfigError):
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 17. [MEDIUM] Hardcoded Bind All Interfaces (`fnd_996ccb19547e`)

- **Location:** `tests/test_simulate_safety.py:15`
- **Classification:** `CWE-605` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
13:     assert validate_lab_target("10.0.0.5") == "10.0.0.5"
14: 
15:     for unsafe in ("8.8.8.8", "1.1.1.1", "example.com", "0.0.0.0", "224.0.0.1"):
16:         with pytest.raises(UnsafeTargetError):
17:             validate_lab_target(unsafe)
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 18. [LOW] Start Process With Partial Path (`fnd_2ef906059061`)

- **Location:** `response/allowlist.py:79`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
77: def _run_ps_ip_query(ps_expr: str) -> set[str]:
78:     try:
79:         proc = subprocess.run(
80:             ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_expr],
81:             capture_output=True,
82:             text=True,
83:             timeout=6,
84:             check=False,
85:         )
86:         if proc.returncode != 0:
87:             return set()
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 19. [LOW] Subprocess Without Shell Equals True (`fnd_f7ad6ac633c5`)

- **Location:** `response/firewall.py:22`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
20: 
21: def _default_ps_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
22:     return subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
23: 
24: 
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 20. [LOW] Start Process With Partial Path (`fnd_85664e932d0d`)

- **Location:** `scripts/simulate_attacks.py:91`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
89:     ip = validate_lab_target(target)
90:     print(f"[T1018] Sending 6 ICMP echo requests to {ip}...")
91:     subprocess.run(["ping", "-n", "6", ip], check=False)
92: 
93: 
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 21. [LOW] Blacklist (`fnd_a9ac3da51b37`)

- **Location:** `tests/test_ml_anomaly.py:19`
- **Classification:** `CWE-330` (Use of Insufficiently Random Values) | **A04:2025 - Cryptographic Failures**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable PRNG output weakens security tokens or session identifiers.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
17:     include_slow_scan_outlier: bool = True,
18: ) -> list[dict]:
19:     rng = random.Random(42)
20:     base_ts = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)
21:     records: list[dict] = []
```

**Why this is dangerous:** Python's standard `random` module uses Mersenne Twister, whose state can be reconstructed from observed outputs to predict reset tokens or session IDs.

**How to fix:**

- Replace random.* with the stdlib `secrets` module (secrets.token_urlsafe, secrets.randbelow) for tokens, keys, and OTPs.

### 22. [INFO] Unpinned dependency 'PyYAML' cannot be verified statically (`fnd_7573dc47a857`)

- **Location:** `requirements.txt:4`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
3: # Configuration
4: PyYAML>=6.0.2
5: 
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 23. [INFO] Unpinned dependency 'watchdog' cannot be verified statically (`fnd_ba39b995ee75`)

- **Location:** `requirements.txt:7`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
6: # Ingestion & Windows Toast Notifications
7: watchdog>=6.0.0
8: winotify>=1.1.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 24. [INFO] Unpinned dependency 'winotify' cannot be verified statically (`fnd_5a0aaf2a774a`)

- **Location:** `requirements.txt:8`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
7: watchdog>=6.0.0
8: winotify>=1.1.0
9: 
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 25. [INFO] Unpinned dependency 'numpy' cannot be verified statically (`fnd_108821dda521`)

- **Location:** `requirements.txt:11`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
10: # Supplementary ML Anomaly Layer
11: numpy>=2.1.0
12: pandas>=2.2.3
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 26. [INFO] Unpinned dependency 'pandas' cannot be verified statically (`fnd_8a4a6b03af63`)

- **Location:** `requirements.txt:12`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
11: numpy>=2.1.0
12: pandas>=2.2.3
13: scikit-learn>=1.6.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 27. [INFO] Unpinned dependency 'scikit-learn' cannot be verified statically (`fnd_46b4086120ac`)

- **Location:** `requirements.txt:13`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
12: pandas>=2.2.3
13: scikit-learn>=1.6.0
14: joblib>=1.4.2
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 28. [INFO] Unpinned dependency 'joblib' cannot be verified statically (`fnd_493ffec65bbf`)

- **Location:** `requirements.txt:14`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
13: scikit-learn>=1.6.0
14: joblib>=1.4.2
15: 
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 29. [INFO] Unpinned dependency 'streamlit' cannot be verified statically (`fnd_dd8a717637e8`)

- **Location:** `requirements.txt:17`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
16: # SOC Dashboard
17: streamlit>=1.40.0
18: plotly>=5.24.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 30. [INFO] Unpinned dependency 'plotly' cannot be verified statically (`fnd_408db0cb03fc`)

- **Location:** `requirements.txt:18`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
17: streamlit>=1.40.0
18: plotly>=5.24.0
19: 
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 31. [INFO] Unpinned dependency 'pytest' cannot be verified statically (`fnd_0397a9b2330d`)

- **Location:** `requirements.txt:21`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
20: # Testing
21: pytest>=8.3.0
22: pytest-asyncio>=0.24.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 32. [INFO] Unpinned dependency 'pytest-asyncio' cannot be verified statically (`fnd_b5df861108ff`)

- **Location:** `requirements.txt:22`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
21: pytest>=8.3.0
22: pytest-asyncio>=0.24.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 33. [INFO] Blacklist (`fnd_ca1dd63c90fa`)

- **Location:** `response/allowlist.py:9`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
7: import json
8: import socket
9: import subprocess
10: from typing import Iterable
11: 
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 34. [INFO] Blacklist (`fnd_d87637866f4e`)

- **Location:** `response/firewall.py:8`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
6: import json
7: import re
8: import subprocess
9: from typing import Callable
10: 
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 35. [INFO] Blacklist (`fnd_bffb2355e214`)

- **Location:** `scripts/simulate_attacks.py:15`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
13: import socket
14: import struct
15: import subprocess
16: import threading
17: import time
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 36. [INFO] Blacklist (`fnd_d222f4f12733`)

- **Location:** `tests/test_response_allowlist.py:7`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
5: from datetime import datetime, timedelta, timezone
6: from pathlib import Path
7: import subprocess
8: import pytest
9: 
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

## Skipped / Unsupported Files

- `.git` — `ignored_vendor_dir` (Excluded standard directory '.git'.)
- `.pytest_cache` — `ignored_vendor_dir` (Excluded standard directory '.pytest_cache'.)
- `.venv` — `ignored_vendor_dir` (Excluded standard directory '.venv'.)
- `__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `.gitignore` — `unsupported_extension` (Extension '(none)' is unsupported.)
- `LICENSE` — `unsupported_extension` (Extension '(none)' is unsupported.)
- `README.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `.pytest_tmp/test_dashboard_attack_filterin0/forensics.db` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_dry_run_default_never_inv0/db.sqlite` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_dry_run_default_never_inv0/response_audit.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_end_to_end_replay_pipelin0/audit.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_end_to_end_replay_pipelin0/forensics.db` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_end_to_end_replay_pipelin0/honeypot.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_end_to_end_replay_pipelin0/iforest.joblib` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_feature_extraction_traini0/iforest.joblib` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_http_honeypot_keepalive_n0/hp.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_live_mocked_block_ttl_exp0/db.sqlite` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_live_mocked_block_ttl_exp0/response_audit.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_revert_all_handles_over_10/audit.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_revert_all_handles_over_10/db.sqlite` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_sqlite_wal_and_all_five_t0/forensics.db` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_ssh_and_http_honeypots_lo0/forensics.db` — `binary_file` (Binary asset skipped.)
- `.pytest_tmp/test_ssh_and_http_honeypots_lo0/honeypot_events.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `.pytest_tmp/test_unified_timeline_chronolo0/forensics.db` — `binary_file` (Binary asset skipped.)
- `config/classification.config` — `unsupported_extension` (Extension '.config' is unsupported.)
- `config/reference.config` — `unsupported_extension` (Extension '.config' is unsupported.)
- `config/suricata.yaml.template` — `unsupported_extension` (Extension '.template' is unsupported.)
- `config/suricata_notes.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `config/threshold.config` — `unsupported_extension` (Extension '.config' is unsupported.)
- `core/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `correlation/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `dashboard/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `data/sentinel_forensics.db` — `binary_file` (Binary asset skipped.)
- `docs/architecture.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `docs/demo_script.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `docs/limitations_and_gaps.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `docs/ml_methodology.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `docs/windows_suricata_setup.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `honeypot/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `logs/fast.log` — `unsupported_extension` (Extension '.log' is unsupported.)
- `logs/honeypot_events.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `logs/response_audit.jsonl` — `unsupported_extension` (Extension '.jsonl' is unsupported.)
- `logs/stats.log` — `unsupported_extension` (Extension '.log' is unsupported.)
- `logs/suricata.log` — `unsupported_extension` (Extension '.log' is unsupported.)
- `ml_anomaly/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `response/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `rules/local.rules` — `unsupported_extension` (Extension '.rules' is unsupported.)
- `scripts/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `storage/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `tests/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
