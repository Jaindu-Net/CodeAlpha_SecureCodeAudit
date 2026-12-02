# SecureCodeAudit Report — bad

- **Scan ID:** `scn_b3f11e9bdb71`
- **Target:** `%TEMP%\vulpy_audit\bad` (folder)
- **Timestamp (UTC):** 2026-12-02T08:19:56+00:00
- **Security Grade:** **F** (5.6/100)
- **Files Analyzed:** 35 (785 LOC) | **Skipped:** 6
- **Mode:** Online

## Severity Summary

| Critical | High | Medium | Low | Info |
| :---: | :---: | :---: | :---: | :---: |
| 0 | 9 | 8 | 3 | 1 |

## Scoring Transparency

- **Active Weighted Points:** 90.75 across 0.785 KLOC
- **Calculated Penalty:** 94.44
- **Grade Caps Applied:** None

## Analyzer Execution

| Analyzer | Status | Version | Findings | Duration (ms) | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `bandit` | success | `__main__.py 1.9.4` | 22 | 789 | - |
| `semgrep` | success | `semgrep 1.187.0` | 7 | 4591 | - |
| `secrets` | success | `detect-secrets installed + regex/entropy` | 2 | 339 | - |
| `deps` | skipped | `static-manifest + OSV API v1` | 0 | 0 | No dependency manifests or lockfiles detected. |
| `ast_python` | success | `stdlib ast (Python 3.13.13)` | 7 | 17 | - |

## Top Riskiest Files

| File | Language | LOC | Findings | Risk Score |
| :--- | :--- | ---: | ---: | ---: |
| `libuser.py` | Python | 38 | 3 | 96.0 |
| `vulpy-ssl.py` | Python | 20 | 3 | 73.0 |
| `vulpy.py` | Python | 42 | 2 | 64.0 |
| `db.py` | Python | 18 | 1 | 32.0 |
| `db_init.py` | Python | 33 | 1 | 32.0 |
| `libapi.py` | Python | 22 | 4 | 31.0 |
| `api_post.py` | Python | 23 | 3 | 21.0 |
| `api_list.py` | Python | 14 | 1 | 6.0 |
| `brute.py` | Python | 20 | 2 | 4.0 |
| `libsession.py` | Python | 20 | 1 | 4.0 |

## Detailed Findings

### 1. [HIGH] Sql String Formatting (`fnd_2223b2c20ee3`)

- **Location:** `db.py:19`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
17: 
18:     for u,p in users:
19:         c.execute("INSERT INTO users (user, password, failures) VALUES ('%s', '%s', '%d')" %(u, p, 0))
20: 
21:     conn.commit()
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 2. [HIGH] Sql String Formatting (`fnd_0707d32dc7dd`)

- **Location:** `db_init.py:20`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
18: 
19:     for u,p in users:
20:         c.execute("INSERT INTO users (username, password, failures, mfa_enabled, mfa_secret) VALUES ('%s', '%s', '%d', '%d', '%s')" %(u, p, 0, 0, ''))
21: 
22:     conn.commit()
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 3. [HIGH] Sql String Formatting (`fnd_ee6abef1e7a3`)

- **Location:** `libuser.py:12`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
10:     c = conn.cursor()
11: 
12:     user = c.execute("SELECT * FROM users WHERE username = '{}' and password = '{}'".format(username, password)).fetchone()
13: 
14:     if user:
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 4. [HIGH] Sql String Formatting (`fnd_becce24973a3`)

- **Location:** `libuser.py:25`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
23:     c = conn.cursor()
24: 
25:     c.execute("INSERT INTO users (username, password, failures, mfa_enabled, mfa_secret) VALUES ('%s', '%s', '%d', '%d', '%s')" %(username, password, 0, 0, ''))
26: 
27:     conn.commit()
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 5. [HIGH] Sql String Formatting (`fnd_e557cfed4510`)

- **Location:** `libuser.py:53`
- **Classification:** `CWE-89` (Improper Neutralization of Special Elements in an SQL Command (SQLi)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Unparameterized SQL allows unauthorized database extraction and modification.
- **Confidence & Consensus:** high (3 tool(s): semgrep, ast_python, bandit)
- **Triage Status:** `open`

```text
51:     c = conn.cursor()
52: 
53:     c.execute("UPDATE users SET password = '{}' WHERE username = '{}'".format(password, username))
54:     conn.commit()
55: 
```

**Why this is dangerous:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**How to fix:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

### 6. [HIGH] Flask Debug True (`fnd_9db2d9de137d`)

- **Location:** `vulpy-ssl.py:29`
- **Classification:** `CWE-489` (Active Debug Code) | **A02:2025 - Security Misconfiguration**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Active interactive debuggers expose internal state and potential remote execution.
- **Confidence & Consensus:** high (3 tool(s): bandit, ast_python, semgrep)
- **Triage Status:** `open`

```text
27:     g.session = libsession.load(request)
28: 
29: app.run(debug=True, host='127.0.1.1', ssl_context=('/tmp/acme.cert', '/tmp/acme.key'))
```

**Why this is dangerous:** Production web frameworks running with debug=True expose detailed stack traces, environment secrets, and interactive debugging consoles capable of remote code execution.

**How to fix:**

- Disable debug=True in production and control development mode via explicit env flags defaulting to False.
- Bind development servers to 127.0.0.1 rather than 0.0.0.0.

### 7. [HIGH] Flask Debug True (`fnd_ef39b4325b89`)

- **Location:** `vulpy.py:55`
- **Classification:** `CWE-489` (Active Debug Code) | **A02:2025 - Security Misconfiguration**
- **CVSS v3.1:** 9.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`)
  - *Justification:* CVSS v3.1: Active interactive debuggers expose internal state and potential remote execution.
- **Confidence & Consensus:** high (3 tool(s): bandit, ast_python, semgrep)
- **Triage Status:** `open`

```text
53: 
54: 
55: app.run(debug=True, host='127.0.1.1', port=5000, extra_files='csp.txt')
```

**Why this is dangerous:** Production web frameworks running with debug=True expose detailed stack traces, environment secrets, and interactive debugging consoles capable of remote code execution.

**How to fix:**

- Disable debug=True in production and control development mode via explicit env flags defaulting to False.
- Bind development servers to 127.0.0.1 rather than 0.0.0.0.

### 8. [HIGH] Hardcoded secret (Secret Keyword) (`fnd_fa160bb1f51a`)

- **Location:** `vulpy-ssl.py:13`
- **Classification:** `CWE-798` (Use of Hard-coded Credentials) | **A07:2025 - Authentication Failures**
- **CVSS v3.1:** 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
  - *Justification:* CVSS v3.1: Embedded credentials grant direct unauthorized access to protected services/data.
- **Confidence & Consensus:** high (2 tool(s): secrets, bandit)
- **Triage Status:** `open`

```text
11: 
12: app = Flask('vulpy')
13: app.config['SECRET_KEY'] = '[REDACTED]'
14: 
15: app.register_blueprint(mod_hello, url_prefix='/hello')
```

**Why this is dangerous:** Credentials, private keys, or API tokens committed to source code can be extracted from repositories, build artifacts, and logs to hijack external services.

**How to fix:**

- Revoke and rotate the exposed credential immediately.
- Load secrets exclusively from environment variables or a dedicated secrets manager.
- Add pre-commit secret scanning hooks to block future commits.

### 9. [HIGH] Hardcoded secret (Secret Keyword) (`fnd_cfc3ca1dc812`)

- **Location:** `vulpy.py:16`
- **Classification:** `CWE-798` (Use of Hard-coded Credentials) | **A07:2025 - Authentication Failures**
- **CVSS v3.1:** 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
  - *Justification:* CVSS v3.1: Embedded credentials grant direct unauthorized access to protected services/data.
- **Confidence & Consensus:** high (2 tool(s): secrets, bandit)
- **Triage Status:** `open`

```text
14: 
15: app = Flask('vulpy')
16: app.config['SECRET_KEY'] = '[REDACTED]'
17: 
18: app.register_blueprint(mod_hello, url_prefix='/hello')
```

**Why this is dangerous:** Credentials, private keys, or API tokens committed to source code can be extracted from repositories, build artifacts, and logs to hijack external services.

**How to fix:**

- Revoke and rotate the exposed credential immediately.
- Load secrets exclusively from environment variables or a dedicated secrets manager.
- Add pre-commit secret scanning hooks to block future commits.

### 10. [MEDIUM] Request Without Timeout (`fnd_a13e3170da06`)

- **Location:** `api_list.py:10`
- **Classification:** `CWE-400` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** low (1 tool(s): bandit)
- **Triage Status:** `open`

```text
8: def cmd_api_client(username):
9: 
10:     r = requests.get('http://127.0.1.1:5000/api/post/{}'.format(username))
11:     if r.status_code != 200:
12:         click.echo('Some error ocurred. Status Code: {}'.format(r.status_code))
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 11. [MEDIUM] Hardcoded Tmp Directory (`fnd_3e5e3a5e2d42`)

- **Location:** `api_post.py:6`
- **Classification:** `CWE-377` (Insecure Temporary File) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 3.6 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable temporary paths permit local TOCTOU symlink race attacks.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
4: import requests
5: 
6: api_key_file = Path('/tmp/supersecret.txt')
7: 
8: @click.command()
```

**Why this is dangerous:** tempfile.mktemp() creates a race window between filename generation and opening, enabling local symlink/TOCTOU file overwrite attacks.

**How to fix:**

- Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().

### 12. [MEDIUM] Request Without Timeout (`fnd_1495a27c4793`)

- **Location:** `api_post.py:16`
- **Classification:** `CWE-400` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** low (1 tool(s): bandit)
- **Triage Status:** `open`

```text
14:         password = click.prompt('Password', hide_input=True)
15: 
16:         r = requests.post('http://127.0.1.1:5000/api/key', json={'username':username, 'password':password})
17: 
18:         if r.status_code != 200:
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 13. [MEDIUM] Request Without Timeout (`fnd_5e07d1f3dc96`)

- **Location:** `api_post.py:30`
- **Classification:** `CWE-400` (General) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from medium severity class.
- **Confidence & Consensus:** low (1 tool(s): bandit)
- **Triage Status:** `open`

```text
28: 
29:     api_key = api_key_file.open().read()
30:     r = requests.post('http://127.0.1.1:5000/api/post', json={'text':message}, headers={'X-APIKEY': api_key})
31:     print(r.text)
32: 
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 14. [MEDIUM] Hardcoded Tmp Directory (`fnd_e287b9e05168`)

- **Location:** `libapi.py:16`
- **Classification:** `CWE-377` (Insecure Temporary File) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 3.6 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable temporary paths permit local TOCTOU symlink race attacks.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
14:     key = hashlib.sha256(str(random.getrandbits(2048)).encode()).hexdigest()
15: 
16:     for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
17:         print('removing', f)
18:         f.unlink()
```

**Why this is dangerous:** tempfile.mktemp() creates a race window between filename generation and opening, enabling local symlink/TOCTOU file overwrite attacks.

**How to fix:**

- Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().

### 15. [MEDIUM] Hardcoded Tmp Directory (`fnd_f46507dbe6d2`)

- **Location:** `libapi.py:20`
- **Classification:** `CWE-377` (Insecure Temporary File) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 3.6 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable temporary paths permit local TOCTOU symlink race attacks.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
18:         f.unlink()
19: 
20:     keyfile = '/tmp/vulpy.apikey.{}.{}'.format(username, key)
21: 
22:     Path(keyfile).touch()
```

**Why this is dangerous:** tempfile.mktemp() creates a race window between filename generation and opening, enabling local symlink/TOCTOU file overwrite attacks.

**How to fix:**

- Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().

### 16. [MEDIUM] Hardcoded Tmp Directory (`fnd_9c17d93712c2`)

- **Location:** `libapi.py:33`
- **Classification:** `CWE-377` (Insecure Temporary File) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 3.6 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable temporary paths permit local TOCTOU symlink race attacks.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
31:     key = request.headers['X-APIKEY']
32: 
33:     for f in Path('/tmp/').glob('vulpy.apikey.*.' + key):
34:         return f.name.split('.')[2]
35: 
```

**Why this is dangerous:** tempfile.mktemp() creates a race window between filename generation and opening, enabling local symlink/TOCTOU file overwrite attacks.

**How to fix:**

- Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().

### 17. [MEDIUM] Hardcoded Tmp Directory (`fnd_bf90ac082ab1`)

- **Location:** `vulpy-ssl.py:29`
- **Classification:** `CWE-377` (Insecure Temporary File) | **A06:2025 - Insecure Design**
- **CVSS v3.1:** 3.6 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable temporary paths permit local TOCTOU symlink race attacks.
- **Confidence & Consensus:** medium (1 tool(s): bandit)
- **Triage Status:** `open`

```text
27:     g.session = libsession.load(request)
28: 
29: app.run(debug=True, host='127.0.1.1', ssl_context=('/tmp/acme.cert', '/tmp/acme.key'))
```

**Why this is dangerous:** tempfile.mktemp() creates a race window between filename generation and opening, enabling local symlink/TOCTOU file overwrite attacks.

**How to fix:**

- Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().

### 18. [LOW] Subprocess Without Shell Equals True (`fnd_efd55f522052`)

- **Location:** `brute.py:21`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
19: 
20: for password in passwords:
21:     result = subprocess.run([program, username, password], stdout=subprocess.DEVNULL)
22:     if result.returncode == 0:
23:         print("cracked! user: {} password: {}".format(username, password))
```

**Why this is dangerous:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**How to fix:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

### 19. [LOW] Blacklist (`fnd_47fff617e30a`)

- **Location:** `libapi.py:14`
- **Classification:** `CWE-330` (Use of Insufficiently Random Values) | **A04:2025 - Cryptographic Failures**
- **CVSS v3.1:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
  - *Justification:* CVSS v3.1: Predictable PRNG output weakens security tokens or session identifiers.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
12:             return None
13: 
14:     key = hashlib.sha256(str(random.getrandbits(2048)).encode()).hexdigest()
15: 
16:     for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
```

**Why this is dangerous:** Python's standard `random` module uses Mersenne Twister, whose state can be reconstructed from observed outputs to predict reset tokens or session IDs.

**How to fix:**

- Replace random.* with the stdlib `secrets` module (secrets.token_urlsafe, secrets.randbelow) for tokens, keys, and OTPs.

### 20. [LOW] Try Except Pass (`fnd_ff237f5ad944`)

- **Location:** `libsession.py:21`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 2.5 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from low severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
19:             if decoded:
20:                 session = json.loads(base64.b64decode(cookie))
21:     except Exception:
22:         pass
23: 
24:     return session
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 21. [INFO] Blacklist (`fnd_3e63058c0751`)

- **Location:** `brute.py:3`
- **Classification:** `CWE-78` (Improper Neutralization of Special Elements in an OS Command (OS Command Injection)) | **A05:2025 - Injection**
- **CVSS v3.1:** 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
  - *Justification:* CVSS v3.1: Network-reachable OS shell sink with no authentication enables full host compromise.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
1: #!/usr/bin/env python3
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

- `.gitignore` — `unsupported_extension` (Extension '(none)' is unsupported.)
- `csp.txt` — `unsupported_extension` (Extension '.txt' is unsupported.)
- `static/background.png` — `binary_file` (Binary asset skipped.)
- `static/background.xcf` — `binary_file` (Binary asset skipped.)
- `static/font-awesome.min.css` — `unsupported_extension` (Extension '.css' is unsupported.)
- `static/w3.css` — `unsupported_extension` (Extension '.css' is unsupported.)
