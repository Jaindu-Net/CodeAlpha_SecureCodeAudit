# Tailored Secure Coding Guide — bad

Generated automatically from active findings in scan `scn_e32966938019`.

## sql-injection (5 finding(s))

- **CWE:** CWE-89 (Improper Neutralization of Special Elements in an SQL Command (SQLi))
- **OWASP:** A05:2025 - Injection

**Why it matters:** String interpolation or concatenation inside SQL statements allows attackers to break out of data literals and read, modify, or delete arbitrary database tables.

**Recommended Controls:**

- Replace f-strings, %, .format(), and string concatenation with parameterized queries (? or %s placeholders).
- Use ORM query builders safely without raw SQL string interpolation.
- Apply least-privilege database roles for the application connection.

**Insecure vs. Secure Example:**

```python
# Insecure
cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")

# Secure
cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
```

## debug-enabled (2 finding(s))

- **CWE:** CWE-489 (Active Debug Code)
- **OWASP:** A02:2025 - Security Misconfiguration

**Why it matters:** Production web frameworks running with debug=True expose detailed stack traces, environment secrets, and interactive debugging consoles capable of remote code execution.

**Recommended Controls:**

- Disable debug=True in production and control development mode via explicit env flags defaulting to False.
- Bind development servers to 127.0.0.1 rather than 0.0.0.0.

**Insecure vs. Secure Example:**

```python
# Insecure
app.run(host="0.0.0.0", debug=True)

# Secure
app.run(host="127.0.0.1", debug=os.getenv("FLASK_DEBUG") == "1")
```

## hardcoded-secret (2 finding(s))

- **CWE:** CWE-798 (Use of Hard-coded Credentials)
- **OWASP:** A07:2025 - Authentication Failures

**Why it matters:** Credentials, private keys, or API tokens committed to source code can be extracted from repositories, build artifacts, and logs to hijack external services.

**Recommended Controls:**

- Revoke and rotate the exposed credential immediately.
- Load secrets exclusively from environment variables or a dedicated secrets manager.
- Add pre-commit secret scanning hooks to block future commits.

**Insecure vs. Secure Example:**

```python
# Insecure
STRIPE_KEY = "sk_live_hardcoded_secret_value"

# Secure
STRIPE_KEY = os.environ["STRIPE_KEY"]
```

## python-security (3 finding(s))

- **CWE:** CWE-400 (python-security)
- **OWASP:** A06:2025 - Insecure Design

**Why it matters:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**Recommended Controls:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

**Insecure vs. Secure Example:**

```python
# Insecure
# Unvalidated or unsafe pattern flagged by SAST

# Secure
# Validated input, explicit error handling, and least privilege
```

## insecure-temp-file (5 finding(s))

- **CWE:** CWE-377 (Insecure Temporary File)
- **OWASP:** A06:2025 - Insecure Design

**Why it matters:** tempfile.mktemp() creates a race window between filename generation and opening, enabling local symlink/TOCTOU file overwrite attacks.

**Recommended Controls:**

- Replace tempfile.mktemp() with tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().

**Insecure vs. Secure Example:**

```python
# Insecure
path = tempfile.mktemp()
open(path, "w").write(data)

# Secure
with tempfile.NamedTemporaryFile("w", delete=False) as tmp:
    tmp.write(data)
```

## command-injection (2 finding(s))

- **CWE:** CWE-78 (Improper Neutralization of Special Elements in an OS Command (OS Command Injection))
- **OWASP:** A05:2025 - Injection

**Why it matters:** Invoking an OS shell with untrusted input allows command chaining (;, &&, |, $()) leading directly to Remote Code Execution under the application service account.

**Recommended Controls:**

- Pass commands as an explicit argument list to subprocess.run(..., shell=False).
- Validate and allowlist any user-controlled arguments (filenames, flags) strictly.
- Avoid os.system(), os.popen(), and child_process.exec() entirely.

**Insecure vs. Secure Example:**

```python
# Insecure
subprocess.run(f"ping -c 1 {host}", shell=True)

# Secure
subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)
```

## weak-randomness (1 finding(s))

- **CWE:** CWE-330 (Use of Insufficiently Random Values)
- **OWASP:** A04:2025 - Cryptographic Failures

**Why it matters:** Python's standard `random` module uses Mersenne Twister, whose state can be reconstructed from observed outputs to predict reset tokens or session IDs.

**Recommended Controls:**

- Replace random.* with the stdlib `secrets` module (secrets.token_urlsafe, secrets.randbelow) for tokens, keys, and OTPs.

**Insecure vs. Secure Example:**

```python
# Insecure
token = "".join(random.choices(string.ascii_letters, k=24))

# Secure
token = secrets.token_urlsafe(24)
```

## except-pass (1 finding(s))

- **CWE:** CWE-703 (Improper Check or Handling of Exceptional Conditions)
- **OWASP:** A10:2025 - Mishandling of Exceptional Conditions

**Why it matters:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**Recommended Controls:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

**Insecure vs. Secure Example:**

```python
# Insecure
# Unvalidated or unsafe pattern flagged by SAST

# Secure
# Validated input, explicit error handling, and least privilege
```
