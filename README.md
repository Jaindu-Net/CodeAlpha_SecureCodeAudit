# SecureCodeAudit (`scaudit`)

**Local, privacy-first Static Application Security Testing (SAST) platform with unified CLI and offline Web Dashboard.**

SecureCodeAudit lets developers and security auditors inspect single source files, multi-file folders, archives (`.zip`, `.tar.gz`), or local Git repositories **statically without ever executing the target code**. Results from multiple analyzers are normalized, deduplicated with cross-tool consensus confidence, enriched against **OWASP Top 10:2025**, **2025 MITRE CWE Top 25**, and **CVSS v3.1 / v4.0**, graded transparently (`A–F`), and stored in a shared local SQLite database.

---

## Architecture

```mermaid
flowchart LR
    CLI["Typer CLI (scaudit)"] --> CORE["Safe Ingest & Inventory"]
    WEB["FastAPI Dashboard (127.0.0.1:8080)"] --> CORE
    CORE --> BANDIT["Bandit (Python)"]
    CORE --> SEMGREP["Semgrep / Opengrep (Local YAML)"]
    CORE --> SECRETS["Secrets (detect-secrets + Regex/Entropy)"]
    CORE --> DEPS["Static Manifests + OSV Batch API"]
    CORE --> AST["Python AST + Source-to-Sink Trace"]
    BANDIT & SEMGREP & SECRETS & DEPS & AST --> NORM["Normalize, Mask Secrets & Consensus"]
    NORM --> ENR["OWASP 2025 + CWE Top 25 + CVSS + KB"]
    ENR --> SCR["Transparent A-F Scorer"]
    SCR --> DB[("Shared SQLite WAL DB")]
    DB --> CLI & WEB
    DB --> EXP["HTML / MD / JSON / SARIF 2.1.0 / Coding Guide"]
```

---

## Windows 10/11 Installation

```powershell
# 1. Clone or open the project directory
cd D:\CodeAlpha_SecureCodeAudit

# 2. Create and activate a Python 3.11+ virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install SecureCodeAudit in editable mode with dev & security tools
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

# 4. Verify environment, analyzers, and Windows diagnostics
scaudit doctor
```

> **Windows Note:** `scaudit` automatically injects `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8` into analyzer subprocesses to prevent `cp1252` crashes in Python 3.12+. If Windows Smart App Control blocks `semgrep-core.exe`, install `opengrep.exe` onto `PATH` or run Semgrep in WSL (`scaudit doctor` detects and reports status clearly).

---

## Quickstart

### Mode 1: Web Dashboard (Offline-Ready, Loopback-Only by Default)

```powershell
scaudit dashboard --open
```

- Opens `http://127.0.0.1:8080` (binds loopback only unless `--allow-remote` is passed, which disables local-path scanning and enforces CSRF protection).
- Drag and drop a code file, folder, `.zip`, or `.tar.gz` archive, use the file/folder pickers, or enter a local filesystem path.
- Inspect live SSE progress, severity/OWASP/language/consensus charts, file risk heatmap, syntax-highlighted code viewer, Python source-to-sink trace, triage controls, scan drift comparison, and one-click report exports.

### Mode 2: Standalone CLI (Shares History with Dashboard)

```powershell
# Scan a file, folder, archive, or git repo with Rich terminal summary
scaudit scan D:\path\to\project

# Offline CI gate (skips OSV network lookup, exports SARIF 2.1.0, exits 1 on >= high)
scaudit scan D:\path\to\project --offline --fail-on high --format sarif -o audit.sarif

# Compare baseline vs remediated scan
scaudit compare <scan_id_A> <scan_id_B>

# Triage findings, generate dry-run patches, or export reports
scaudit triage <finding_id> --status fp --comment "Allowlisted SQL clause"
scaudit fix <scan_id> --dry-run
scaudit report <scan_id> --format html -o report.html
scaudit rules test
```

**CLI Exit Codes:** `0` = clean or below `--fail-on`, `1` = active findings at/above `--fail-on`, `2` = usage, ingest, or analyzer error.

---

## Feature Breakdown by Tier

| Tier | Implemented Capabilities |
| :--- | :--- |
| **Tier 1 (Core)** | Safe ingest (zip-slip, streaming zip-bomb, symlink/hardlink, Windows reserved-name protection); file/language inventory with skip tracking; parallel adapters (`bandit`, `semgrep`, `secrets`, zero-exec static `deps` + OSV API with `--offline`, `ast_python`); cross-tool deduplication + consensus confidence; OWASP Top 10:2025, 2025 CWE Top 25, CVSS v3.1/v4.0 & offline remediation KB; transparent A–F grading; SQLite WAL persistence; CLI (`scan`, `dashboard`, `report`, `doctor`, `history`, `show`); Web UI (upload/drag-drop/pickers/local path, SSE live progress, overview charts & heatmap, filterable findings, Pygments code viewer, Dark/Light zero-CDN theme). |
| **Tier 2 (Polish & CI)** | `scaudit compare` (CLI & UI drift diff); single & bulk triage workflow (recomputing active scores); OASIS-validated SARIF 2.1.0 exporter + `--fail-on` CI exit codes; custom Semgrep rules + positive/negative tests (`scaudit rules test`); auto-generated Secure Coding Guide; Python intra-procedural source-to-sink trace; `scaudit fix` deterministic unified-diff patch generator (`--dry-run` default); history trend chart; GitHub Actions CI + `.pre-commit-config.yaml`. |
| **Tier 3 (Future Stretch)** | CycloneDX SBOM export, expanded Docker/compose rule pack, `git --diff` & `gitleaks` git-history scanning, `scaudit watch`, optional opt-in BYOK AI explanation. |

---

## Supported Languages & Limitations

- **Deep Tier-1 Support:** **Python** (Bandit + custom Semgrep rules + custom AST checks + intra-procedural source-to-sink trace + static manifest OSV scanning).
- **Broad Multi-Language Support (via offline Semgrep YAML packs + Secrets + Lockfiles):** JavaScript/TypeScript, Java, PHP, Go, C/C++, Ruby, YAML/Dockerfiles, and Config/Manifest files.
- **Static Analysis Limitations:**
  - Uploaded code is **never executed**; unpinned dependency ranges (`flask>=2.0`) cannot be deterministically resolved without a lockfile.
  - Python taint tracing is intra-procedural (within a single function/handler); cross-module dataflows, runtime reflection, and missing authorization logic require manual OWASP/ASVS review (documented in [docs/methodology.md](docs/methodology.md)).

---

## Dogfooding & Real Audit Proof

See [docs/real-audit-report.md](docs/real-audit-report.md) and [samples/](samples/) for full reports, tool comparison matrices, false-positive counts, and verified fixes across:

- **`fportantier/vulpy` (`bad/`)**: Remediated from **Grade F (5.6/100)** to **Grade A (97.1/100)** (`20` findings fixed, `+91.5` delta).
- **`CodeAlpha_TrafficScope`**: Hardened to **Grade A (100.0/100)** (`52/52` tests passing).
- **`CodeAlpha_SentinelIDS`**: Hardened `storage/repository.py` SQL table allowlists & PRAGMA handling (`35/35` tests passing).

---

## Legal & Ethical Use

SecureCodeAudit is intended strictly for **defensive code review, authorized security assessments, and educational learning** on software you own or have explicit permission to audit. Do not use extracted findings or demonstration payloads against unauthorized systems.

---

## Demo Script (~4-Minute Video Walkthrough)

1. **[0:00–0:45] Problem & Architecture:** Show `scaudit doctor` verifying all 5 static analyzers on Windows 11, noting zero execution of untrusted targets and offline privacy.
2. **[0:45–1:45] Web Dashboard Upload & Overview:** Run `scaudit dashboard --open`, drag/drop the vulnerable `vulpy/bad` folder into the upload zone, watch SSE live tool progress finish, and explore the **Grade F (5.6/100)** overview, severity donut, OWASP 2025 bars, and file risk heatmap.
3. **[1:45–2:45] Finding Deep-Dive:** Click `libuser.py` in the heatmap, filter findings, open a SQL injection finding (`3/3` tool consensus), highlight the Pygments code viewer, CWE-89/OWASP A05:2025/CVSS 9.4 breakdown, and insecure-vs-secure remediation example.
4. **[2:45–3:45] CLI Scan & Compare Proof:** Switch to PowerShell, run `scaudit scan` and `scaudit compare <before_id> <after_id>` showing the remediated project climbing from **F (5.6)** to **A (97.1)** (`+91.5`, 20 findings fixed), and show the scan immediately visible in the dashboard History trend chart.
5. **[3:45–4:00] Wrap-Up:** Highlight SARIF 2.1.0 CI integration and `docs/threat-model.md`.
