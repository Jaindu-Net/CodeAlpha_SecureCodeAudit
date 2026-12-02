# SecureCodeAudit Architecture

## 1. High-Level System Overview

SecureCodeAudit (`scaudit`) is built as a modular static-analysis core shared identically by both the **Typer CLI** and the **FastAPI Web Dashboard**. Neither interface embeds separate scanning logic or separate databases—both invoke `scaudit.core.pipeline.run_scan_pipeline()` and persist into the same SQLite WAL database.

```mermaid
flowchart TB
    subgraph Interfaces["User Interfaces"]
        CLI["Typer CLI (scaudit)"]
        WEB["FastAPI Web Dashboard (127.0.0.1:8080)"]
    end

    subgraph Core["Ingestion & Inventory"]
        ING["Safe Ingest (zip-slip, zip-bomb, symlink, reserved-name guards)"]
        INV["Static Inventory (Language detect, LOC, skips, manifests)"]
    end

    subgraph Analyzers["Parallel Static Analyzers (Subprocess / AST, Never Execute Target)"]
        B["Bandit (Python)"]
        S["Semgrep / Opengrep (Local YAML rules/)"]
        SEC["Secrets (detect-secrets + Regex/Entropy)"]
        DEP["Dependencies (Static Manifests -> OSV Batch API)"]
        AST["Python AST + Intra-Procedural Trace"]
    end

    subgraph Post["Normalization, Enrichment & Scoring"]
        MAP["Normalize + Redact Secrets"]
        DEDUP["Cross-Tool Clustering + Consensus"]
        ENR["Enrich (OWASP 2025, 2025 CWE Top 25, CVSS v3.1/v4.0, KB)"]
        SCR["Transparent A-F Scorer"]
    end

    subgraph Outputs["Persistence & Deliverables"]
        DB[("SQLite WAL DB")]
        REP["Reports (HTML, MD, JSON, SARIF 2.1.0, Coding Guide)"]
        FIX["Dry-Run Patch Generator (scaudit fix)"]
    end

    CLI --> ING
    WEB --> ING
    ING --> INV --> Analyzers
    B & S & SEC & DEP & AST --> MAP --> DEDUP --> ENR --> SCR --> DB
    DB --> CLI & WEB & REP & FIX
```

## 2. Core Design Decisions

- **Zero Execution of Scanned Code:** Uploaded code and local paths are never imported (`importlib`), compiled/run, or passed to build tools. Even dependency scanning parses `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, and `go.mod` in pure Python rather than calling `pip` (which can execute untrusted `setup.py` hooks).
- **Controlled Subprocess Isolation:** Bandit and Semgrep run via `subprocess.run(..., shell=False)` with `PYTHONUTF8=1`, explicit timeouts, and controlled configs (`--ini` override for Bandit; local `rules/` + `--no-git-ignore --disable-version-check --metrics=off` for Semgrep) so configuration files inside untrusted repositories cannot suppress checks.
- **Consensus Deduplication:** Findings across analyzers on the same file within `±3` lines and sharing a vulnerability family or CWE ID merge into one canonical `Finding`, incrementing `consensus_count` and elevating confidence to `high` when 2+ analyzers agree.
- **Transparent A–F Scoring:** Every scan records `ScoreBreakdown` (`kloc`, `active_weighted_points`, exponential LOC-normalized penalty `100 * (1 - exp(-density / 40))`, and active severity grade caps: `>=1 Critical -> max D (59.0)`, `>=1 High -> max C (74.0)`). Findings triaged as `false_positive` or `accepted_risk` are excluded from active risk calculation.
- **Zero-CDN Offline Web UI:** All CSS (including generated Pygments dark/light themes), JS modules, and Chart.js UMD assets live under `scaudit/web/static/`, protected by `Content-Security-Policy: default-src 'self'` and double-submit CSRF tokens.
