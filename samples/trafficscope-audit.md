# SecureCodeAudit Report — CodeAlpha_TrafficScope

- **Scan ID:** `scn_66e60bcc590b`
- **Target:** `D:\CodeAlpha_TrafficScope` (git_repo)
- **Timestamp (UTC):** 2026-12-02T08:24:53+00:00
- **Security Grade:** **A** (99.8/100)
- **Files Analyzed:** 74 (13953 LOC) | **Skipped:** 27
- **Mode:** Online

## Severity Summary

| Critical | High | Medium | Low | Info |
| :---: | :---: | :---: | :---: | :---: |
| 0 | 0 | 0 | 1 | 23 |

## Scoring Transparency

- **Active Weighted Points:** 1.0 across 13.953 KLOC
- **Calculated Penalty:** 0.18
- **Grade Caps Applied:** None

## Analyzer Execution

| Analyzer | Status | Version | Findings | Duration (ms) | Notes |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `bandit` | success | `__main__.py 1.9.4` | 19 | 1671 | - |
| `semgrep` | success | `semgrep 1.187.0` | 0 | 5130 | - |
| `secrets` | success | `detect-secrets installed + regex/entropy` | 0 | 2467 | - |
| `deps` | success | `static-manifest + OSV API v1` | 8 | 64 | - |
| `ast_python` | success | `stdlib ast (Python 3.13.13)` | 0 | 124 | - |

## Top Riskiest Files

| File | Language | LOC | Findings | Risk Score |
| :--- | :--- | ---: | ---: | ---: |
| `capture/capturer.py` | Python | 249 | 1 | 4.0 |
| `reassembly/tcp_reassembler.py` | Python | 357 | 8 | 0.0 |
| `requirements.txt` | Dependencies | 8 | 8 | 0.0 |
| `analyzer/rules/scan_rule.py` | Python | 110 | 2 | 0.0 |
| `dashboard/web/controller.py` | Python | 816 | 2 | 0.0 |
| `reassembly/ip_defrag.py` | Python | 180 | 2 | 0.0 |
| `pipeline.py` | Python | 371 | 1 | 0.0 |

## Detailed Findings

### 1. [LOW] Try Except Pass (`fnd_cb795d665481`)

- **Location:** `capture/capturer.py:264`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 2.5 (`CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from low severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
262:             try:
263:                 self._socket.close()
264:             except Exception:
265:                 pass
266:         self._socket = None
267:         self._socket_owned = False
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 2. [INFO] Assert Used (`fnd_a873545941a0`)

- **Location:** `analyzer/rules/scan_rule.py:52`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
50:     def _check_syn_flood_locked(self, pkt: ParsedPacket, cutoff: float) -> Alert | None:
51:         """Update per-pair SYN window and emit SYN_FLOOD alert when threshold is crossed."""
52:         assert pkt.ip_src is not None and pkt.ip_dst is not None
53:         syn_dq = self._syn_windows[(pkt.ip_src, pkt.ip_dst)]
54:         syn_dq.append(pkt.timestamp)
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 3. [INFO] Assert Used (`fnd_9ade327a42ee`)

- **Location:** `analyzer/rules/scan_rule.py:77`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
75:     def _check_port_sweep_locked(self, pkt: ParsedPacket, cutoff: float) -> Alert | None:
76:         """Update per-source unique port window and emit PORT_SWEEP alert when crossed."""
77:         assert pkt.ip_src is not None and pkt.transport_proto is not None
78:         assert pkt.dst_port is not None
79:         port_dq = self._port_windows[(pkt.ip_src, pkt.transport_proto)]
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 4. [INFO] Assert Used (`fnd_a9ff91e06aed`)

- **Location:** `dashboard/web/controller.py:361`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
359:             default=default_thread_count(),
360:         )
361:         assert threads is not None
362:         baseline = _safe_float(
363:             opts.get("baseline_seconds"),
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 5. [INFO] Assert Used (`fnd_cce76a73fb5a`)

- **Location:** `dashboard/web/controller.py:369`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
367:             default=60.0,
368:         )
369:         assert baseline is not None
370:         count = _safe_int(opts.get("count"), "count", minimum=1, maximum=5_000_000, default=None)
371:         timeout = _safe_float(
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 6. [INFO] Assert Used (`fnd_5e83ba367767`)

- **Location:** `pipeline.py:190`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
188:     def _log_verbose(self, pkt: ParsedPacket, alerts: list[Alert]) -> None:
189:         """Print concise packet and alert lines thread-safely."""
190:         assert self._console is not None
191:         with self._print_lock:
192:             self._console.print(f"[dim]{pkt!r}[/dim]", highlight=False)
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 7. [INFO] Assert Used (`fnd_5eb76d51b88d`)

- **Location:** `reassembly/ip_defrag.py:86`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
85:             return assembly
86:         assert pkt.ip_src is not None and pkt.ip_dst is not None
87:         assert pkt.ip_proto is not None and pkt.ip_id is not None
88:         assembly = _FragmentAssembly(
89:             created_at=pkt.timestamp,
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 8. [INFO] Assert Used (`fnd_7d9e22df1a68`)

- **Location:** `reassembly/ip_defrag.py:132`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
131: 
132:         assert pkt.ip_id is not None and pkt.ip_src is not None
133:         assert pkt.ip_dst is not None and pkt.ip_proto is not None
134:         frag_data = pkt.ip_fragment_data or pkt.payload_bytes
135:         key: FragKey = (pkt.ip_id, pkt.ip_src, pkt.ip_dst, pkt.ip_proto)
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 9. [INFO] Assert Used (`fnd_3b3b1726a97a`)

- **Location:** `reassembly/tcp_reassembler.py:29`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
27: def _infer_endpoints(pkt: ParsedPacket) -> tuple[tuple[str, int], tuple[str, int]]:
28:     """Determine (client_endpoint, server_endpoint) for a TCP packet."""
29:     assert pkt.ip_src is not None and pkt.ip_dst is not None
30:     sport = pkt.src_port or 0
31:     dport = pkt.dst_port or 0
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 10. [INFO] Assert Used (`fnd_4eb54ac59c18`)

- **Location:** `reassembly/tcp_reassembler.py:102`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
100:     ) -> None:
101:         """Assemble payload bytes for one TCP segment and append to stream conversation."""
102:         assert pkt.tcp_seq is not None
103:         if not pkt.payload_bytes:
104:             return
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 11. [INFO] Assert Used (`fnd_c86f37d0d81f`)

- **Location:** `reassembly/tcp_reassembler.py:170`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
168:     def _buffer_pre_pending(self, dir_buf: DirectionBuffer, seq: int, payload: bytes) -> None:
169:         """Store detached earlier segments arriving mid-stream before base_seq."""
170:         assert dir_buf.base_seq is not None
171:         dir_buf.out_of_order_count += 1
172:         pending_total = sum(len(item[1]) for item in dir_buf.pre_pending)
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 12. [INFO] Assert Used (`fnd_d5f13a72a655`)

- **Location:** `reassembly/tcp_reassembler.py:188`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
186:     def _drain_pre_pending(self, dir_buf: DirectionBuffer, prefix_parts: list[bytes]) -> None:
187:         """Prepend any buffered earlier mid-stream segments now contiguous with base_seq."""
188:         assert dir_buf.base_seq is not None
189:         while dir_buf.pre_pending:
190:             seg_seq, seg_data = dir_buf.pre_pending[0]
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 13. [INFO] Assert Used (`fnd_946300904086`)

- **Location:** `reassembly/tcp_reassembler.py:212`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
210:     ) -> tuple[bytes, bool] | None:
211:         """Handle segments arriving before base_seq when capture started mid-stream."""
212:         assert dir_buf.base_seq is not None and dir_buf.next_seq is not None
213:         if dir_buf.isn_anchored or _seq_diff(seq, dir_buf.base_seq) >= 0:
214:             return None
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 14. [INFO] Assert Used (`fnd_4c930e2371e0`)

- **Location:** `reassembly/tcp_reassembler.py:245`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
243:     ) -> None:
244:         """Store an out-of-order segment in sequence-sorted pending list."""
245:         assert dir_buf.next_seq is not None
246:         dir_buf.out_of_order_count += 1
247:         pending_total = sum(len(item[1]) for item in dir_buf.pending)
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 15. [INFO] Assert Used (`fnd_dcf300e03f8a`)

- **Location:** `reassembly/tcp_reassembler.py:274`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
272:             return midstream_res
273: 
274:         assert dir_buf.next_seq is not None
275:         offset = _seq_diff(seq, dir_buf.next_seq)
276:         if offset + len(payload) <= 0:
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 16. [INFO] Assert Used (`fnd_991400b408d7`)

- **Location:** `reassembly/tcp_reassembler.py:297`
- **Classification:** `CWE-703` (Improper Check or Handling of Exceptional Conditions) | **A10:2025 - Mishandling of Exceptional Conditions**
- **CVSS v3.1:** 0.0 (`CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N`)
  - *Justification:* CVSS v3.1 baseline estimate derived from info severity class.
- **Confidence & Consensus:** high (1 tool(s): bandit)
- **Triage Status:** `open`

```text
295:     def _drain_pending(self, dir_buf: DirectionBuffer, out: bytearray) -> None:
296:         """Consume all pending out-of-order segments now contiguous with next_seq."""
297:         assert dir_buf.next_seq is not None
298:         while dir_buf.pending:
299:             seg_seq, seg_data = dir_buf.pending[0]
```

**Why this is dangerous:** Static analysis flagged a pattern that violates secure coding hardening guidelines and increases attack surface.

**How to fix:**

- Review the highlighted line and verify untrusted inputs, error paths, and access controls are handled defensively.

### 17. [INFO] Unpinned dependency 'scapy' cannot be verified statically (`fnd_beb2a66e04b9`)

- **Location:** `requirements.txt:1`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
1: scapy>=2.5.0
2: rich>=13.7.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 18. [INFO] Unpinned dependency 'rich' cannot be verified statically (`fnd_e1a2f671126d`)

- **Location:** `requirements.txt:2`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
1: scapy>=2.5.0
2: rich>=13.7.0
3: textual>=0.60.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 19. [INFO] Unpinned dependency 'textual' cannot be verified statically (`fnd_f9111777fe90`)

- **Location:** `requirements.txt:3`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
2: rich>=13.7.0
3: textual>=0.60.0
4: numpy>=1.26.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 20. [INFO] Unpinned dependency 'numpy' cannot be verified statically (`fnd_60bea0583a10`)

- **Location:** `requirements.txt:4`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
3: textual>=0.60.0
4: numpy>=1.26.0
5: pandas>=2.2.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 21. [INFO] Unpinned dependency 'pandas' cannot be verified statically (`fnd_4fd930dd6131`)

- **Location:** `requirements.txt:5`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
4: numpy>=1.26.0
5: pandas>=2.2.0
6: scikit-learn>=1.4.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 22. [INFO] Unpinned dependency 'scikit-learn' cannot be verified statically (`fnd_4f70e6ca59b7`)

- **Location:** `requirements.txt:6`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
5: pandas>=2.2.0
6: scikit-learn>=1.4.0
7: pytest>=8.0.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 23. [INFO] Unpinned dependency 'pytest' cannot be verified statically (`fnd_51c20b5265b2`)

- **Location:** `requirements.txt:7`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
6: scikit-learn>=1.4.0
7: pytest>=8.0.0
8: flask>=3.0.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

### 24. [INFO] Unpinned dependency 'flask' cannot be verified statically (`fnd_adb2aaf0dfce`)

- **Location:** `requirements.txt:8`
- **Classification:** `CWE-1104` (Use of Unmaintained or Unpinned Third-Party Components) | **A03:2025 - Software Supply Chain Failures**
- **CVSS v3.1:** 3.7 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`)
  - *Justification:* CVSS v3.1: Unpinned dependency specifier increases supply-chain drift risk.
- **Confidence & Consensus:** low (1 tool(s): deps)
- **Triage Status:** `open`

```text
7: pytest>=8.0.0
8: flask>=3.0.0
```

**Why this is dangerous:** Open version ranges without a lockfile prevent deterministic builds and static vulnerability verification.

**How to fix:**

- Generate a deterministic lockfile (uv.lock, poetry.lock, or pip-compile requirements.txt) with exact == versions.

## Skipped / Unsupported Files

- `.git` — `ignored_vendor_dir` (Excluded standard directory '.git'.)
- `.pytest_cache` — `ignored_vendor_dir` (Excluded standard directory '.pytest_cache'.)
- `.venv` — `ignored_vendor_dir` (Excluded standard directory '.venv'.)
- `__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `.gitignore` — `unsupported_extension` (Extension '(none)' is unsupported.)
- `LICENSE` — `unsupported_extension` (Extension '(none)' is unsupported.)
- `README.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `analyzer/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `analyzer/rules/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `capture/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `dashboard/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `dashboard/web/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `dashboard/web/static/css/style.css` — `unsupported_extension` (Extension '.css' is unsupported.)
- `dashboard/widgets/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `docs/architecture.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `docs/benchmark_results.md` — `unsupported_extension` (Extension '.md' is unsupported.)
- `export/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `fingerprint/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `output/pcap/http_test.pcap` — `binary_file` (Binary asset skipped.)
- `output/pcap/live_20261125_172316_542144.pcap` — `oversized` (11026897 bytes exceeds single-file cap.)
- `output/pcap/my_capture.pcap` — `binary_file` (Binary asset skipped.)
- `parser/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `parser/layers/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `parser/protocols/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `profiler/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `reassembly/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
- `tests/__pycache__` — `ignored_vendor_dir` (Excluded standard directory '`__pycache__`'.)
