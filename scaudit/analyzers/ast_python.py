"""Custom Python AST security rules and intra-procedural source-to-sink tracer."""

from __future__ import annotations

import ast
import time
from pathlib import Path

from scaudit.analyzers.base import RawFinding, ToolExecutionResult, read_snippet_context
from scaudit.core.inventory import InventoryResult
from scaudit.normalize.redact import redact_text
from scaudit.normalize.schema import Confidence, Severity, TaintHop, ToolStatus
from scaudit.storage.repository import ScanRepository

_SOURCE_ATTRS = {
    "args",
    "form",
    "json",
    "values",
    "data",
    "files",
    "cookies",
    "headers",
    "GET",
    "POST",
    "FILES",
    "query_params",
    "argv",
}
_SOURCE_CALLS = {"input", "getenv", "environ.get"}


def _call_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _names_in_expr(node: ast.AST) -> set[str]:
    return {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    return (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and arg.func.attr == "format"
    )


def _is_dynamic_expr(arg: ast.AST) -> bool:
    return not isinstance(arg, ast.Constant)


def _kw_bool(call: ast.Call, name: str) -> bool | None:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
            return kw.value.value
    return None


def _kw_str(call: ast.Call, name: str) -> str | None:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _is_source_expr(expr: ast.AST, param_names: set[str]) -> str | None:
    """Return descriptive symbol if expr looks like an external/untrusted source."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Attribute) and sub.attr in _SOURCE_ATTRS:
            return _call_dotted_name(sub) or sub.attr
        if isinstance(sub, ast.Call):
            cname = _call_dotted_name(sub.func)
            if cname in _SOURCE_CALLS:
                return f"{cname}()"
        if isinstance(sub, ast.Name) and sub.id in param_names:
            return f"param:{sub.id}"
    return None


class _PythonSecurityVisitor(ast.NodeVisitor):
    """AST visitor scanning one Python file for security anti-patterns and intra-procedural taint."""

    def __init__(self, scan_root: Path, rel_path: str, source_lines: list[str]) -> None:
        self.scan_root = scan_root
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.findings: list[RawFinding] = []
        # Stack of per-function taint maps: var_name -> list[TaintHop]
        self._taint_stack: list[dict[str, list[TaintHop]]] = []
        self._param_stack: list[set[str]] = []

    def _line_excerpt(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.source_lines):
            return self.source_lines[line_no - 1].strip()
        return ""

    def _emit(
        self,
        *,
        rule_id: str,
        title: str,
        vuln_family: str,
        severity: Severity,
        confidence: Confidence,
        node: ast.AST,
        cwe_id: str,
        description: str,
        taint_trace: list[TaintHop] | None = None,
    ) -> None:
        start_line = max(1, getattr(node, "lineno", 1))
        end_line = max(start_line, getattr(node, "end_lineno", start_line) or start_line)
        snippet = read_snippet_context(self.scan_root, self.rel_path, start_line, end_line)
        self.findings.append(
            RawFinding(
                tool_name="ast_python",
                rule_id=rule_id,
                title=title,
                vuln_family=vuln_family,
                severity=severity,
                confidence=confidence,
                rel_path=self.rel_path,
                start_line=start_line,
                end_line=end_line,
                start_col=getattr(node, "col_offset", None),
                end_col=getattr(node, "end_col_offset", None),
                snippet_masked=redact_text(snippet),
                cwe_id=cwe_id,
                description=redact_text(description),
                taint_trace=taint_trace or [],
            )
        )

    def _build_sink_trace(self, sink_node: ast.Call, sink_name: str) -> list[TaintHop]:
        if not self._taint_stack:
            return []
        taint_map = self._taint_stack[-1]
        param_names = self._param_stack[-1]

        hops: list[TaintHop] = []
        arg_nodes = [*sink_node.args, *(kw.value for kw in sink_node.keywords)]
        for arg in arg_nodes:
            for name in sorted(_names_in_expr(arg)):
                if name in taint_map:
                    hops.extend(taint_map[name])
                elif name in param_names:
                    hops.append(
                        TaintHop(
                            line=max(1, getattr(sink_node, "lineno", 1)),
                            symbol=name,
                            excerpt=self._line_excerpt(getattr(sink_node, "lineno", 1)),
                            role="source",
                        )
                    )
            direct_src = _is_source_expr(arg, set())
            if direct_src:
                hops.append(
                    TaintHop(
                        line=max(1, getattr(sink_node, "lineno", 1)),
                        symbol=direct_src,
                        excerpt=self._line_excerpt(getattr(sink_node, "lineno", 1)),
                        role="source",
                    )
                )

        if not hops:
            return []
        sink_line = max(1, getattr(sink_node, "lineno", 1))
        hops.append(
            TaintHop(
                line=sink_line,
                symbol=sink_name,
                excerpt=self._line_excerpt(sink_line),
                role="sink",
            )
        )
        # Deduplicate identical hops while preserving flow order.
        deduped: list[TaintHop] = []
        seen: set[tuple[int, str, str]] = set()
        for hop in hops:
            key = (hop.line, hop.symbol, hop.role)
            if key not in seen:
                seen.add(key)
                deduped.append(hop)
        return deduped

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        params = {arg.arg for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)}
        params.discard("self")
        params.discard("cls")
        self._param_stack.append(params)
        self._taint_stack.append({})
        try:
            self.generic_visit(node)
        finally:
            self._taint_stack.pop()
            self._param_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._visit_function(node)

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        if self._taint_stack:
            taint_map = self._taint_stack[-1]
            param_names = self._param_stack[-1]
            line_no = max(1, getattr(node, "lineno", 1))
            src_symbol = _is_source_expr(node.value, param_names)
            propagated_hops: list[TaintHop] = []

            if src_symbol:
                propagated_hops.append(
                    TaintHop(
                        line=line_no,
                        symbol=src_symbol,
                        excerpt=self._line_excerpt(line_no),
                        role="source",
                    )
                )
            else:
                for ref_name in sorted(_names_in_expr(node.value)):
                    if ref_name in taint_map:
                        propagated_hops.extend(taint_map[ref_name])
                        propagated_hops.append(
                            TaintHop(
                                line=line_no,
                                symbol=ref_name,
                                excerpt=self._line_excerpt(line_no),
                                role="propagation",
                            )
                        )

            if propagated_hops:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        taint_map[target.id] = list(propagated_hops)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        cname = _call_dotted_name(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        # 1. SQL injection via dynamic execute/executemany
        if attr in {"execute", "executemany"} and node.args:
            first_arg = node.args[0]
            trace = self._build_sink_trace(node, cname or attr)
            if _is_dynamic_sql_arg(first_arg) or (trace and not isinstance(first_arg, ast.Constant)):
                self._emit(
                    rule_id="ast.python.sql-injection",
                    title="SQL Injection via dynamic query construction",
                    vuln_family="sql-injection",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH if trace else Confidence.MEDIUM,
                    node=node,
                    cwe_id="CWE-89",
                    description="Dynamically formatted SQL passed to database execute(). Use parameterized placeholders.",
                    taint_trace=trace,
                )

        # 2. OS Command injection
        if cname in {"os.system", "os.popen"} or (
            cname.startswith("subprocess.") and _kw_bool(node, "shell") is True
        ):
            trace = self._build_sink_trace(node, cname)
            has_dynamic = any(_is_dynamic_expr(a) for a in node.args) or bool(trace)
            if has_dynamic or _kw_bool(node, "shell") is True:
                self._emit(
                    rule_id="ast.python.command-injection",
                    title="OS Command Injection via shell execution",
                    vuln_family="command-injection",
                    severity=Severity.CRITICAL if trace else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    node=node,
                    cwe_id="CWE-78",
                    description=f"Dangerous shell execution via {cname}(). Prefer subprocess.run with argument lists and shell=False.",
                    taint_trace=trace,
                )

        # 3. Code execution: eval / exec
        if cname in {"eval", "exec"} and node.args and _is_dynamic_expr(node.args[0]):
            trace = self._build_sink_trace(node, cname)
            self._emit(
                rule_id="ast.python.code-injection",
                title=f"Arbitrary code execution via {cname}()",
                vuln_family="code-injection",
                severity=Severity.CRITICAL if trace else Severity.HIGH,
                confidence=Confidence.HIGH,
                node=node,
                cwe_id="CWE-94",
                description=f"Calling {cname}() on dynamic input enables arbitrary Python code execution.",
                taint_trace=trace,
            )

        # 4. Unsafe deserialization: pickle / marshal / shelve / yaml.load
        if cname in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open"}:
            self._emit(
                rule_id="ast.python.insecure-deserialization",
                title=f"Unsafe deserialization via {cname}()",
                vuln_family="insecure-deserialization",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                node=node,
                cwe_id="CWE-502",
                description=f"{cname}() can execute arbitrary code when fed untrusted bytes.",
            )
        elif cname == "yaml.load":
            loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
            loader_name = _call_dotted_name(loader_kw.value) if loader_kw else ""
            if "SafeLoader" not in loader_name and "CSafeLoader" not in loader_name:
                self._emit(
                    rule_id="ast.python.unsafe-yaml-load",
                    title="Unsafe YAML deserialization with yaml.load()",
                    vuln_family="insecure-deserialization",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    node=node,
                    cwe_id="CWE-502",
                    description="yaml.load() without SafeLoader can instantiate arbitrary Python objects. Use yaml.safe_load().",
                )

        # 5. Weak crypto hashes (MD5 / SHA1) unless usedforsecurity=False
        if cname in {"hashlib.md5", "hashlib.sha1"} and _kw_bool(node, "usedforsecurity") is not False:
            self._emit(
                rule_id="ast.python.weak-hash",
                title=f"Weak cryptographic hash algorithm ({cname})",
                vuln_family="weak-crypto",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                node=node,
                cwe_id="CWE-327",
                description=f"{cname} is cryptographically broken for passwords/signatures. Use SHA-256+ or Argon2/bcrypt for passwords.",
            )

        # 6. Disabled TLS certificate validation
        if cname.startswith("requests.") and _kw_bool(node, "verify") is False:
            self._emit(
                rule_id="ast.python.tls-verify-disabled",
                title="TLS certificate verification disabled (verify=False)",
                vuln_family="tls-verification-disabled",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                node=node,
                cwe_id="CWE-295",
                description="Setting verify=False exposes HTTPS requests to Man-in-the-Middle attacks.",
            )

        # 7. Flask debug=True or bind 0.0.0.0
        if attr == "run" and (_kw_bool(node, "debug") is True or _kw_str(node, "host") == "0.0.0.0"):  # noqa: S104
            self._emit(
                rule_id="ast.python.flask-debug-or-host",
                title="Flask development server running with debug=True or 0.0.0.0 bind",
                vuln_family="debug-enabled",
                severity=Severity.HIGH if _kw_bool(node, "debug") is True else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                node=node,
                cwe_id="CWE-489",
                description="Flask debug=True exposes the Werkzeug interactive debugger allowing remote code execution.",
            )

        # 8. Template injection / XSS sinks
        if cname in {"flask.render_template_string", "render_template_string", "mark_safe", "Markup"}:
            if node.args and _is_dynamic_expr(node.args[0]):
                trace = self._build_sink_trace(node, cname)
                self._emit(
                    rule_id="ast.python.ssti-or-xss",
                    title=f"Potential XSS / Template Injection via {cname}()",
                    vuln_family="xss",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH if trace else Confidence.MEDIUM,
                    node=node,
                    cwe_id="CWE-79",
                    description=f"Passing dynamic strings to {cname}() bypasses HTML auto-escaping.",
                    taint_trace=trace,
                )

        # 9. Insecure temporary file
        if cname == "tempfile.mktemp":
            self._emit(
                rule_id="ast.python.insecure-mktemp",
                title="Insecure temporary file creation via tempfile.mktemp()",
                vuln_family="insecure-temp-file",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                node=node,
                cwe_id="CWE-377",
                description="tempfile.mktemp() is vulnerable to TOCTOU symlink races. Use NamedTemporaryFile or TemporaryDirectory.",
            )

        # 10. Path traversal on open() with traced untrusted path
        if cname == "open" and node.args and _is_dynamic_expr(node.args[0]):
            trace = self._build_sink_trace(node, "open")
            if trace:
                self._emit(
                    rule_id="ast.python.path-traversal",
                    title="Potential Path Traversal in file open()",
                    vuln_family="path-traversal",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    node=node,
                    cwe_id="CWE-22",
                    description="Untrusted input flows into open() without validated directory containment.",
                    taint_trace=trace,
                )

        self.generic_visit(node)


class PythonAstAdapter:
    """In-process static Python AST analyzer (never imports or runs target code)."""

    name = "ast_python"
    supports_offline = True

    def check_available(self) -> tuple[bool, str, str]:
        import platform  # noqa: PLC0415

        return True, f"stdlib ast (Python {platform.python_version()})", ""

    def run(
        self,
        scan_root: Path,
        inventory: InventoryResult,
        *,
        timeout_s: int,
        offline: bool,
        repo: ScanRepository | None = None,
    ) -> ToolExecutionResult:
        del timeout_s, offline, repo
        t0 = time.perf_counter()
        _, version_str, _ = self.check_available()

        py_files = [fe for fe in inventory.files if fe.language == "Python"]
        if not py_files:
            return ToolExecutionResult(
                tool_name=self.name,
                status=ToolStatus.SKIPPED,
                tool_version=version_str,
                duration_ms=int((time.perf_counter() - t0) * 1000),
                error_message="No Python files in scan inventory.",
            )

        findings: list[RawFinding] = []
        for fe in py_files:
            fpath = scan_root / fe.rel_path
            try:
                source = fpath.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=fe.rel_path)
            except (OSError, SyntaxError):
                continue

            visitor = _PythonSecurityVisitor(scan_root, fe.rel_path, source.splitlines())
            visitor.visit(tree)
            findings.extend(visitor.findings)

        return ToolExecutionResult(
            tool_name=self.name,
            status=ToolStatus.SUCCESS,
            tool_version=version_str,
            duration_ms=int((time.perf_counter() - t0) * 1000),
            findings=findings,
        )
