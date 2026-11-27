#!/usr/bin/env python3
"""
CodeAlpha Cyber Security Internship — Task 3: Secure Coding Review (Python AST SAST Auditor)
Author: Narendra Vijay Borhade (Student ID: CA/DF1/437829)

Audits Python source files using AST inspection + security heuristics, mapping findings
to CWE, OWASP Top 10 (2021), severity, exact line numbers, and concrete remediation steps.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List

SECRET_VAR_RE = re.compile(r"(secret|password|passwd|api_key|api_token|token|private_key)", re.I)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    snippet: str
    remediation: str


class PythonSASTVisitor(ast.NodeVisitor):
    def __init__(self, filepath: str, lines: List[str]) -> None:
        self.filepath = filepath
        self.lines = lines
        self.findings: List[Finding] = []

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add(self, rule_id: str, title: str, severity: str, cwe: str, owasp: str, lineno: int, remediation: str) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                cwe=cwe,
                owasp=owasp,
                file=self.filepath,
                line=lineno,
                snippet=self._snippet(lineno),
                remediation=remediation,
            )
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                name = target.id
                # Hardcoded secrets
                if SECRET_VAR_RE.search(name) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if len(node.value.value.strip()) >= 6:
                        self._add(
                            "SAST-001",
                            f"Hardcoded Secret in Variable '{name}'",
                            "HIGH",
                            "CWE-798",
                            "A07:2021 Identification and Authentication Failures",
                            node.lineno,
                            "Load secrets from environment variables or a secret manager (e.g., os.environ.get()).",
                        )
                # Debug mode enabled
                if name.upper() in ("DEBUG", "DEBUG_MODE") and isinstance(node.value, ast.Constant) and node.value.value is True:
                    self._add(
                        "SAST-008",
                        "Debug Mode Enabled in Source Code",
                        "MEDIUM",
                        "CWE-489",
                        "A05:2021 Security Misconfiguration",
                        node.lineno,
                        "Set DEBUG_MODE = False by default and control debug flags strictly via non-production env vars.",
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._get_call_name(node.func)

        # Weak hashing (MD5 / SHA1)
        if func_name in ("hashlib.md5", "hashlib.sha1"):
            self._add(
                "SAST-002",
                f"Weak Cryptographic Hash ({func_name})",
                "HIGH",
                "CWE-328",
                "A02:2021 Cryptographic Failures",
                node.lineno,
                "Use a salted memory-hard KDF (hashlib.scrypt, Argon2id, or bcrypt) for passwords, or SHA-256+ for integrity.",
            )

        # SQL Injection via f-string / string formatting in execute()
        if func_name.endswith(".execute") and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, (ast.JoinedStr, ast.BinOp)):
                self._add(
                    "SAST-003",
                    "SQL Injection via Dynamic Query Construction",
                    "CRITICAL",
                    "CWE-89",
                    "A03:2021 Injection",
                    node.lineno,
                    "Use parameterized queries (e.g., cursor.execute('SELECT ... WHERE user = ?', (user,))).",
                )
            elif isinstance(arg0, ast.Name):
                # Check if variable was built via f-string in nearby lines
                src_window = "\n".join(self.lines[max(0, node.lineno - 5) : node.lineno])
                if re.search(rf"\b{re.escape(arg0.id)}\s*=\s*f[\"']", src_window):
                    self._add(
                        "SAST-003",
                        "SQL Injection via f-string Query Variable",
                        "CRITICAL",
                        "CWE-89",
                        "A03:2021 Injection",
                        node.lineno,
                        "Replace interpolated SQL strings with parameterized placeholders (?, %s) and bound tuples.",
                    )

        # OS Command Injection via subprocess(..., shell=True) or os.system
        if func_name == "os.system" or (
            func_name.startswith("subprocess.")
            and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
        ):
            self._add(
                "SAST-004",
                f"OS Command Injection Risk ({func_name} with shell=True)",
                "CRITICAL",
                "CWE-78",
                "A03:2021 Injection",
                node.lineno,
                "Pass command arguments as a list with shell=False and strictly validate inputs against an allowlist.",
            )

        # Unsafe Deserialization (pickle.loads / yaml.load without SafeLoader)
        if func_name in ("pickle.loads", "pickle.load"):
            self._add(
                "SAST-005",
                f"Insecure Deserialization ({func_name})",
                "CRITICAL",
                "CWE-502",
                "A08:2021 Software and Data Integrity Failures",
                node.lineno,
                "Never unpickle untrusted data. Use JSON paired with HMAC-SHA256 signature verification.",
            )

        # Path traversal heuristic: os.path.join used directly without resolve/basename check
        if func_name == "os.path.join":
            src_window = "\n".join(self.lines[max(0, node.lineno - 1) : min(len(self.lines), node.lineno + 4)])
            if "open(" in src_window and "resolve()" not in src_window and "basename" not in src_window:
                self._add(
                    "SAST-006",
                    "Potential Path Traversal in File Open",
                    "HIGH",
                    "CWE-22",
                    "A01:2021 Broken Access Control",
                    node.lineno,
                    "Canonicalize paths with Path.resolve(), strip directory components, and verify containment within base_dir.",
                )

        # Arbitrary code execution via eval/exec
        if func_name in ("eval", "exec"):
            self._add(
                "SAST-007",
                f"Arbitrary Code Execution via {func_name}()",
                "CRITICAL",
                "CWE-94",
                "A03:2021 Injection",
                node.lineno,
                "Remove eval()/exec(). Use ast.literal_eval() for safe literal parsing or a strict expression parser.",
            )

        self.generic_visit(node)

    @staticmethod
    def _get_call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = PythonSASTVisitor._get_call_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""


def audit_path(target: Path) -> List[Finding]:
    files = [target] if target.is_file() else sorted(target.rglob("*.py"))
    all_findings: List[Finding] = []
    for py_file in files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        visitor = PythonSASTVisitor(str(py_file), source.splitlines())
        visitor.visit(tree)
        all_findings.extend(visitor.findings)
    return all_findings


def export_markdown(findings: List[Finding], target: str, out_path: Path) -> None:
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ordered = sorted(findings, key=lambda f: (sev_order.get(f.severity, 9), f.file, f.line))
    counts = {s: sum(1 for f in ordered if f.severity == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    lines = [
        "# Secure Coding Review — SAST Audit Report",
        "",
        f"- **Target Audited:** `{target}`",
        f"- **Date:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Total Findings:** {len(ordered)} (Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, Medium: {counts['MEDIUM']}, Low: {counts['LOW']})",
        "",
    ]
    if not ordered:
        lines.append("**Result:** No vulnerabilities detected. All static security checks passed.")
    else:
        lines.extend([
            "## Findings Summary",
            "",
            "| Rule | Severity | CWE | OWASP Top 10 | Line | Vulnerability |",
            "|---|---|---|---|---:|---|",
        ])
        for f in ordered:
            lines.append(f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.owasp} | {f.line} | {f.title} |")
        lines.extend(["", "## Detailed Findings & Remediation"])
        for f in ordered:
            lines.extend([
                f"### [{f.severity}] {f.rule_id}: {f.title}",
                f"- **Location:** `{f.file}:{f.line}`",
                f"- **Classification:** {f.cwe} | {f.owasp}",
                f"- **Vulnerable Code:** `{f.snippet}`",
                f"- **Remediation:** {f.remediation}",
                "",
            ])
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="CodeAlpha Task 3 — Python AST SAST Auditor")
    parser.add_argument("target", help="Python file or directory to audit")
    parser.add_argument("--export-md", help="Export Markdown audit report")
    parser.add_argument("--export-json", help="Export JSON audit report")
    args = parser.parse_args()

    target_path = Path(args.target)
    findings = audit_path(target_path)

    print(f"CodeAlpha Secure Coding Review — SAST Audit ({target_path})")
    print("=" * 72)
    if not findings:
        print("[PASS] 0 security vulnerabilities detected.")
    else:
        for f in findings:
            print(f"[{f.severity:<8}] {f.rule_id} ({f.cwe}) line {f.line}: {f.title}")
            print(f"           Code: {f.snippet}")
            print(f"           Fix : {f.remediation}\n")
    print("=" * 72)
    print(f"Total findings: {len(findings)}")

    if args.export_md:
        export_markdown(findings, str(target_path), Path(args.export_md))
        print(f"[+] Markdown report saved -> {args.export_md}")
    if args.export_json:
        Path(args.export_json).write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")
        print(f"[+] JSON report saved     -> {args.export_json}")


if __name__ == "__main__":
    main()
