"""
Static Security Analyzer Module
================================
Performs AST-based static analysis on Python code to detect
dangerous patterns BEFORE execution. This is Layer 2 of the
security pipeline — catches threats at the code structure level.

Detection categories:
    - Dangerous imports (os, sys, subprocess, etc.)
    - Dangerous function calls (exec, eval, compile, open, etc.)
    - Dunder attribute access (__subclasses__, __globals__, etc.)
    - Code obfuscation attempts (base64 decode, chr() building)
    - File I/O operations
    - Network operations
"""

import ast
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Severity level of a security finding."""
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"
    BLOCKED = "BLOCKED"


@dataclass
class SecurityFinding:
    """A single security finding from static analysis."""
    severity: Severity
    category: str
    description: str
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "severity": self.severity.value,
            "category": self.category,
            "description": self.description,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
        }


@dataclass
class SecurityReport:
    """Complete security report from static analysis."""
    findings: list[SecurityFinding] = field(default_factory=list)
    is_safe: bool = True
    highest_severity: Severity = Severity.INFO
    summary: str = ""

    def add_finding(self, finding: SecurityFinding):
        self.findings.append(finding)
        if finding.severity.value in ("CRITICAL", "BLOCKED"):
            self.is_safe = False
        # Update highest severity
        severity_order = [Severity.INFO, Severity.WARNING, Severity.CRITICAL, Severity.BLOCKED]
        if severity_order.index(finding.severity) > severity_order.index(self.highest_severity):
            self.highest_severity = finding.severity

    def to_dict(self) -> dict:
        return {
            "is_safe": self.is_safe,
            "highest_severity": self.highest_severity.value,
            "finding_count": len(self.findings),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }


class StaticAnalyzer:
    """
    AST-based static security analyzer for Python code.

    Walks the Abstract Syntax Tree and checks every node against
    a comprehensive set of security rules. Reports all findings
    with severity levels.
    """

    # Modules that provide dangerous capabilities
    DANGEROUS_MODULES = {
        # System access
        "os": "Operating system interface — file/process manipulation",
        "sys": "System-specific parameters — interpreter access",
        "subprocess": "Subprocess management — arbitrary command execution",
        "shutil": "File operations — copy/move/delete files",
        "pathlib": "Filesystem paths — file access",
        # Code execution
        "importlib": "Dynamic import system — bypass import restrictions",
        "code": "Interactive interpreter — unrestricted code execution",
        "codeop": "Code compilation — compile arbitrary code",
        "compileall": "Byte-compilation — compile Python files",
        "runpy": "Run Python modules — execute arbitrary modules",
        # Network
        "socket": "Low-level networking — arbitrary network connections",
        "http": "HTTP protocol — web requests",
        "urllib": "URL handling — web requests",
        "requests": "HTTP library — web requests",
        "ftplib": "FTP client — file transfers",
        "smtplib": "SMTP client — send emails",
        "xmlrpc": "XML-RPC — remote procedure calls",
        # Low-level
        "ctypes": "C-compatible data types — memory manipulation",
        "multiprocessing": "Process-based parallelism — spawn processes",
        "threading": "Thread-based parallelism — spawn threads",
        "signal": "Signal handling — process signals",
        "_thread": "Low-level threading — spawn threads",
        # Serialization (code execution vectors)
        "pickle": "Object serialization — arbitrary code execution on deserialize",
        "shelve": "Object persistence — uses pickle internally",
        "marshal": "Internal Python serialization — code object serialization",
        # Filesystem
        "glob": "Pathname pattern expansion — filesystem enumeration",
        "fnmatch": "Filename matching — filesystem patterns",
        "tempfile": "Temporary files — filesystem access",
        "io": "Core I/O — file operations",
    }

    # Built-in functions that are dangerous
    DANGEROUS_BUILTINS = {
        "exec": "Execute arbitrary Python code",
        "eval": "Evaluate arbitrary Python expressions",
        "compile": "Compile source into code object",
        "__import__": "Dynamic import — bypass import restrictions",
        "open": "Open files — filesystem access",
        "input": "Read from stdin — potential for injection",
        "breakpoint": "Debugger access — interactive interpreter",
        "globals": "Access global namespace — variable manipulation",
        "locals": "Access local namespace — variable manipulation",
        "vars": "Access object namespace — attribute manipulation",
        "dir": "List attributes — information disclosure",
        "getattr": "Dynamic attribute access — bypass restrictions",
        "setattr": "Dynamic attribute setting — object manipulation",
        "delattr": "Dynamic attribute deletion — object manipulation",
        "type": "Metaclass creation — dynamic class creation",
        "memoryview": "Memory access — low-level memory operations",
    }

    # Dangerous dunder attributes
    DANGEROUS_DUNDERS = {
        "__subclasses__": "Access class hierarchy — sandbox escape",
        "__globals__": "Access global namespace — variable theft",
        "__builtins__": "Access builtin namespace — function access",
        "__import__": "Dynamic import — bypass restrictions",
        "__loader__": "Module loader — filesystem access",
        "__spec__": "Module spec — module metadata access",
        "__code__": "Code object access — bytecode manipulation",
        "__class__": "Class access — type system manipulation",
        "__bases__": "Base class access — hierarchy traversal",
        "__mro__": "Method resolution order — hierarchy traversal",
        "__dict__": "Object namespace — attribute access",
        "__file__": "Module file path — information disclosure",
    }

    # Obfuscation patterns in string literals
    OBFUSCATION_KEYWORDS = [
        "base64", "decode", "encode", "\\x", "\\u",
        "chr(", "ord(", "bytearray", "bytes.fromhex",
    ]

    def __init__(self):
        self._scan_count = 0
        self._block_count = 0

    @property
    def stats(self) -> dict:
        return {
            "total_scans": self._scan_count,
            "total_blocked": self._block_count,
            "block_rate": (
                f"{(self._block_count / self._scan_count * 100):.1f}%"
                if self._scan_count > 0 else "N/A"
            ),
        }

    def analyze(self, code: str, mode: str = "exec") -> SecurityReport:
        """
        Perform static security analysis on Python code.

        Args:
            code: Python source code to analyze.
            mode: Parse mode — 'exec' for scripts, 'eval' for expressions.

        Returns:
            SecurityReport with all findings.
        """
        self._scan_count += 1
        report = SecurityReport()

        try:
            tree = ast.parse(code, mode=mode)
        except SyntaxError as e:
            report.add_finding(SecurityFinding(
                severity=Severity.WARNING,
                category="SYNTAX_ERROR",
                description=f"Failed to parse code: {e.msg}",
                line_number=e.lineno,
            ))
            report.summary = "Code contains syntax errors"
            return report

        # Walk every node in the AST
        for node in ast.walk(tree):
            self._check_imports(node, report)
            self._check_function_calls(node, report)
            self._check_attribute_access(node, report)
            self._check_string_literals(node, report)
            self._check_comprehension_bombs(node, report)

        # Build summary
        if report.is_safe:
            report.summary = f"No critical issues found ({len(report.findings)} info/warnings)"
        else:
            critical_count = sum(
                1 for f in report.findings
                if f.severity in (Severity.CRITICAL, Severity.BLOCKED)
            )
            report.summary = f"UNSAFE: {critical_count} critical finding(s) detected"
            self._block_count += 1

        return report

    def _check_imports(self, node: ast.AST, report: SecurityReport):
        """Check for dangerous module imports."""
        if isinstance(node, ast.Import):
            for alias in node.names:
                module_name = alias.name.split('.')[0]
                if module_name in self.DANGEROUS_MODULES:
                    report.add_finding(SecurityFinding(
                        severity=Severity.BLOCKED,
                        category="DANGEROUS_IMPORT",
                        description=(
                            f"Import of restricted module '{alias.name}': "
                            f"{self.DANGEROUS_MODULES[module_name]}"
                        ),
                        line_number=getattr(node, 'lineno', None),
                        code_snippet=f"import {alias.name}",
                    ))

        elif isinstance(node, ast.ImportFrom):
            if node.module:
                module_name = node.module.split('.')[0]
                if module_name in self.DANGEROUS_MODULES:
                    names = ', '.join(alias.name for alias in node.names)
                    report.add_finding(SecurityFinding(
                        severity=Severity.BLOCKED,
                        category="DANGEROUS_IMPORT",
                        description=(
                            f"Import from restricted module '{node.module}': "
                            f"{self.DANGEROUS_MODULES[module_name]}"
                        ),
                        line_number=getattr(node, 'lineno', None),
                        code_snippet=f"from {node.module} import {names}",
                    ))

    def _check_function_calls(self, node: ast.AST, report: SecurityReport):
        """Check for dangerous function calls."""
        if not isinstance(node, ast.Call):
            return

        func_name = self._get_call_name(node)
        if not func_name:
            return

        # Check direct dangerous builtin calls
        if func_name in self.DANGEROUS_BUILTINS:
            severity = Severity.BLOCKED if func_name in (
                "exec", "eval", "compile", "__import__", "open", "breakpoint"
            ) else Severity.CRITICAL
            report.add_finding(SecurityFinding(
                severity=severity,
                category="DANGEROUS_CALL",
                description=(
                    f"Call to restricted function '{func_name}': "
                    f"{self.DANGEROUS_BUILTINS[func_name]}"
                ),
                line_number=getattr(node, 'lineno', None),
                code_snippet=f"{func_name}(...)",
            ))

        # Check for os.system, subprocess.call, etc.
        dangerous_method_calls = {
            "os.system": "Execute shell command",
            "os.popen": "Open pipe to shell command",
            "os.exec": "Replace process with new program",
            "os.execvp": "Replace process with new program",
            "os.spawn": "Spawn new process",
            "os.remove": "Delete file",
            "os.unlink": "Delete file",
            "os.rmdir": "Delete directory",
            "os.rename": "Rename file/directory",
            "os.chmod": "Change file permissions",
            "os.chown": "Change file ownership",
            "os.mkdir": "Create directory",
            "os.makedirs": "Create directories",
            "subprocess.call": "Execute command",
            "subprocess.run": "Execute command",
            "subprocess.Popen": "Execute command",
            "subprocess.check_output": "Execute command and capture output",
            "shutil.rmtree": "Recursively delete directory",
            "shutil.copy": "Copy file",
            "shutil.move": "Move file",
        }

        if func_name in dangerous_method_calls:
            report.add_finding(SecurityFinding(
                severity=Severity.BLOCKED,
                category="DANGEROUS_METHOD_CALL",
                description=(
                    f"Call to restricted method '{func_name}': "
                    f"{dangerous_method_calls[func_name]}"
                ),
                line_number=getattr(node, 'lineno', None),
                code_snippet=f"{func_name}(...)",
            ))

    def _check_attribute_access(self, node: ast.AST, report: SecurityReport):
        """Check for dangerous dunder attribute access."""
        if isinstance(node, ast.Attribute):
            if node.attr in self.DANGEROUS_DUNDERS:
                report.add_finding(SecurityFinding(
                    severity=Severity.CRITICAL,
                    category="DANGEROUS_ATTRIBUTE",
                    description=(
                        f"Access to restricted attribute '{node.attr}': "
                        f"{self.DANGEROUS_DUNDERS[node.attr]}"
                    ),
                    line_number=getattr(node, 'lineno', None),
                    code_snippet=f".{node.attr}",
                ))

    def _check_string_literals(self, node: ast.AST, report: SecurityReport):
        """Check for obfuscation patterns in string literals."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value_lower = node.value.lower()
            for keyword in self.OBFUSCATION_KEYWORDS:
                if keyword.lower() in value_lower:
                    report.add_finding(SecurityFinding(
                        severity=Severity.WARNING,
                        category="OBFUSCATION_ATTEMPT",
                        description=(
                            f"Potential code obfuscation detected: "
                            f"string contains '{keyword}'"
                        ),
                        line_number=getattr(node, 'lineno', None),
                        code_snippet=f'"{node.value[:50]}..."' if len(node.value) > 50 else f'"{node.value}"',
                    ))
                    break  # One finding per string is sufficient

        # Check for f-strings with dynamic expressions (JoinedStr)
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    # Check if the expression inside the f-string is a function call
                    if isinstance(value.value, ast.Call):
                        func_name = self._get_call_name(value.value)
                        if func_name in self.DANGEROUS_BUILTINS:
                            report.add_finding(SecurityFinding(
                                severity=Severity.CRITICAL,
                                category="FSTRING_INJECTION",
                                description=(
                                    f"Dangerous function call inside f-string: '{func_name}'"
                                ),
                                line_number=getattr(node, 'lineno', None),
                            ))

    def _check_comprehension_bombs(self, node: ast.AST, report: SecurityReport):
        """Check for excessively nested comprehensions (resource exhaustion)."""
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Count number of generators (for clauses)
            gen_count = len(node.generators)
            if gen_count > 3:
                report.add_finding(SecurityFinding(
                    severity=Severity.WARNING,
                    category="RESOURCE_RISK",
                    description=(
                        f"Deeply nested comprehension ({gen_count} levels) — "
                        f"potential resource exhaustion"
                    ),
                    line_number=getattr(node, 'lineno', None),
                ))

    @staticmethod
    def _get_call_name(node: ast.Call) -> Optional[str]:
        """Extract the function name from a Call node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return '.'.join(reversed(parts))
        return None
