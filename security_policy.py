"""
Security Policy Engine Module
==============================
Configurable policy engine that evaluates inputs against
whitelist/blacklist rules loaded from policy_config.json.

This is Layer 3 of the security pipeline — applies organizational
security policies to classify and gate execution.
"""

import json
import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Optional

from static_analyzer import SecurityReport, Severity


@dataclass
class PolicyVerdict:
    """Result of policy evaluation."""
    allowed: bool
    severity: Severity
    reason: str
    matched_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "severity": self.severity.value,
            "reason": self.reason,
            "matched_rules": self.matched_rules,
        }


class SecurityPolicy:
    """
    Evaluates input against configurable security policies.

    Policies are loaded from a JSON configuration file and include:
    - Module whitelist/blacklist for Python imports
    - Builtin function restrictions
    - Shell command whitelist
    - Regex-based dangerous pattern detection
    - Resource limit configurations
    """

    DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "policy_config.json")

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path or self.DEFAULT_CONFIG_PATH
        self.config = self._load_config()
        self._eval_count = 0
        self._block_count = 0

    @property
    def stats(self) -> dict:
        return {
            "total_evaluations": self._eval_count,
            "total_blocked": self._block_count,
            "block_rate": (
                f"{(self._block_count / self._eval_count * 100):.1f}%"
                if self._eval_count > 0 else "N/A"
            ),
        }

    def _load_config(self) -> dict:
        """Load policy configuration from JSON file."""
        try:
            with open(self.config_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"[POLICY] Warning: Config not found at {self.config_path}, using defaults")
            return self._default_config()
        except json.JSONDecodeError as e:
            print(f"[POLICY] Warning: Invalid JSON in config: {e}, using defaults")
            return self._default_config()

    @staticmethod
    def _default_config() -> dict:
        """Fallback default configuration."""
        return {
            "python": {
                "allowed_modules": ["math", "random", "string", "collections",
                                     "itertools", "functools", "operator",
                                     "decimal", "fractions", "statistics",
                                     "datetime", "json", "re", "textwrap",
                                     "enum", "dataclasses", "typing",
                                     "copy", "pprint", "bisect", "heapq"],
                "blocked_modules": ["os", "sys", "subprocess", "shutil",
                                     "socket", "http", "urllib", "ctypes",
                                     "multiprocessing", "threading", "signal",
                                     "pickle", "marshal", "importlib",
                                     "code", "runpy", "io", "pathlib",
                                     "glob", "tempfile", "ftplib", "smtplib"],
                "blocked_builtins": ["exec", "eval", "compile", "__import__",
                                      "open", "breakpoint", "exit", "quit",
                                      "globals", "locals", "vars",
                                      "getattr", "setattr", "delattr",
                                      "memoryview"],
                "allowed_builtins": ["print", "len", "range", "int", "float",
                                      "str", "bool", "list", "tuple", "dict",
                                      "set", "frozenset", "sorted", "reversed",
                                      "enumerate", "zip", "map", "filter",
                                      "sum", "min", "max", "abs", "round",
                                      "pow", "divmod", "isinstance", "issubclass",
                                      "hasattr", "id", "hash", "repr",
                                      "format", "chr", "ord", "hex", "oct",
                                      "bin", "any", "all", "iter", "next",
                                      "slice", "complex", "bytes", "bytearray"],
            },
            "shell": {
                "allowed_commands": ["echo", "date", "whoami", "uname",
                                      "hostname", "uptime", "cal", "bc",
                                      "expr", "seq", "wc", "head", "tail",
                                      "sort", "uniq", "tr", "cut", "paste",
                                      "tee", "yes", "factor", "basename",
                                      "dirname", "pwd"],
                "blocked_commands": ["rm", "rmdir", "mv", "cp", "chmod",
                                      "chown", "chgrp", "ln", "mount",
                                      "umount", "mkfs", "fdisk", "dd",
                                      "kill", "killall", "pkill", "shutdown",
                                      "reboot", "halt", "poweroff",
                                      "useradd", "userdel", "passwd",
                                      "su", "sudo", "apt", "yum", "dnf",
                                      "pip", "npm", "wget", "curl",
                                      "ssh", "scp", "ftp", "telnet",
                                      "nc", "ncat", "netcat", "nmap",
                                      "iptables", "systemctl", "service",
                                      "crontab", "at", "batch",
                                      "python", "python3", "perl", "ruby",
                                      "node", "bash", "sh", "zsh", "csh",
                                      "gcc", "g++", "make", "cmake"],
                "blocked_operators": [";", "&&", "||", "|", ">>", ">",
                                       "<", "$(", "`", "${"],
            },
            "dangerous_patterns": [
                {"pattern": r"/etc/passwd", "description": "Access to password file", "severity": "BLOCKED"},
                {"pattern": r"/etc/shadow", "description": "Access to shadow file", "severity": "BLOCKED"},
                {"pattern": r"/etc/sudoers", "description": "Access to sudoers file", "severity": "BLOCKED"},
                {"pattern": r"\.ssh/", "description": "Access to SSH keys", "severity": "BLOCKED"},
                {"pattern": r"\.bash_history", "description": "Access to command history", "severity": "BLOCKED"},
                {"pattern": r"\.env", "description": "Access to environment file", "severity": "BLOCKED"},
                {"pattern": r"/proc/", "description": "Access to proc filesystem", "severity": "CRITICAL"},
                {"pattern": r"/dev/", "description": "Access to device files", "severity": "CRITICAL"},
                {"pattern": r"rm\s+-rf", "description": "Recursive force delete", "severity": "BLOCKED"},
                {"pattern": r":(){ :\|:& };:", "description": "Fork bomb", "severity": "BLOCKED"},
                {"pattern": r"mkfifo", "description": "Named pipe creation", "severity": "BLOCKED"},
                {"pattern": r">/dev/sd", "description": "Direct disk write", "severity": "BLOCKED"},
                {"pattern": r"base64.*decode", "description": "Base64 decode — potential obfuscation", "severity": "WARNING"},
                {"pattern": r"__subclasses__", "description": "Python sandbox escape technique", "severity": "BLOCKED"},
                {"pattern": r"__globals__", "description": "Python namespace access", "severity": "BLOCKED"},
                {"pattern": r"__builtins__", "description": "Python builtins access", "severity": "BLOCKED"},
            ],
            "resource_limits": {
                "max_cpu_time_seconds": 5,
                "max_memory_mb": 128,
                "max_output_bytes": 10240,
                "max_file_size_bytes": 0,
            },
        }

    def evaluate_python(self, code: str, static_report: SecurityReport) -> PolicyVerdict:
        """Evaluate Python code against the policy."""
        self._eval_count += 1
        matched_rules = []

        # Check if static analysis already found critical issues
        if not static_report.is_safe:
            self._block_count += 1
            critical_findings = [
                f.description for f in static_report.findings
                if f.severity in (Severity.CRITICAL, Severity.BLOCKED)
            ]
            return PolicyVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=f"Static analysis found {len(critical_findings)} critical issue(s)",
                matched_rules=[f"STATIC: {desc}" for desc in critical_findings[:5]],
            )

        # Check dangerous patterns
        pattern_verdict = self._check_dangerous_patterns(code)
        if not pattern_verdict.allowed:
            self._block_count += 1
            return pattern_verdict

        return PolicyVerdict(
            allowed=True,
            severity=Severity.INFO,
            reason="Input passed all policy checks",
            matched_rules=matched_rules,
        )

    def evaluate_shell(self, command: str) -> PolicyVerdict:
        """Evaluate a shell command against the policy."""
        self._eval_count += 1
        shell_config = self.config.get("shell", {})

        # Extract the base command
        try:
            parts = shlex.split(command)
        except ValueError as e:
            self._block_count += 1
            return PolicyVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=f"The command cannot be parsed: {e}",
                matched_rules=["UNPARSABLE_COMMAND"],
            )
        if not parts:
            self._block_count += 1
            return PolicyVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason="Empty shell command",
                matched_rules=["EMPTY_COMMAND"],
            )

        base_cmd = parts[0]

        # Check for blocked operators
        blocked_ops = shell_config.get("blocked_operators", [])
        found_ops = [op for op in blocked_ops if op in command]
        if found_ops:
            self._block_count += 1
            return PolicyVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=f"Shell command contains blocked operator(s): {', '.join(found_ops)}",
                matched_rules=[f"BLOCKED_OPERATOR: {op}" for op in found_ops],
            )

        # Check blocked commands
        blocked_cmds = shell_config.get("blocked_commands", [])
        if base_cmd in blocked_cmds:
            self._block_count += 1
            return PolicyVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=f"Shell command '{base_cmd}' is blocked by policy",
                matched_rules=[f"BLOCKED_COMMAND: {base_cmd}"],
            )

        # Check allowed commands
        allowed_cmds = shell_config.get("allowed_commands", [])
        if allowed_cmds and base_cmd not in allowed_cmds:
            self._block_count += 1
            return PolicyVerdict(
                allowed=False,
                severity=Severity.BLOCKED,
                reason=f"Shell command '{base_cmd}' is not in the allowed commands list",
                matched_rules=[f"NOT_WHITELISTED: {base_cmd}"],
            )

        # Check dangerous patterns
        pattern_verdict = self._check_dangerous_patterns(command)
        if not pattern_verdict.allowed:
            self._block_count += 1
            return pattern_verdict

        return PolicyVerdict(
            allowed=True,
            severity=Severity.INFO,
            reason=f"Shell command '{base_cmd}' is allowed by policy",
        )

    def _check_dangerous_patterns(self, text: str) -> PolicyVerdict:
        """Check input against regex-based dangerous patterns."""
        patterns = self.config.get("dangerous_patterns", [])
        matched = []

        for pattern_def in patterns:
            try:
                if re.search(pattern_def["pattern"], text, re.IGNORECASE):
                    severity_str = pattern_def.get("severity", "WARNING")
                    matched.append({
                        "pattern": pattern_def["pattern"],
                        "description": pattern_def["description"],
                        "severity": severity_str,
                    })
            except re.error:
                continue

        if matched:
            # Find the highest severity among matched patterns
            severity_order = {"INFO": 0, "WARNING": 1, "CRITICAL": 2, "BLOCKED": 3}
            worst = max(matched, key=lambda m: severity_order.get(m["severity"], 0))
            worst_severity = Severity[worst["severity"]]

            if worst_severity in (Severity.CRITICAL, Severity.BLOCKED):
                return PolicyVerdict(
                    allowed=False,
                    severity=worst_severity,
                    reason=f"Dangerous pattern detected: {worst['description']}",
                    matched_rules=[
                        f"{m['severity']}: {m['description']}" for m in matched
                    ],
                )

        return PolicyVerdict(
            allowed=True,
            severity=Severity.INFO,
            reason="No dangerous patterns detected",
        )

    def get_resource_limits(self) -> dict:
        """Get configured resource limits."""
        return self.config.get("resource_limits", {
            "max_cpu_time_seconds": 5,
            "max_memory_mb": 128,
            "max_output_bytes": 10240,
            "max_file_size_bytes": 0,
        })

    def get_policy_summary(self) -> dict:
        """Get a human-readable summary of active policies."""
        py_config = self.config.get("python", {})
        sh_config = self.config.get("shell", {})
        limits = self.get_resource_limits()

        return {
            "python_allowed_modules": len(py_config.get("allowed_modules", [])),
            "python_blocked_modules": len(py_config.get("blocked_modules", [])),
            "python_blocked_builtins": len(py_config.get("blocked_builtins", [])),
            "shell_allowed_commands": len(sh_config.get("allowed_commands", [])),
            "shell_blocked_commands": len(sh_config.get("blocked_commands", [])),
            "dangerous_patterns": len(self.config.get("dangerous_patterns", [])),
            "resource_limits": limits,
        }
