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

from controlled_sandbox.resource_monitor import ResourceLimits
from controlled_sandbox.scheduler import LoadLimits
from controlled_sandbox.static_analyzer import SecurityReport, Severity


class PolicyError(ValueError):
    """The policy file is missing or wrong, so nothing may be executed."""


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
    REQUIRED_LISTS = {
        "python": ("allowed_modules", "allowed_builtins"),
        "shell": ("allowed_commands", "blocked_commands", "blocked_operators"),
    }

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
        """Load the policy. A mistake in it must not quietly give looser rules or limits."""
        try:
            with open(self.config_path, encoding="utf-8") as f:
                config = json.load(f)
            for section in ("resource_limits", "load_limits"):
                if not isinstance(config[section], dict):
                    raise ValueError(f"{section} must be an object with names and values")
            for section, names in self.REQUIRED_LISTS.items():
                for name in names:
                    values = config[section][name]
                    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                        raise ValueError(f"{section}.{name} must be a list of texts")
            for rule in config["dangerous_patterns"]:
                re.compile(rule["pattern"])
                Severity[rule["severity"]]
                rule["description"]
            self.limits = self._read_limits(config["resource_limits"])
            self.load_limits = self._read_load_limits(config["load_limits"])
        except KeyError as e:
            raise PolicyError(f"The policy {self.config_path} has no valid entry for {e}") from e
        except (OSError, ValueError, TypeError, re.error) as e:
            raise PolicyError(f"The policy {self.config_path} cannot be used: {e}") from e
        return config

    @staticmethod
    def _read_limits(section: dict) -> ResourceLimits:
        names = dict(zip(ResourceLimits().to_dict(), vars(ResourceLimits()), strict=True))
        unknown = set(section) - set(names)
        if unknown:
            raise ValueError(f"unknown limits: {', '.join(sorted(unknown))}")
        return ResourceLimits(**{names[key]: value for key, value in section.items()})

    def _read_load_limits(self, section: dict) -> LoadLimits:
        unknown = set(section) ^ set(vars(LoadLimits()))
        if unknown:
            raise ValueError(f"load_limits has missing or unknown entries: {', '.join(sorted(unknown))}")
        limits = LoadLimits(**section)
        if limits.total_memory_mb < self.limits.max_memory_mb:
            raise ValueError("load_limits.total_memory_mb is lower than the memory of a single run")
        return limits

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
        if base_cmd not in allowed_cmds:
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
            if re.search(pattern_def["pattern"], text, re.IGNORECASE):
                matched.append(pattern_def)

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

    def get_policy_summary(self) -> dict:
        """Get a human-readable summary of active policies."""
        py_config = self.config.get("python", {})
        sh_config = self.config.get("shell", {})
        limits = self.limits.to_dict()

        return {
            "python_allowed_modules": len(py_config.get("allowed_modules", [])),
            "shell_allowed_commands": len(sh_config.get("allowed_commands", [])),
            "shell_blocked_commands": len(sh_config.get("blocked_commands", [])),
            "dangerous_patterns": len(self.config.get("dangerous_patterns", [])),
            "resource_limits": limits,
            "load_limits": vars(self.load_limits),
        }
