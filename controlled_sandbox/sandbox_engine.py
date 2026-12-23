"""
Sandbox Engine — Main Orchestrator
====================================
Central orchestration module that routes user input through the
complete 6-layer security pipeline and returns structured results.

Pipeline: Input → Parse → Analyze → Policy → Execute → Log
"""

import shlex
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Optional

from controlled_sandbox import gvisor, isolation
from controlled_sandbox.audit_logger import AuditLogger, LogUnavailable
from controlled_sandbox.filesystem_guard import FilesystemGuard
from controlled_sandbox.input_parser import InputParser, InputType, ParsedInput
from controlled_sandbox.isolation import SandboxUnavailable
from controlled_sandbox.resource_monitor import ResourceMonitor
from controlled_sandbox.security_policy import SecurityPolicy
from controlled_sandbox.static_analyzer import StaticAnalyzer


@dataclass
class ExecutionResult:
    """Complete result of a sandboxed execution attempt."""
    success: bool
    allowed: bool
    input_type: str
    output: Optional[str] = None
    error: Optional[str] = None
    security_report: Optional[dict] = None
    policy_verdict: Optional[dict] = None
    resource_usage: Optional[dict] = None
    violations: list[str] = field(default_factory=list)
    execution_time_ms: float = 0.0

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None}


class SandboxEngine:
    """
    Main sandbox orchestrator — the entry point for all execution requests.

    Routes input through:
    1. InputParser — classify and validate
    2. StaticAnalyzer — AST-based security scan (Python only)
    3. SecurityPolicy — policy evaluation
    4. FilesystemGuard — path access validation
    5. ResourceMonitor — enforce execution limits
    6. AuditLogger — record everything

    Layers 1 to 4 reject bad input early and explain why. They can be bypassed, so
    execution always happens inside the sandbox of isolation.py.
    """

    def __init__(self, config_path: Optional[str] = None, require_control_groups: bool = False,
                 log_dir: Optional[str] = None, use_gvisor: bool = False):
        self.parser = InputParser()
        self.analyzer = StaticAnalyzer()
        self.policy = SecurityPolicy(config_path)
        self.fs_guard = FilesystemGuard()
        self.audit = AuditLogger(log_dir)

        self.resource_limits = self.policy.limits
        self.monitor = ResourceMonitor(self.resource_limits)
        # Why the memory of all runs together is not limited, or None if it is.
        self.no_control_groups = None
        load = self.policy.load_limits
        total = load.total_memory_mb + (load.max_parallel_runs * gvisor.MEMORY_MB if use_gvisor else 0)
        isolation.use_gvisor(use_gvisor)
        try:
            self.no_control_groups = isolation.use_control_groups(total, require_control_groups)
        except SandboxUnavailable as e:
            if require_control_groups:
                raise
            # The checks still work and explain themselves. Each run is refused with the same reason.
            self.no_control_groups = str(e)

    @property
    def stats(self) -> dict:
        """Aggregate statistics from all components."""
        return {
            "parser": self.parser.stats,
            "analyzer": self.analyzer.stats,
            "policy": self.policy.stats,
            "filesystem": self.fs_guard.stats,
            "resources": self.monitor.stats,
            "audit": self.audit.stats,
        }

    def check(self) -> Optional[str]:
        """Run a small program, and look whether the log can be written. Returns the problem, if any."""
        try:
            self.audit.check()
            outcome = isolation.run_unrestricted_python("print('ok')", self.resource_limits)
        except (LogUnavailable, SandboxUnavailable) as e:
            return str(e)
        return None if outcome.stdout == "ok\n" else f"A test run failed: {outcome.stderr or outcome.stopped_by}"

    def execute(self, user_input: str, user: str = "local") -> ExecutionResult:
        """
        Process user input through the full security pipeline.

        Args:
            user_input: Raw input string from the user.
            user: Who sent it, for the audit log.

        Returns:
            ExecutionResult with complete details.
        """
        start_time = time.monotonic()
        run_id = uuid.uuid4().hex

        def begin():
            self.audit.log_start(run_id, user, user_input)

        try:
            result = self._execute(user_input, start_time, begin)
        except (RecursionError, MemoryError):
            # The checks run in this process, and Python's parser has a depth limit.
            result = ExecutionResult(
                success=False,
                allowed=False,
                input_type=InputType.UNKNOWN.value,
                error="BLOCKED: The input is nested too deeply to be checked",
                violations=["TOO_DEEPLY_NESTED"],
                execution_time_ms=self._elapsed_ms(start_time),
            )
        self._log_result(run_id, user_input, user, result)
        return result

    def _execute(self, user_input: str, start_time: float, begin: Callable[[], None]) -> ExecutionResult:
        # ─── Layer 1: Parse & Classify ───────────────────────
        parsed = self.parser.parse(user_input)

        if not parsed.is_valid_syntax:
            result = ExecutionResult(
                success=False,
                allowed=False,
                input_type=parsed.input_type.value,
                error=f"Parse error: {parsed.syntax_error}",
                violations=[f"PARSE_ERROR: {parsed.syntax_error}"],
                execution_time_ms=self._elapsed_ms(start_time),
            )
            return result

        # ─── Route by input type ──────────────────────────────
        if parsed.is_python:
            return self._execute_python(parsed, start_time, begin)
        elif parsed.is_shell:
            return self._execute_shell(parsed, start_time, begin)
        else:
            result = ExecutionResult(
                success=False,
                allowed=False,
                input_type=parsed.input_type.value,
                error="Unknown input type — cannot execute",
                violations=["UNKNOWN_INPUT_TYPE"],
                execution_time_ms=self._elapsed_ms(start_time),
            )
            return result

    def _execute_python(
        self, parsed: ParsedInput, start_time: float, begin: Callable[[], None]
    ) -> ExecutionResult:
        """Execute Python code through the security pipeline."""
        violations = []

        # ─── Layer 2: Static Analysis ────────────────────────
        mode = "eval" if parsed.input_type == InputType.PYTHON_EXPRESSION else "exec"
        security_report = self.analyzer.analyze(parsed.cleaned_input, mode)

        # ─── Layer 3: Policy Check ───────────────────────────
        policy_verdict = self.policy.evaluate_python(
            parsed.cleaned_input, security_report
        )

        if not policy_verdict.allowed:
            violations.extend(policy_verdict.matched_rules)
            result = ExecutionResult(
                success=False,
                allowed=False,
                input_type=parsed.input_type.value,
                error=f"BLOCKED: {policy_verdict.reason}",
                security_report=security_report.to_dict(),
                policy_verdict=policy_verdict.to_dict(),
                violations=violations,
                execution_time_ms=self._elapsed_ms(start_time),
            )
            return result

        # ─── Layer 4: Filesystem Check ───────────────────────
        paths = self.fs_guard.extract_paths_from_code(parsed.cleaned_input)
        for path in paths:
            path_verdict = self.fs_guard.validate_path(path)
            if not path_verdict.allowed:
                violations.append(f"FS_ACCESS: {path_verdict.reason}")
                result = ExecutionResult(
                    success=False,
                    allowed=False,
                    input_type=parsed.input_type.value,
                    error=f"BLOCKED: {path_verdict.reason}",
                    security_report=security_report.to_dict(),
                    policy_verdict=policy_verdict.to_dict(),
                    violations=violations,
                    execution_time_ms=self._elapsed_ms(start_time),
                )
                return result

        # ─── Layer 5: Sandboxed Execution ────────────────────
        exec_result = self._run_python_sandboxed(parsed.cleaned_input, mode, begin)

        result = ExecutionResult(
            success=exec_result["success"],
            allowed=True,
            input_type=parsed.input_type.value,
            output=exec_result.get("output"),
            error=exec_result.get("error"),
            security_report=security_report.to_dict(),
            policy_verdict=policy_verdict.to_dict(),
            resource_usage=exec_result.get("resource_usage"),
            violations=violations + exec_result.get("violations", []),
            execution_time_ms=self._elapsed_ms(start_time),
        )
        return result

    def _execute_shell(
        self, parsed: ParsedInput, start_time: float, begin: Callable[[], None]
    ) -> ExecutionResult:
        """Execute a shell command through the security pipeline."""
        violations = []
        command = parsed.metadata.get("shell_command", parsed.cleaned_input[1:].strip())

        # ─── Layer 3: Policy Check ───────────────────────────
        policy_verdict = self.policy.evaluate_shell(command)

        if not policy_verdict.allowed:
            violations.extend(policy_verdict.matched_rules)
            result = ExecutionResult(
                success=False,
                allowed=False,
                input_type=parsed.input_type.value,
                error=f"BLOCKED: {policy_verdict.reason}",
                policy_verdict=policy_verdict.to_dict(),
                violations=violations,
                execution_time_ms=self._elapsed_ms(start_time),
            )
            return result

        # ─── Layer 4: Filesystem Check ───────────────────────
        for path in self.fs_guard.extract_paths_from_command(shlex.split(command)):
            path_verdict = self.fs_guard.validate_path(path)
            if not path_verdict.allowed:
                violations.append(f"FS_ACCESS: {path_verdict.reason}")
                result = ExecutionResult(
                    success=False,
                    allowed=False,
                    input_type=parsed.input_type.value,
                    error=f"BLOCKED: {path_verdict.reason}",
                    policy_verdict=policy_verdict.to_dict(),
                    violations=violations,
                    execution_time_ms=self._elapsed_ms(start_time),
                )
                return result

        # ─── Layer 5: Sandboxed Execution ────────────────────
        exec_result = self._run_shell_sandboxed(shlex.split(command), begin)

        result = ExecutionResult(
            success=exec_result["success"],
            allowed=True,
            input_type=parsed.input_type.value,
            output=exec_result.get("output"),
            error=exec_result.get("error"),
            policy_verdict=policy_verdict.to_dict(),
            resource_usage=exec_result.get("resource_usage"),
            violations=violations + exec_result.get("violations", []),
            execution_time_ms=self._elapsed_ms(start_time),
        )
        return result

    def _run_python_sandboxed(self, code: str, mode: str, begin: Callable[[], None]) -> dict:
        """Run Python code in the isolated environment of isolation.py."""
        rules = self.policy.config["python"]
        return self._run_isolated(
            lambda: isolation.run_python(
                code,
                mode,
                self.resource_limits,
                rules["allowed_modules"],
                rules["allowed_builtins"],
            ),
            begin,
        )

    def _run_shell_sandboxed(self, argv: list[str], begin: Callable[[], None]) -> dict:
        """Run one command in the isolated environment of isolation.py."""
        return self._run_isolated(lambda: isolation.run_command(argv, self.resource_limits), begin)

    def _run_isolated(self, run: Callable[[], isolation.SandboxOutcome], begin: Callable[[], None]) -> dict:
        try:
            begin()
            outcome = run()
        except LogUnavailable as e:
            return {
                "success": False,
                "error": f"Nothing was executed, because it could not be logged: {e}",
                "violations": ["LOG_UNAVAILABLE"],
            }
        except FileNotFoundError as e:
            return {"success": False, "error": f"Command not found: {e}"}
        except SandboxUnavailable as e:
            # Never fall back to running the input without isolation.
            return {
                "success": False,
                "error": f"Nothing was executed: {e}",
                "violations": ["SANDBOX_UNAVAILABLE"],
            }
        self.monitor.record_execution(outcome.usage)
        result = {
            "success": outcome.returncode == 0 and outcome.stopped_by is None,
            "output": outcome.stdout.strip() or "(no output)",
            "error": self._clean_error(outcome.stderr) or None,
            "resource_usage": outcome.usage.to_dict(),
        }
        if outcome.stopped_by is not None:
            result["error"] = outcome.usage.kill_reason
            result["violations"] = [f"RESOURCE_LIMIT: {outcome.usage.kill_reason}"]
        elif not result["success"] and result["error"] is None:
            result["error"] = f"The program ended with status {outcome.returncode}"
        return result

    @staticmethod
    def _clean_error(error: str) -> str:
        """Keep the last line of a Python traceback, which names the error."""
        lines = [line for line in error.strip().splitlines() if line.strip()]
        return lines[-1] if lines and lines[0].startswith("Traceback") else "\n".join(lines)

    def _log_result(self, run_id: str, raw_input: str, user: str, result: ExecutionResult):
        """Log the execution result to the audit log."""
        self.audit.log_execution(
            run_id=run_id,
            user=user,
            input_text=raw_input,
            input_type=result.input_type,
            verdict="ALLOWED" if result.allowed else "BLOCKED",
            severity=result.policy_verdict.get("severity", "INFO") if result.policy_verdict else "INFO",
            result=result.output,
            violations=result.violations,
            resource_usage=result.resource_usage,
            details={
                "security_report_summary": (
                    result.security_report.get("summary") if result.security_report else None
                ),
            },
            duration_ms=result.execution_time_ms,
        )

    @staticmethod
    def _elapsed_ms(start: float) -> float:
        return round((time.monotonic() - start) * 1000, 2)
