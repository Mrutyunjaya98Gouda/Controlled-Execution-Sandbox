"""
Sandbox Engine — Main Orchestrator
====================================
Central orchestration module that routes user input through the
complete 6-layer security pipeline and returns structured results.

Pipeline: Input → Parse → Analyze → Policy → Execute → Log
"""

import subprocess
import sys
import time
import textwrap
from dataclasses import dataclass, field
from typing import Optional

from input_parser import InputParser, InputType, ParsedInput
from static_analyzer import StaticAnalyzer, SecurityReport, Severity
from security_policy import SecurityPolicy, PolicyVerdict
from filesystem_guard import FilesystemGuard
from resource_monitor import ResourceMonitor, ResourceLimits, ResourceUsage
from audit_logger import AuditLogger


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

    Execution is performed in an isolated subprocess with OS-level
    resource constraints (rlimit).
    """

    def __init__(self, config_path: Optional[str] = None):
        self.parser = InputParser()
        self.analyzer = StaticAnalyzer()
        self.policy = SecurityPolicy(config_path)
        self.fs_guard = FilesystemGuard()
        self.audit = AuditLogger()

        # Configure resource limits from policy
        limits_config = self.policy.get_resource_limits()
        self.resource_limits = ResourceLimits(
            max_cpu_time=limits_config.get("max_cpu_time_seconds", 5),
            max_memory_mb=limits_config.get("max_memory_mb", 50),
            max_output_bytes=limits_config.get("max_output_bytes", 10240),
            max_processes=limits_config.get("max_processes", 1),
            max_file_size=limits_config.get("max_file_size_bytes", 0),
        )
        self.monitor = ResourceMonitor(self.resource_limits)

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

    def execute(self, user_input: str) -> ExecutionResult:
        """
        Process user input through the full security pipeline.

        Args:
            user_input: Raw input string from the user.

        Returns:
            ExecutionResult with complete details.
        """
        start_time = time.monotonic()
        violations = []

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
            self._log_result(user_input, parsed, result)
            return result

        # ─── Route by input type ──────────────────────────────
        if parsed.is_python:
            return self._execute_python(user_input, parsed, start_time)
        elif parsed.is_shell:
            return self._execute_shell(user_input, parsed, start_time)
        else:
            result = ExecutionResult(
                success=False,
                allowed=False,
                input_type=parsed.input_type.value,
                error="Unknown input type — cannot execute",
                violations=["UNKNOWN_INPUT_TYPE"],
                execution_time_ms=self._elapsed_ms(start_time),
            )
            self._log_result(user_input, parsed, result)
            return result

    def _execute_python(
        self, raw_input: str, parsed: ParsedInput, start_time: float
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
            self._log_result(raw_input, parsed, result)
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
                self._log_result(raw_input, parsed, result)
                return result

        # ─── Layer 5: Sandboxed Execution ────────────────────
        exec_result = self._run_python_sandboxed(parsed.cleaned_input, mode)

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
        self._log_result(raw_input, parsed, result)
        return result

    def _execute_shell(
        self, raw_input: str, parsed: ParsedInput, start_time: float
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
            self._log_result(raw_input, parsed, result)
            return result

        # ─── Layer 4: Filesystem Check ───────────────────────
        paths = self.fs_guard.extract_paths_from_code(command)
        for path in paths:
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
                self._log_result(raw_input, parsed, result)
                return result

        # ─── Layer 5: Sandboxed Execution ────────────────────
        exec_result = self._run_shell_sandboxed(command)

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
        self._log_result(raw_input, parsed, result)
        return result

    def _run_python_sandboxed(self, code: str, mode: str) -> dict:
        """
        Execute Python code in an isolated subprocess with resource limits.

        The code runs in a child process with:
        - rlimit constraints (CPU, memory, file size, processes)
        - Watchdog timeout
        - Restricted builtins
        - Output size limits
        """
        # Build the restricted execution wrapper
        wrapper = self._build_python_wrapper(code, mode)

        try:
            process = subprocess.Popen(
                [sys.executable, "-c", wrapper],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=self.monitor.get_preexec_fn(),
                cwd=self.fs_guard.allowed_dirs[0] if self.fs_guard.allowed_dirs else "/tmp",
                env={"PATH": ""},  # Minimal environment
            )

            # Start watchdog
            watchdog = self.monitor.create_watchdog(process.pid)
            watchdog.start()

            # Wait for completion
            stdout, stderr = process.communicate(
                timeout=self.resource_limits.max_cpu_time * 2
            )

            # Stop watchdog
            watchdog.stop()

            # Check output size
            output_ok, output_msg = self.monitor.check_output_size(stdout)

            # Record resource usage
            usage = ResourceUsage(
                wall_time=0,  # Calculated from wrapper
                output_bytes=len(stdout),
                was_killed=watchdog.killed or process.returncode == -9,
                kill_reason=watchdog.kill_reason if watchdog.killed else None,
            )
            self.monitor.record_execution(usage)

            if watchdog.killed:
                return {
                    "success": False,
                    "error": f"Process killed: {watchdog.kill_reason}",
                    "resource_usage": usage.to_dict(),
                    "violations": [f"RESOURCE_LIMIT: {watchdog.kill_reason}"],
                }

            if process.returncode == -9:  # SIGKILL from rlimit
                return {
                    "success": False,
                    "error": "Process killed by OS: resource limit exceeded (CPU or memory)",
                    "resource_usage": usage.to_dict(),
                    "violations": ["RESOURCE_LIMIT: OS killed process (rlimit exceeded)"],
                }

            if not output_ok:
                return {
                    "success": False,
                    "output": stdout.decode('utf-8', errors='replace')[:500] + "...[TRUNCATED]",
                    "error": output_msg,
                    "resource_usage": usage.to_dict(),
                    "violations": [f"OUTPUT_LIMIT: {output_msg}"],
                }

            output = stdout.decode('utf-8', errors='replace').strip()
            error = stderr.decode('utf-8', errors='replace').strip()

            if process.returncode != 0:
                # Clean up the error message
                error_clean = self._clean_python_error(error)
                return {
                    "success": False,
                    "error": error_clean or "Execution failed",
                    "resource_usage": usage.to_dict(),
                    "violations": [],
                }

            return {
                "success": True,
                "output": output if output else "(no output)",
                "resource_usage": usage.to_dict(),
                "violations": [],
            }

        except subprocess.TimeoutExpired:
            # Kill entire process group to catch any children
            try:
                import os as _os, signal as _sig
                _os.killpg(_os.getpgid(process.pid), _sig.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                process.kill()
            process.wait()  # Reap zombie process
            return {
                "success": False,
                "error": f"Execution timed out after {self.resource_limits.max_cpu_time * 2}s",
                "violations": ["TIMEOUT: Execution exceeded time limit"],
            }
        except Exception as e:
            return {
                "success": False,
                "error": f"Execution error: {str(e)}",
                "violations": [f"EXEC_ERROR: {str(e)}"],
            }

    def _run_shell_sandboxed(self, command: str) -> dict:
        """Execute a shell command in an isolated subprocess."""
        tokens = command.split()

        try:
            process = subprocess.Popen(
                tokens,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=self.monitor.get_preexec_fn(),
                cwd=self.fs_guard.allowed_dirs[0] if self.fs_guard.allowed_dirs else "/tmp",
                env={"PATH": "/usr/bin:/bin"},  # Minimal PATH
            )

            watchdog = self.monitor.create_watchdog(process.pid)
            watchdog.start()

            stdout, stderr = process.communicate(
                timeout=self.resource_limits.max_cpu_time * 2
            )

            watchdog.stop()

            output_ok, output_msg = self.monitor.check_output_size(stdout)

            usage = ResourceUsage(
                output_bytes=len(stdout),
                was_killed=watchdog.killed or process.returncode == -9,
                kill_reason=watchdog.kill_reason if watchdog.killed else None,
            )
            self.monitor.record_execution(usage)

            if watchdog.killed:
                return {
                    "success": False,
                    "error": f"Process killed: {watchdog.kill_reason}",
                    "resource_usage": usage.to_dict(),
                    "violations": [f"RESOURCE_LIMIT: {watchdog.kill_reason}"],
                }

            if not output_ok:
                return {
                    "success": False,
                    "output": stdout.decode('utf-8', errors='replace')[:500] + "...[TRUNCATED]",
                    "error": output_msg,
                    "resource_usage": usage.to_dict(),
                    "violations": [f"OUTPUT_LIMIT: {output_msg}"],
                }

            output = stdout.decode('utf-8', errors='replace').strip()
            error = stderr.decode('utf-8', errors='replace').strip()

            return {
                "success": process.returncode == 0,
                "output": output if output else "(no output)",
                "error": error if error else None,
                "resource_usage": usage.to_dict(),
                "violations": [],
            }

        except subprocess.TimeoutExpired:
            try:
                import os as _os, signal as _sig
                _os.killpg(_os.getpgid(process.pid), _sig.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                process.kill()
            process.wait()
            return {
                "success": False,
                "error": f"Command timed out after {self.resource_limits.max_cpu_time * 2}s",
                "violations": ["TIMEOUT: Command exceeded time limit"],
            }
        except FileNotFoundError:
            return {
                "success": False,
                "error": f"Command not found: {tokens[0]}",
                "violations": [],
            }
        except Exception as e:
            return {
                "success": False,
                "error": f"Execution error: {str(e)}",
                "violations": [f"EXEC_ERROR: {str(e)}"],
            }

    def _build_python_wrapper(self, code: str, mode: str) -> str:
        """
        Build a Python wrapper script that executes user code
        with restricted builtins in the child process.
        """
        safe_builtins_list = self.policy.config.get("python", {}).get(
            "allowed_builtins",
            ["print", "len", "range", "int", "float", "str", "bool",
             "list", "tuple", "dict", "set", "frozenset",
             "sorted", "reversed", "enumerate", "zip",
             "map", "filter", "sum", "min", "max", "abs", "round",
             "pow", "divmod", "isinstance", "issubclass",
             "hasattr", "id", "hash", "repr", "format",
             "chr", "ord", "hex", "oct", "bin",
             "any", "all", "iter", "next", "slice",
             "complex", "bytes", "bytearray",
             "type", "callable", "super", "property",
             "staticmethod", "classmethod", "object"]
        )

        escaped_code = (code
            .replace("\\", "\\\\")
            .replace("'", "\\'")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
        )

        wrapper = textwrap.dedent(f"""\
        import builtins as _builtins

        _SAFE_BUILTINS = {{{', '.join(f'"{b}": _builtins.{b}' for b in safe_builtins_list if hasattr(__builtins__ if isinstance(__builtins__, dict) else type(__builtins__), b) or True)}}}
        _SAFE_BUILTINS['__build_class__'] = _builtins.__build_class__
        _SAFE_BUILTINS['__name__'] = '__sandbox__'

        _restricted_globals = {{'__builtins__': _SAFE_BUILTINS}}

        _code = '{escaped_code}'

        try:
            if '{mode}' == 'eval':
                _result = eval(_code, _restricted_globals)
                if _result is not None:
                    print(repr(_result))
            else:
                exec(_code, _restricted_globals)
        except NameError as e:
            import sys
            print(f"SecurityError: {{e}} — this function/module is not available in the sandbox", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            import sys
            print(f"{{type(e).__name__}}: {{e}}", file=sys.stderr)
            sys.exit(1)
        """)
        return wrapper

    @staticmethod
    def _clean_python_error(error: str) -> str:
        """Clean up Python error messages from the subprocess."""
        lines = error.strip().split('\n')
        # Return the last meaningful line (usually the actual error)
        for line in reversed(lines):
            line = line.strip()
            if line and not line.startswith('File "<string>"'):
                return line
        return error.strip()

    def _log_result(self, raw_input: str, parsed: ParsedInput, result: ExecutionResult):
        """Log the execution result to the audit log."""
        self.audit.log_execution(
            input_text=raw_input,
            input_type=parsed.input_type.value,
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
