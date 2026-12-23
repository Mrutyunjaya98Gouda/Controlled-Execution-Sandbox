"""The checks before a run: parser, analyzer, policy and path rules.

They work on text from a stranger with Python's own parser and with regular expressions. Some
text could crash the first or keep the second busy for years, and neither can be interrupted from
a thread. So a process of its own does it, and the kernel ends that process at a time limit.
"""

import json
import resource
import shlex
import signal
import subprocess
import sys
import threading
import weakref
from pathlib import Path

from controlled_sandbox.filesystem_guard import FilesystemGuard
from controlled_sandbox.input_parser import InputParser, InputType
from controlled_sandbox.security_policy import SecurityPolicy
from controlled_sandbox.static_analyzer import StaticAnalyzer

MAX_SECONDS = 2  # of processor time. Ordinary input takes a few milliseconds
MAX_MEMORY = 512 * 1024 * 1024


def _refused(error: str, violations: list[str], **more) -> dict:
    return {"input_type": InputType.UNKNOWN.value, **more, "error": error, "violations": violations}


def check(text: str, policy: SecurityPolicy) -> dict:
    """Say what the text is, and what is wrong with it.

    If "error" is None, it may run: "argv" for a command, or "code" and "mode" for Python.
    """
    parsed = InputParser().parse(text)
    found = {"input_type": parsed.input_type.value}
    if not parsed.is_valid_syntax:
        problem = parsed.syntax_error
        return _refused(f"Parse error: {problem}", [f"PARSE_ERROR: {problem}"], **found)

    if parsed.is_shell:
        verdict = policy.evaluate_shell(parsed.metadata["shell_command"])
    else:
        found["mode"] = "eval" if parsed.input_type == InputType.PYTHON_EXPRESSION else "exec"
        found["code"] = parsed.cleaned_input
        report = StaticAnalyzer().analyze(parsed.cleaned_input, found["mode"])
        found["security_report"] = report.to_dict()
        verdict = policy.evaluate_python(parsed.cleaned_input, report)
    found["policy_verdict"] = verdict.to_dict()
    if not verdict.allowed:
        return _refused(f"BLOCKED: {verdict.reason}", verdict.matched_rules, **found)

    guard = FilesystemGuard()
    if parsed.is_shell:
        found["argv"] = shlex.split(parsed.metadata["shell_command"])
        paths = guard.extract_paths_from_command(found["argv"])
    else:
        paths = guard.extract_paths_from_code(parsed.cleaned_input)
    for path in paths:
        verdict = guard.validate_path(path)
        if not verdict.allowed:
            return _refused(f"BLOCKED: {verdict.reason}", [f"FS_ACCESS: {verdict.reason}"], **found)
    return {**found, "error": None, "violations": []}


def work() -> None:
    """The process: reads the policy, then answers one line with one line until the input ends."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY, MAX_MEMORY))
    policy = SecurityPolicy(config=json.loads(sys.stdin.readline()))
    for line in sys.stdin:
        # Nobody handles SIGPROF, so the kernel ends this process, whatever it is doing.
        signal.setitimer(signal.ITIMER_PROF, MAX_SECONDS)
        try:
            answer = check(json.loads(line), policy)
        except (RecursionError, MemoryError):
            answer = _refused("BLOCKED: The input is nested too deeply to be checked", ["TOO_DEEPLY_NESTED"])
        signal.setitimer(signal.ITIMER_PROF, 0)
        print(json.dumps(answer), flush=True)


def _stop(workers: list[subprocess.Popen]) -> None:
    while workers:
        workers.pop().communicate()  # closes its input, and waits


class Checker:
    """Hands each text to an idle process, and starts one if there is none."""

    def __init__(self, policy: SecurityPolicy):
        self._policy = json.dumps(policy.config) + "\n"
        self._lock = threading.Lock()
        self._idle = [self._start()]
        weakref.finalize(self, _stop, self._idle)

    def _start(self) -> subprocess.Popen:
        folder = str(Path(__file__).resolve().parent.parent)
        code = f"import sys; sys.path.insert(0, {folder!r}); from controlled_sandbox.checks import work; work()"
        worker = subprocess.Popen(
            [sys.executable, "-I", "-W", "ignore", "-c", code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            start_new_session=True,  # Ctrl+C is for the supervisor
        )
        worker.stdin.write(self._policy)
        return worker

    def check(self, text: str) -> dict:
        with self._lock:
            worker = self._idle.pop() if self._idle else None
        if worker is None or worker.poll() is not None:
            worker = self._start()
        try:
            try:
                worker.stdin.write(json.dumps(text) + "\n")
                worker.stdin.flush()
                answer = worker.stdout.readline()
            except BrokenPipeError:
                answer = ""
            if answer.endswith("\n"):
                with self._lock:
                    self._idle.append(worker)
                return json.loads(answer)
        except BaseException:
            # For example Ctrl+C. The next text must not get the answer to this one.
            worker.kill()
            worker.wait()
            raise
        if worker.wait() == -signal.SIGPROF:
            return _refused(f"BLOCKED: The checks took longer than {MAX_SECONDS} seconds", ["CHECK_TIMEOUT"])
        return _refused("BLOCKED: The checks failed on this input", ["CHECK_CRASHED"])
