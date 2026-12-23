"""Input that attacks the checks before the run, which work on it outside of the sandbox."""

import gc
import json
import os
import signal
import threading
import time

import pytest

from controlled_sandbox import checks
from controlled_sandbox.checks import Checker
from controlled_sandbox.filesystem_guard import FilesystemGuard
from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.security_policy import SecurityPolicy

# Needs 2 ** 30 steps with the pattern for paths that version 2 had until December 2026.
SLOW_PATH = "'" + "../a" * 60


@pytest.fixture
def slow_policy(tmp_path):
    """A pattern that needs years for a text which is not long. An owner can write one by mistake."""
    policy = json.loads(open(SecurityPolicy.DEFAULT_CONFIG_PATH, encoding="utf-8").read())
    policy["dangerous_patterns"].append({"pattern": "(a+)+$", "description": "slow", "severity": "BLOCKED"})
    file = tmp_path / "policy.json"
    file.write_text(json.dumps(policy))
    return str(file)


SLOW = "'" + "a" * 60 + " '"


def test_a_long_path_does_not_keep_the_checks_busy():
    started = time.process_time()
    FilesystemGuard().extract_paths_from_code(SLOW_PATH)
    assert time.process_time() - started < 0.5


@pytest.mark.parametrize("path", ["/etc/x", "./a", "../a", "../../etc/x", "../a/b/", "/a.b/c-d"])
def test_quoted_paths_are_found(path):
    assert FilesystemGuard().extract_paths_from_code(f"x = '{path}'") == [path]


def test_input_that_keeps_the_checks_busy_is_refused_and_logged(slow_policy, tmp_path):
    engine = SandboxEngine(slow_policy, log_dir=str(tmp_path / "log"))
    started = time.monotonic()
    result = engine.execute(SLOW)
    assert not result.allowed and result.violations == ["CHECK_TIMEOUT"]
    assert time.monotonic() - started < 3 * checks.MAX_SECONDS
    assert engine.audit.get_all_logs()[-1]["event_type"] == "BLOCK"
    assert engine.execute("2 + 2").output == "4"


def test_others_can_work_while_the_checks_are_busy(slow_policy, tmp_path):
    engine = SandboxEngine(slow_policy, log_dir=str(tmp_path / "log"))
    slow = threading.Thread(target=engine.execute, args=(SLOW,))
    slow.start()
    time.sleep(0.3)
    assert engine.execute("2 + 2").output == "4" and slow.is_alive()
    slow.join()


@pytest.fixture
def checker():
    return Checker(SecurityPolicy())


def test_a_crash_of_the_checks_refuses_only_that_input(checker):
    worker = checker._idle[0]
    worker.send_signal(signal.SIGSTOP)
    answers = []
    asking = threading.Thread(target=lambda: answers.append(checker.check("1")))
    asking.start()
    time.sleep(0.2)
    os.kill(worker.pid, signal.SIGSEGV)
    os.kill(worker.pid, signal.SIGCONT)
    asking.join(10)
    assert answers[0]["violations"] == ["CHECK_CRASHED"]
    assert checker.check("1")["error"] is None


def test_a_process_that_ended_while_idle_is_replaced(checker):
    checker._idle[0].kill()
    checker._idle[0].wait()
    assert checker.check("1")["error"] is None


def test_an_interrupted_question_does_not_give_its_answer_to_the_next(checker, monkeypatch):
    worker = checker._idle[0]

    class Interrupted:
        def readline(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(worker, "stdout", Interrupted())
    with pytest.raises(KeyboardInterrupt):
        checker.check("first")
    assert worker.returncode == -signal.SIGKILL
    assert checker.check("second")["code"] == "second"


def test_the_processes_are_used_again_and_end_with_the_checker():
    checker = Checker(SecurityPolicy())
    worker = checker._idle[0]
    for n in range(20):
        assert checker.check(str(n))["code"] == str(n)
    assert checker._idle == [worker]
    del checker
    gc.collect()
    assert worker.returncode == 0


def test_the_log_has_all_of_what_ran(tmp_path):
    """Text at the beginning, or characters that the parser drops, must not hide what ran."""
    engine = SandboxEngine(log_dir=str(tmp_path))
    engine.execute("\x01" * 5000 + "#" + "x" * 9000 + "\nprint('hidden')")
    start, result = engine.audit.get_all_logs()
    assert result["execution_result"] == "hidden"
    assert start["event_type"] == "START" and start["input_text"].endswith("\nprint('hidden')")
    engine.execute("!echo   'a b'")
    assert engine.audit.get_all_logs()[-2]["input_text"] == "!echo 'a b'"


def test_a_refused_input_takes_little_room(tmp_path):
    """The newest 10,000 entries are kept in memory, and any user can ask for a summary of theirs."""
    engine = SandboxEngine(log_dir=str(tmp_path))
    assert not engine.execute("import os." + "a" * 9900).allowed
    assert len(json.dumps(engine.audit.get_session_logs())) < 3000
    assert len(json.dumps(engine.audit.get_violations_summary())) < 1000


def test_health_notices_checks_that_do_not_work(tmp_path, monkeypatch):
    engine = SandboxEngine(log_dir=str(tmp_path))
    assert engine.check() is None
    engine.checker._idle.pop().communicate()
    monkeypatch.setattr(checks.sys, "executable", "/bin/false")
    assert engine.check().startswith("The checks do not work")
    assert not engine.execute("print('ran')").allowed


def test_a_failure_without_a_message_is_explained(tmp_path):
    engine = SandboxEngine(log_dir=str(tmp_path))
    result = engine.execute("!false")
    assert result.allowed and not result.success and result.error == "The program ended with status 1"
