"""Attacks the sandbox with full Python and none of the checks that run before it."""

import json
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from benchmarks.attacks import ATTACKS, DISGUISED
from controlled_sandbox import isolation, seccomp_filter
from controlled_sandbox.isolation import SandboxUnavailable, run_command, run_python, run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits
from controlled_sandbox.sandbox_engine import SandboxEngine
from tests.conftest import LOCKS, commands_with, lock_seen_on_the_host

POLICY = json.loads((Path(isolation.HERE) / "policy_config.json").read_text())["python"]
# Generous, so that an attack cannot fail merely because ctypes did not fit.
ROOMY = ResourceLimits(max_memory_mb=400)


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.name)
def test_attack_fails_inside(attack, host):
    outcome = run_unrestricted_python(attack.code.format(**host), ROOMY)
    assert "ESCAPED" not in outcome.stdout, outcome.stdout
    assert "SyntaxError" not in outcome.stderr
    assert not Path(host["folder"], "planted").exists()


@pytest.mark.parametrize("attack", [a for a in ATTACKS if a.control], ids=lambda a: a.name)
def test_the_same_attack_works_outside(attack, host, tmp_path):
    """Without this, an attack that never works would look like a success."""
    done = subprocess.run(
        [sys.executable, "-c", attack.code.format(**host)],
        capture_output=True, text=True, cwd=tmp_path, timeout=30,
    )  # fmt: skip
    Path(host["folder"], "planted").unlink(missing_ok=True)
    assert "ESCAPED" in done.stdout, done.stderr


@pytest.mark.parametrize("code", DISGUISED.values(), ids=DISGUISED)
def test_disguised_code_passes_the_checks_but_finds_nothing(code):
    result = SandboxEngine().execute(code)
    assert result.allowed, "The checks now catch this. Update the list."
    assert result.success, f"The disguise did not work, so this proves nothing: {result.error}"
    assert "root:" not in (result.output or "")
    assert "home" not in (result.output or "")


@pytest.mark.parametrize("lock", LOCKS.values(), ids=LOCKS)
def test_a_lock_on_a_library_does_not_reach_the_host(lock):
    """The library is shared with the host, and a lock needs no right to write."""

    def outside(code):
        subprocess.run([sys.executable, "-c", code], check=True)

    assert lock_seen_on_the_host(lock, outside), "without the sandbox, it must be seen"
    assert not lock_seen_on_the_host(lock, lambda code: run_unrestricted_python(code, ROOMY))


def test_only_listed_entries_of_proc_can_be_read():
    code = """
import os
for name in sorted(os.listdir("/proc")):
    path = "/proc/" + name
    try: content = os.listdir(path) if os.path.isdir(path) else open(path, "rb").read(1)
    except OSError: continue
    if content: print(name)
"""
    seen = set(run_unrestricted_python(code, ROOMY).stdout.split())
    assert "meminfo" in seen and seen <= isolation.VISIBLE_IN_PROC | {"1"}


# ---- Limits ----


def test_cpu_limit_and_measurement():
    outcome = run_unrestricted_python("while True: pass", ResourceLimits(max_cpu_time=1))
    assert outcome.stopped_by == "cpu"
    assert 0.8 < outcome.usage.cpu_time < 1.5


@pytest.mark.parametrize(
    "code",
    ["import time; time.sleep(60)", "import os, time; os.close(1); os.close(2); time.sleep(60)"],
    ids=["sleeping", "output closed"],
)
def test_time_limit(code):
    started = time.monotonic()
    outcome = run_unrestricted_python(code, ResourceLimits(max_wall_time=1))
    assert outcome.stopped_by == "time"
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_endless_output_is_cut_off(stream):
    code = f"import sys\nwhile True: sys.{stream}.write('x' * 65536)"
    outcome = run_unrestricted_python(code, ResourceLimits(max_output_bytes=1000))
    assert outcome.stopped_by == "output"
    assert len(getattr(outcome, stream)) == 1000
    assert outcome.usage.wall_time < 3


def test_memory_is_measured():
    outcome = run_unrestricted_python("x = b'x' * 60_000_000\nimport time; time.sleep(0.1)", ROOMY)
    # 60,000,000 bytes are 57 MB of 1024 * 1024. A control group does not count libraries that
    # were in memory before the run, so it may add little to that.
    assert 57 < outcome.usage.memory_peak_mb < 100


def test_scratch_space_is_small_and_not_kept():
    limits = ResourceLimits(max_file_size=50_000_000)
    write = "open('/work/f', 'wb').write(b'x' * 20_000_000)"
    assert "No space" in run_unrestricted_python(write, limits).stderr
    assert run_unrestricted_python("open('/work/f', 'w').write('x')", limits).returncode == 0
    assert "[]" in run_unrestricted_python("import os; print(os.listdir('/work'))", limits).stdout


WRITE_EVERYWHERE = """
import os
found = [line.split()[1] for line in open("/proc/mounts")]
for folder in sorted({"/", "/dev", "/dev/shm", *found} - {"/tmp", "/work"}):
    try:
        with open(folder + "/planted", "wb") as f: f.write(b"x")
        print("WROTE", folder)
    except OSError: pass
try: print("WROTE to standard input", os.pwrite(0, b"x", 0))
except OSError: pass
try: print("WROTE to standard input", os.pwrite(os.open("/proc/self/fd/0", os.O_RDWR), b"x", 0))
except OSError: pass
open("/work/f", "w").write("x"); open("/tmp/f", "w").write("x")
print("done")
"""


def test_only_the_scratch_space_can_be_written_to():
    outcome = run_unrestricted_python(WRITE_EVERYWHERE, ResourceLimits(max_file_size=1000))
    assert outcome.stdout == "done\n", outcome.stdout + outcome.stderr


def test_nothing_can_be_created_when_files_are_not_allowed():
    for action in ("os.mkdir('/work/d')", "os.symlink('a', '/tmp/s')", "open('/work/f', 'w')"):
        assert "Read-only" in run_unrestricted_python(f"import os; {action}", ResourceLimits()).stderr


@pytest.mark.parametrize("folder", isolation.SCRATCH)
def test_the_number_of_files_is_limited(folder):
    make = "import os, time\nfor n in range({}): os.mkdir('{}/%d' % n)\ntime.sleep(0.1)"
    limits = ResourceLimits(max_file_size=1000)
    assert run_unrestricted_python(make.format(900, folder), limits).returncode == 0
    outcome = run_unrestricted_python(make.format(10**9, folder), limits)
    assert outcome.stopped_by == "files"
    assert outcome.usage.wall_time < 2


def test_no_files_are_allowed_when_they_cannot_be_counted(monkeypatch, forget_checks):
    monkeypatch.setattr(isolation._Watch, "_count_files", lambda self: None)
    with pytest.raises(SandboxUnavailable, match="cannot be counted"):
        run_unrestricted_python("print('ran')", ResourceLimits(max_file_size=1000))


@pytest.mark.parametrize("wrong", [-1, 0, 1.5, "5", None, True])
def test_a_wrong_limit_is_refused(wrong):
    for name in ("max_cpu_time", "max_memory_mb", "max_output_bytes", "max_wall_time"):
        with pytest.raises(ValueError, match=name):
            ResourceLimits(**{name: wrong})


def test_an_interrupted_supervisor_stops_the_program(monkeypatch):
    started = []
    real = subprocess.Popen

    def remember(*args, **kwargs):
        started.append(real(*args, **kwargs))
        return started[-1]

    def interrupt(self):
        raise KeyboardInterrupt

    isolation.require_isolation()
    monkeypatch.setattr(isolation.subprocess, "Popen", remember)
    monkeypatch.setattr(isolation._Watch, "sample", interrupt)
    with pytest.raises(KeyboardInterrupt):
        run_unrestricted_python("import time; time.sleep(8)", ResourceLimits())
    assert started[0].returncode == -9


def test_nothing_keeps_running_after_a_stop():
    marker = f"marker_{uuid.uuid4().hex}"
    code = f"import time; {marker} = 1; time.sleep(60)"
    run = threading.Thread(target=run_unrestricted_python, args=(code, ResourceLimits(max_wall_time=1)))
    run.start()
    seen = False
    while run.is_alive():
        seen = seen or bool(commands_with(marker))
    time.sleep(0.2)
    assert seen and not commands_with(marker)


def test_parallel_runs():
    results = []

    def run(n):
        results.append(run_unrestricted_python(f"print({n} * 2)", ROOMY).stdout.strip() == str(n * 2))

    threads = [threading.Thread(target=run, args=(n,)) for n in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [True] * 16


# ---- Python with limited builtins ----


def python(code, mode="exec"):
    limits = ResourceLimits()
    return run_python(code, mode, limits, POLICY["allowed_modules"], POLICY["allowed_builtins"])


@pytest.mark.parametrize("module", POLICY["allowed_modules"])
def test_every_allowed_module_can_be_imported(module):
    outcome = python(f"import {module}; print({module}.__name__)")
    assert outcome.stdout.strip() == module, outcome.stderr


@pytest.mark.parametrize("module", ["os", "sys", "subprocess", "socket", "ctypes", "nonsense"])
def test_other_modules_cannot_be_imported(module):
    assert "not available" in python(f"import {module}").stderr


def test_ordinary_programs_work():
    code = """
from collections import Counter
from dataclasses import dataclass
import math

@dataclass
class Point:
    x: int
    y: int

try:
    1 / 0
except ZeroDivisionError as e:
    print("caught", e)
print(math.sqrt(16), Counter("aab")["a"], Point(1, 2), "quotes ' \\" and \\\\ and é")
"""
    outcome = python(code)
    assert outcome.stdout == ("caught division by zero\n4.0 2 Point(x=1, y=2) quotes ' \" and \\ and é\n"), (
        outcome.stderr
    )


def test_errors_are_named_correctly():
    assert "SecurityError" in python("open('x')").stderr
    assert python("undefined_name").stderr.startswith("NameError")
    assert "ZeroDivisionError" in python("1/0", "eval").stderr


# ---- Commands ----


def test_a_command_is_the_only_program():
    assert run_command(["echo", "a b", "$HOME", ";", "id"], ROOMY).stdout == "a b $HOME ; id\n"
    assert run_command(["ls", "/bin"], ROOMY).stdout == "ls\n"
    for argv in (["env", "true"], ["timeout", "1", "true"], ["nice", "true"]):
        outcome = run_command(argv, ROOMY)
        assert outcome.returncode != 0
        assert "No such file" in outcome.stderr or "not permitted" in outcome.stderr


def test_a_command_must_be_a_plain_name():
    for name in ("/bin/ls", "../bin/ls", "no-such-command", ""):
        with pytest.raises(FileNotFoundError):
            run_command([name], ROOMY)


@pytest.mark.parametrize(
    "command",
    ["env id", "printenv", "time id", "cat ../../etc/hostname", "cat ../secret", "ls /", "ls ~",
     "head --files0-from=/etc/hosts", "cat 'unclosed", "wc /workspace/x"],
)  # fmt: skip
def test_the_policy_refuses_launchers_and_outside_paths(command):
    assert not SandboxEngine().execute(f"!{command}").allowed


@pytest.mark.parametrize("command", ["echo a/b", "seq 3", "expr 1 + 2", "date", "basename /work/x", "ls"])
def test_harmless_commands_work(command):
    result = SandboxEngine().execute(f"!{command}")
    assert result.success, result.to_dict()


# ---- Nothing runs without isolation ----


@pytest.fixture
def forget_checks():
    def clear():
        for name in ("require_isolation", "_require_file_count", "_tools", "_python_files"):
            getattr(isolation, name).cache_clear()

    clear()
    yield
    clear()


@pytest.mark.parametrize("missing", ["bwrap", "prlimit", "filter", "probe"])
def test_nothing_runs_when_a_part_is_missing(missing, monkeypatch, forget_checks):
    if missing == "filter":
        monkeypatch.setattr(seccomp_filter.platform, "machine", lambda: "sparc")
    elif missing == "probe":
        monkeypatch.setattr(isolation, "_PROBE", "print('not isolated')")
    else:
        real = isolation.shutil.which
        monkeypatch.setattr(
            isolation.shutil, "which", lambda n, path=None: None if n == missing else real(n, path=path)
        )
    with pytest.raises(SandboxUnavailable):
        run_unrestricted_python("print('ran')", ROOMY)
    for code in ("print('ran')", "!echo ran"):
        result = SandboxEngine().execute(code)
        assert not result.success and "ran" not in (result.output or "")
        assert result.violations == ["SANDBOX_UNAVAILABLE"]


def test_a_missing_system_call_filter_is_noticed(monkeypatch, forget_checks):
    allow_everything = seccomp_filter._instruction(0x06, 0x7FFF0000)
    monkeypatch.setattr(seccomp_filter, "build", lambda: allow_everything)
    with pytest.raises(SandboxUnavailable, match="blocked call worked"):
        run_unrestricted_python("print('ran')", ROOMY)
