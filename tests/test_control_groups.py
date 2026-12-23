"""The limits that only the kernel's control groups can give.

Run them with: systemd-run --user --scope -p Delegate=yes python -m pytest
Without a delegated group they are skipped, or fail if REQUIRE_CONTROL_GROUPS is set, as in CI.
"""

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from controlled_sandbox import control_groups, isolation, seccomp_filter
from controlled_sandbox.control_groups import ControlGroups, ControlGroupsUnavailable
from controlled_sandbox.isolation import SandboxUnavailable, run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits
from controlled_sandbox.sandbox_engine import SandboxEngine

TOTAL_MB = 512
# Uses memory that the limit on the address space does not count: 28 full pipes, and files in memory.
HIDDEN_MEMORY = """
import fcntl, os
own = b"x" * 36_000_000
for folder in ("/tmp", "/work"):
    with open(folder + "/f", "wb") as f: [f.write(b"x" * 100_000) for _ in range(80)]
for n in range(28):
    r, w = os.pipe()
    fcntl.fcntl(w, 1031, 1 << 20)  # F_SETPIPE_SZ
    os.set_blocking(w, False)
    while True:
        try: os.write(w, b"x" * 65536)
        except BlockingIOError: break
print("FILLED")
"""
HIDDEN_LIMITS = ResourceLimits(max_memory_mb=80, max_file_size=8_000_000)


@pytest.fixture
def groups():
    reason = isolation.use_control_groups(TOTAL_MB)
    if reason:
        if os.environ.get("REQUIRE_CONTROL_GROUPS"):
            pytest.fail(reason)
        pytest.skip(reason)
    yield isolation._groups
    isolation.use_control_groups(TOTAL_MB)


ALLOW_EVERYTHING = seccomp_filter._instruction(0x06, 0x7FFF0000)


@pytest.fixture
def no_filter(monkeypatch):
    """The control groups must hold without the help of the system call filter."""
    isolation.require_isolation()  # needs the filter
    monkeypatch.setattr(seccomp_filter, "build", lambda: ALLOW_EVERYTHING)


def test_memory_of_the_kernel_counts(groups, no_filter):
    outcome = run_unrestricted_python(HIDDEN_MEMORY, HIDDEN_LIMITS)
    assert outcome.stopped_by == "memory", outcome
    assert "FILLED" not in outcome.stdout
    assert outcome.usage.was_killed and "80 MB for each run and 512 MB" in outcome.usage.kill_reason


def test_without_groups_the_same_program_is_not_stopped(no_filter, monkeypatch):
    monkeypatch.setattr(isolation, "_groups", None)
    outcome = run_unrestricted_python(HIDDEN_MEMORY, HIDDEN_LIMITS)
    assert outcome.stdout == "FILLED\n", outcome.stderr


def test_all_runs_together_are_limited(groups):
    outcomes = []

    def run():
        code = "import time; x = b'x' * 90_000_000; time.sleep(1)"
        outcomes.append(run_unrestricted_python(code, ResourceLimits(max_memory_mb=128)))

    def run_two():
        outcomes.clear()
        threads = [threading.Thread(target=run) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    run_two()
    assert [o.stopped_by for o in outcomes] == [None, None], outcomes  # the control
    isolation.use_control_groups(150)
    run_two()
    # Each run alone stays below its own limit. Usually one is stopped, but if both ask for
    # memory at the same moment, the kernel may stop both.
    assert "memory" in [o.stopped_by for o in outcomes], outcomes
    assert all(o.usage.memory_peak_mb < 128 for o in outcomes)


def test_a_second_process_is_refused_even_without_the_filter(groups, no_filter, monkeypatch):
    fork = "import os\nif os.fork() == 0: os._exit(0)\nprint('FORKED')"
    outcome = run_unrestricted_python(fork, ResourceLimits(max_memory_mb=400))
    assert "FORKED" not in outcome.stdout and "BlockingIOError" in outcome.stderr
    # The control: it is the group that stops it.
    monkeypatch.setattr(isolation, "_groups", None)
    assert "FORKED" in run_unrestricted_python(fork, ResourceLimits(max_memory_mb=400)).stdout


def test_a_program_cannot_reach_its_group(groups):
    code = """
import os
for folder, _, files in os.walk("/"):
    if "cgroup.procs" in files or "memory.max" in files: print("ESCAPED", folder)
"""
    assert "ESCAPED" not in run_unrestricted_python(code, ResourceLimits(max_memory_mb=400)).stdout


@pytest.mark.parametrize("code", ["pass", "import time; time.sleep(60)", "x = b'x' * 90_000_000"])
def test_no_group_is_left_behind(groups, code):
    run_unrestricted_python(code, ResourceLimits(max_wall_time=1, max_memory_mb=64))
    assert [p for p in groups._runs.iterdir() if p.is_dir()] == []


def test_nothing_runs_if_the_group_cannot_be_created_or_joined(groups, monkeypatch):
    def fail(*args):
        raise OSError("no")

    for owner, name in ((control_groups.RunGroup, "add"), (ControlGroups, "create")):
        with monkeypatch.context() as patch:
            patch.setattr(owner, name, fail)
            with pytest.raises(SandboxUnavailable):
                run_unrestricted_python("print('ran')", ResourceLimits())
    assert [p for p in groups._runs.iterdir() if p.is_dir()] == []


def test_a_group_that_does_not_limit_is_noticed(groups, monkeypatch):
    monkeypatch.setattr(ControlGroups, "_limit", staticmethod(lambda *args: None))
    (groups._runs / "memory.max").write_text("max")
    with pytest.raises(SandboxUnavailable, match="did not stop"):
        isolation.use_control_groups(TOTAL_MB)


def supervisor(code):
    """Another process that runs a program, for a test to kill."""
    start = (
        "import os, time\nfrom controlled_sandbox import isolation\nfrom controlled_sandbox.resource_monitor import ResourceLimits\n"
        "isolation.use_control_groups(512)\n" + code + "\nprint('ready', flush=True)\n"
        "isolation.run_unrestricted_python('import time; time.sleep(60)', ResourceLimits(max_wall_time=60))"
    )
    process = subprocess.Popen([sys.executable, "-c", start], stdout=subprocess.PIPE, cwd=isolation.HERE.parent)
    assert process.stdout.readline() == b"ready\n"
    return process


def kill(process):
    process.send_signal(signal.SIGKILL)
    process.wait()
    process.stdout.close()


def until(condition):
    deadline = time.monotonic() + 20
    while not (found := condition()):
        assert time.monotonic() < deadline
        time.sleep(0.02)
    return found


def test_a_program_ends_with_its_supervisor(groups):
    process = supervisor("")

    def running():
        for group in groups._runs.glob("*/cgroup.procs"):
            for pid in group.read_text().split():
                if Path(f"/proc/{pid}/comm").read_text().startswith("python"):
                    return group.parent
        return None

    left = until(running)
    kill(process)
    until(lambda: not control_groups._processes(left))
    isolation.use_control_groups(TOTAL_MB)  # the next one removes what is left
    assert not left.exists()


def test_a_program_never_starts_if_its_supervisor_dies_before(groups):
    # The process is in its group, but was not told to start yet.
    process = supervisor(
        "real = isolation.RunGroup.add\n"
        "isolation.RunGroup.add = lambda self, pid: (real(self, pid), time.sleep(60))"
    )
    left = until(lambda: next((p.parent for p in groups._runs.glob("*/cgroup.procs") if p.read_text()), None))
    kill(process)
    time.sleep(1.5)
    (pid,) = control_groups._processes(left)
    try:
        assert Path(f"/proc/{pid}/comm").read_text() == "bwrap\n", "the program runs without a supervisor"
    finally:
        (left / "cgroup.kill").write_text("1")
        until(lambda: not control_groups._processes(left))
        left.rmdir()


# ---- Without a delegated group ----


def test_a_shared_group_is_left_alone(tmp_path, monkeypatch):
    (tmp_path / "cgroup.procs").write_text(f"{os.getpid()}\n{os.getppid()}\n")
    monkeypatch.setattr(control_groups, "_own_group", lambda: tmp_path)
    with pytest.raises(ControlGroupsUnavailable, match="shared with other programs"):
        ControlGroups(TOTAL_MB, 10)
    assert [p.name for p in tmp_path.iterdir()] == ["cgroup.procs"]


def test_missing_controllers_are_named(tmp_path, monkeypatch):
    (tmp_path / "cgroup.procs").write_text("")
    (tmp_path / "cgroup.controllers").write_text("cpu pids")
    monkeypatch.setattr(control_groups, "_own_group", lambda: tmp_path)
    with pytest.raises(ControlGroupsUnavailable, match="no controller for memory"):
        ControlGroups(TOTAL_MB, 10)


def test_an_old_system_is_named(monkeypatch):
    monkeypatch.setattr(Path, "read_text", lambda self, encoding=None: "4:memory:/x\n")
    with pytest.raises(ControlGroupsUnavailable, match="does not use cgroup v2"):
        control_groups._own_group()


def test_groups_can_be_required(monkeypatch):
    def unavailable(*args, **kwargs):
        raise ControlGroupsUnavailable("not delegated")

    monkeypatch.setattr(isolation, "ControlGroups", unavailable)
    engine = SandboxEngine()
    assert engine.no_control_groups == "not delegated"
    assert engine.execute("2 + 2").output == "4"
    with pytest.raises(SandboxUnavailable, match="not delegated"):
        SandboxEngine(require_control_groups=True)
