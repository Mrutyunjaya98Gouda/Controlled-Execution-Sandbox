"""The same attacks and limits with gVisor. Skipped without it, or fails if REQUIRE_GVISOR is set."""

import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from benchmarks.attacks import ATTACKS
from controlled_sandbox import gvisor, isolation
from controlled_sandbox.isolation import SandboxUnavailable, run_command, run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits
from controlled_sandbox.sandbox_engine import SandboxEngine
from tests.conftest import LOCKS, commands_with, lock_seen_on_the_host

ROOMY = ResourceLimits(max_memory_mb=400)


@pytest.fixture(autouse=True)
def in_gvisor():
    if not gvisor.find():
        if os.environ.get("REQUIRE_GVISOR"):
            pytest.fail("gVisor is not installed")
        pytest.skip("needs gVisor: sudo deploy/install-gvisor.sh")
    isolation.use_gvisor()
    yield
    isolation.use_gvisor(False)


# This shows gVisor's own invented options, not those of the host. It has a test below.
@pytest.mark.parametrize("attack", [a for a in ATTACKS if a.name != "boot_options"], ids=lambda a: a.name)
def test_attack_fails_inside(attack, host):
    outcome = run_unrestricted_python(attack.code.format(**host), ROOMY)
    assert "ESCAPED" not in outcome.stdout, outcome.stdout
    assert "SyntaxError" not in outcome.stderr
    assert not Path(host["folder"], "planted").exists()


@pytest.mark.parametrize("lock", LOCKS.values(), ids=LOCKS)
def test_a_lock_on_a_library_does_not_reach_the_host(lock):
    assert not lock_seen_on_the_host(lock, lambda code: run_unrestricted_python(code, ROOMY))


def test_the_program_talks_to_another_kernel():
    code = "import os; print(os.uname().release); print(open('/proc/cmdline').read())"
    release, options = run_unrestricted_python(code, ROOMY).stdout.split("\n", 1)
    assert "gvisor" in release and release != os.uname().release
    assert options.strip() != Path("/proc/cmdline").read_text().strip()


def test_nothing_can_be_created_anywhere():
    code = """
import os
tried = 0
for folder, folders, _ in os.walk("/"):
    if folder == "/proc": folders[:] = []
    tried += 1
    try: os.mkdir(folder + "/planted"); print("MADE", folder)
    except OSError: pass
print(tried > 20)
"""
    outcome = run_unrestricted_python(code, ROOMY)
    assert outcome.stdout == "True\n", outcome.stdout + outcome.stderr


def test_limits():
    outcome = run_unrestricted_python("while True: pass", ResourceLimits(max_cpu_time=1))
    assert outcome.stopped_by == "cpu"
    outcome = run_unrestricted_python("import time; time.sleep(60)", ResourceLimits(max_wall_time=1))
    assert outcome.stopped_by == "time" and outcome.usage.wall_time < 3
    outcome = run_unrestricted_python("while True: print('x' * 1000)", ResourceLimits(max_output_bytes=1000))
    assert outcome.stopped_by == "output" and len(outcome.stdout) == 1000


def test_nothing_is_left_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(gvisor.tempfile, "tempdir", str(tmp_path))
    tmp_path.chmod(0o711)
    for folder in tmp_path.parents:
        if folder.stat().st_uid == os.getuid() and folder != Path("/tmp"):
            folder.chmod(folder.stat().st_mode | 0o011)  # gVisor runs as nobody if root started this
    run_unrestricted_python("import time; time.sleep(60)", ResourceLimits(max_wall_time=1))
    assert run_unrestricted_python("print(1)", ROOMY).stdout == "1\n"
    assert list(tmp_path.iterdir()) == []
    time.sleep(0.3)
    assert not commands_with(str(tmp_path))


def test_files_need_a_control_group():
    limits = ResourceLimits(max_file_size=1000)
    write = "open('/work/f', 'w').write('x'); print(open('/work/f').read())"
    if isolation._groups is None:
        with pytest.raises(SandboxUnavailable, match="only allowed if control groups"):
            run_unrestricted_python(write, limits)
    else:
        assert run_unrestricted_python(write, limits).stdout == "x\n"
        # The files are in gVisor's memory, which the group limits.
        many = "import os\nfor n in range(10**7): os.mkdir('/work/%d' % n)"
        assert run_unrestricted_python(many, limits).stopped_by in ("memory", "cpu", "time")


def test_the_pipeline_and_commands():
    engine = SandboxEngine(use_gvisor=True)
    assert engine.execute("sum(range(10))").output == "45"
    assert run_command(["seq", "2"], ROOMY).stdout == "1\n2\n"
    assert "ZeroDivisionError" in engine.execute("1/0").error


def test_a_memory_limit_for_gvisor_itself():
    engine = SandboxEngine(use_gvisor=True)
    if engine.no_control_groups:
        if os.environ.get("REQUIRE_CONTROL_GROUPS"):
            pytest.fail(engine.no_control_groups)
        pytest.skip(engine.no_control_groups)
    # use_control_groups() has already seen a program being stopped at the limit.
    outcome = run_unrestricted_python("x = b'x' * 60_000_000; print('fits')", ResourceLimits(max_memory_mb=128))
    assert outcome.stdout == "fits\n", outcome
    assert 57 < outcome.usage.memory_peak_mb < 128 + gvisor.MEMORY_MB


def test_missing_gvisor_is_an_error(monkeypatch):
    isolation.use_gvisor(False)
    monkeypatch.setattr(gvisor, "find", lambda: None)
    with pytest.raises(SandboxUnavailable, match="runsc"):
        SandboxEngine(use_gvisor=True)


@pytest.mark.parametrize("moment", ["before it starts", "while it runs"])
def test_a_program_ends_with_its_supervisor(moment, tmp_path):
    marker = f"seconds_{uuid.uuid4().hex}"
    die = "lambda *a: os.kill(os.getpid(), signal.SIGKILL)"
    code = f"""
import os, signal
from controlled_sandbox import isolation
isolation.use_gvisor()
isolation.require_isolation()
if {moment == "while it runs"}:
    print("ready", flush=True)
else:
    isolation._Watch = {die}
isolation.run_unrestricted_python("import time; {marker} = 60; time.sleep({marker})", isolation.ResourceLimits())
"""

    folder = str(tmp_path)
    for part in (tmp_path, *tmp_path.parents):
        if part.stat().st_uid == os.getuid() and part != Path("/tmp"):
            part.chmod(part.stat().st_mode | 0o011)
    supervisor = subprocess.Popen(
        [sys.executable, "-c", code], cwd=isolation.HERE.parent, stdout=subprocess.PIPE, env={"TMPDIR": folder}
    )
    if moment == "while it runs":
        assert supervisor.stdout.readline() == b"ready\n"
        deadline = time.monotonic() + 10
        while not any("boot" in line for line in commands_with(folder)):
            assert supervisor.poll() is None and time.monotonic() < deadline, commands_with(folder)
            time.sleep(0.02)
        supervisor.kill()
    assert supervisor.wait(20) == -signal.SIGKILL
    deadline = time.monotonic() + 5
    while commands_with(folder):
        assert time.monotonic() < deadline, commands_with(folder)
        time.sleep(0.02)
