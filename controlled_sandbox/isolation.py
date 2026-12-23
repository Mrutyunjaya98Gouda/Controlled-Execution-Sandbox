"""The security boundary: runs one program in a Linux sandbox made by bubblewrap.

A sandboxed program

- sees a new root directory that holds only its own program and libraries, all
  read-only, and empty directories in memory for /work and /tmp. Those two can be
  written to only if the limits allow files, and then hold little
- has no network, sees no other process, and has no privileges
- cannot start another process or thread, or open a socket (seccomp)
- has limits on CPU time, elapsed time, memory, file size and output
- shares a memory limit with all other runs, where control groups are available

If any part of this cannot be set up, nothing runs.
"""

import contextlib
import fcntl
import functools
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import sysconfig
import time
from dataclasses import dataclass
from pathlib import Path

from controlled_sandbox import seccomp_filter
from controlled_sandbox.control_groups import ControlGroups, ControlGroupsUnavailable, RunGroup
from controlled_sandbox.resource_monitor import ResourceLimits, ResourceUsage

HERE = Path(__file__).resolve().parent
SYSTEM_PATH = "/usr/bin:/bin"
SCRATCH = ("/tmp", "/work")  # noqa: S108
SCRATCH_BYTES = 8 * 1024 * 1024  # each
# An empty file takes no space in SCRATCH_BYTES, but about 1 KB of the kernel's memory.
MAX_FILES = 1000
SAMPLE_SECONDS = 0.02
NOBODY = 65534
PROCESSES_PER_RUN = 1
# From linux/fcntl.h, because some builds of Python lack them in the fcntl module.
_F_ADD_SEALS = 1033
_ALL_SEALS = 0x1 | 0x2 | 0x4 | 0x8  # the seals, the size (both ways) and the content are final
# Facts about the host that no sandboxed program needs. What remains visible is in the README.
HIDDEN_IN_PROC = (
    "cmdline", "config.gz", "interrupts", "iomem", "ioports", "kallsyms", "kcore", "key-users", "keys",
    "latency_stats", "modules", "sched_debug", "timer_list", "timer_stats", "version_signature",
)  # fmt: skip


class SandboxUnavailable(RuntimeError):
    """This machine cannot create the sandbox, so nothing may be executed."""


@dataclass
class SandboxOutcome:
    returncode: int
    stdout: str
    stderr: str
    usage: ResourceUsage
    stopped_by: str | None = None  # "output", "time", "files", "cpu", "memory" or None


@functools.cache
def _libraries(binary: str) -> frozenset[str]:
    """The shared libraries that a trusted system binary needs."""
    done = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=10)
    return frozenset(re.findall(r"(?:=> |^\s+)(/\S+) \(0x", done.stdout, re.MULTILINE))


@functools.cache
def _tools() -> tuple[str, str]:
    if sys.platform != "linux":
        raise SandboxUnavailable("The sandbox needs Linux.")
    found = [shutil.which(name, path=SYSTEM_PATH) for name in ("bwrap", "prlimit")]
    if not all(found):
        raise SandboxUnavailable(
            "bubblewrap and prlimit are required. On Debian or Ubuntu: sudo apt install bubblewrap util-linux"
        )
    return found[0], found[1]


def _read_only(paths) -> list[str]:
    arguments = []
    for path in sorted(paths):
        arguments += ["--ro-bind", os.path.realpath(path), path]
    return arguments


@functools.cache
def _python_mounts() -> tuple[str, tuple[str, ...]]:
    """The interpreter, its standard library and the libraries of its extension modules."""
    # A virtual environment points to the real interpreter.
    python = os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable)
    stdlib = Path(sysconfig.get_path("stdlib", vars={"installed_base": sys.base_prefix}))
    libraries = set(_libraries(python))
    for module in (stdlib / "lib-dynload").glob("*.so"):
        libraries |= _libraries(str(module))
    arguments = _read_only({python, *libraries}) + ["--ro-bind", str(stdlib), str(stdlib)]
    # Installed packages are not part of the standard library.
    for name in ("site-packages", "dist-packages"):
        if (stdlib / name).is_dir():
            arguments += ["--tmpfs", str(stdlib / name), "--remount-ro", str(stdlib / name)]
    return python, tuple(arguments)


def _limit_arguments(limits: ResourceLimits, address_space_mb: int) -> list[str]:
    memory = address_space_mb * 1024 * 1024
    return [
        # The first process of a PID namespace ignores the soft limit's signal, so
        # both limits are the same and the kernel ends the process.
        f"--cpu={limits.max_cpu_time}",
        f"--as={memory}",
        f"--fsize={limits.max_file_size}",
        "--core=0",
        "--nofile=64",
    ]


def _sealed(content: bytes) -> int:
    """A file in memory that nobody can change, not even the program that receives it."""
    fd = os.memfd_create("sandbox", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    with open(fd, "wb", closefd=False) as f:
        f.write(content)
    os.lseek(fd, 0, os.SEEK_SET)
    fcntl.fcntl(fd, _F_ADD_SEALS, _ALL_SEALS)
    return fd


def _scratch_arguments(limits: ResourceLimits) -> list[str]:
    arguments = []
    for path in SCRATCH:
        arguments += ["--size", str(SCRATCH_BYTES), "--tmpfs", path]
        if limits.max_file_size == 0:
            arguments += ["--remount-ro", path]
    return arguments


def _run(
    mounts: list[str],
    command: list[str],
    stdin: bytes,
    limits: ResourceLimits,
    address_space_mb: int | None = None,
) -> SandboxOutcome:
    """address_space_mb differs from the limits only to test the control groups."""
    if _groups is None:
        return _run_in_group(mounts, command, stdin, limits, address_space_mb, None)
    try:
        group = _groups.create(limits.max_memory_mb, PROCESSES_PER_RUN)
    except OSError as e:
        raise SandboxUnavailable(f"The control group for this run could not be created: {e}") from e
    try:
        return _run_in_group(mounts, command, stdin, limits, address_space_mb, group)
    finally:
        group.close()


def _run_in_group(
    mounts: list[str],
    command: list[str],
    stdin: bytes,
    limits: ResourceLimits,
    address_space_mb: int | None,
    group: RunGroup | None,
) -> SandboxOutcome:
    bwrap, prlimit = _tools()
    try:
        program = seccomp_filter.build()
    except NotImplementedError as e:
        raise SandboxUnavailable(str(e)) from e

    descriptors = []
    try:
        for content in (stdin, program):
            descriptors.append(_sealed(content))
        stdin_fd, seccomp_fd = descriptors
        info_read, info_write = os.pipe()
        descriptors.append(info_write)
        # The program does not start before something is written to this pipe. bubblewrap gets both
        # ends as one descriptor. With the read end alone, it would also start the program when this
        # process dies, and the program would then run without a supervisor.
        hold_read, hold_write = os.pipe()
        descriptors.append(hold_read)
        hold = os.open(f"/proc/self/fd/{hold_read}", os.O_RDWR | os.O_CLOEXEC)
        descriptors.append(hold)
        hidden = [f"/proc/{name}" for name in HIDDEN_IN_PROC if os.path.exists(f"/proc/{name}")]
        arguments = [
            prlimit, *_limit_arguments(limits, address_space_mb or limits.max_memory_mb), bwrap,
            "--unshare-all", "--unshare-user", "--disable-userns",
            # Without this, bubblewrap exits before it collects the program's CPU usage.
            "--as-pid-1", "--info-fd", str(info_write), "--block-fd", str(hold),
            "--uid", str(NOBODY), "--gid", str(NOBODY), "--hostname", "sandbox",
            "--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv",
            "--setenv", "PATH", "/bin", "--setenv", "HOME", "/work",
            "--setenv", "LANG", "C.UTF-8", "--setenv", "TZ", "UTC",
            *mounts,
            "--ro-bind", str(HERE / "sandbox_root" / "passwd"), "/etc/passwd",
            "--ro-bind", str(HERE / "sandbox_root" / "group"), "/etc/group",
            "--proc", "/proc", *(part for path in hidden for part in ("--ro-bind", "/dev/null", path)),
            "--dev", "/dev", "--remount-ro", "/dev",
            *_scratch_arguments(limits), "--chdir", "/work",
            "--remount-ro", "/",
            "--seccomp", str(seccomp_fd),
            "--", *command,
        ]  # fmt: skip
        # Inside, the program is "nobody". Outside, it would still be root if root started it.
        user = {"user": NOBODY, "group": NOBODY, "extra_groups": []} if os.geteuid() == 0 else {}
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                arguments,
                stdin=stdin_fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=[seccomp_fd, info_write, hold],
                env={},
                cwd="/",
                start_new_session=True,
                **user,
            )
        except (OSError, subprocess.SubprocessError) as e:
            os.close(info_read)
            os.close(hold_write)
            raise SandboxUnavailable(f"The sandbox could not be started: {e}") from e
    finally:
        for fd in descriptors:
            os.close(fd)
    try:
        watch = _Watch(info_read, group)
        if group is not None and watch.pid is not None:
            try:
                group.add(watch.pid)
            except OSError as e:
                raise SandboxUnavailable(f"The program could not be put into its control group: {e}") from e
        with contextlib.suppress(BrokenPipeError):  # bubblewrap has failed, and its message follows
            os.write(hold_write, b"x")
        return _supervise(process, limits, started, watch)
    except BaseException:
        # For example Ctrl+C. Nothing may keep running without supervision.
        if process.returncode is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        raise
    finally:
        os.close(hold_write)


class _Watch:
    """Samples the program from outside, so that the program cannot forge the result."""

    def __init__(self, info_fd: int, group: RunGroup | None):
        with os.fdopen(info_fd, "rb") as f:
            info = f.read()  # ends when bubblewrap has created the process, or has failed
        self.pid = json.loads(info)["child-pid"] if info else None
        self.group = group
        self._process = f"/proc/{self.pid}"
        self.megabytes = 0.0
        self.files = 0

    def sample(self) -> None:
        if self.pid is None:
            return
        self._count_files()
        try:
            with open(f"{self._process}/status", encoding="ascii", errors="replace") as f:
                found = re.search(r"^VmHWM:\s+(\d+) kB", f.read(), re.MULTILINE)
        except OSError:
            return  # it has ended
        if found:
            self.megabytes = max(self.megabytes, int(found[1]) / 1024)

    def _count_files(self) -> None:
        count = 0
        for path in SCRATCH:
            try:
                used = os.statvfs(f"{self._process}/root{path}")
            except OSError:
                return  # not ready yet, or ended
            # Until the new root is in place, this path still means the host's directory.
            if used.f_blocks * used.f_frsize == SCRATCH_BYTES:
                count += used.f_files - used.f_ffree
        self.files = count


def _supervise(
    process: subprocess.Popen, limits: ResourceLimits, started: float, watch: _Watch
) -> SandboxOutcome:
    """Collect a bounded amount of output and stop the sandbox at any limit."""
    deadline = started + limits.max_wall_time
    output = {process.stdout: bytearray(), process.stderr: bytearray()}
    stopped_by = None
    with selectors.DefaultSelector() as selector:
        for stream in output:
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map() and stopped_by is None:
            ready = selector.select(SAMPLE_SECONDS)
            watch.sample()
            if watch.files > MAX_FILES:
                stopped_by = "files"
            if time.monotonic() >= deadline:
                stopped_by = "time"
            for key, _ in ready:
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                output[key.fileobj] += chunk
                if len(output[key.fileobj]) > limits.max_output_bytes:
                    stopped_by = "output"
    if stopped_by is None:
        # A program can close its output and keep running.
        while (done := os.wait4(process.pid, os.WNOHANG))[0] == 0:
            if time.monotonic() >= deadline:
                stopped_by = "time"
                break
            watch.sample()
            if watch.files > MAX_FILES:
                stopped_by = "files"
                break
            time.sleep(0.005)
    if stopped_by is not None:
        # bubblewrap dies, and --die-with-parent then ends everything inside.
        os.killpg(process.pid, signal.SIGKILL)
        done = os.wait4(process.pid, 0)
    _, status, used = done
    process.returncode = os.waitstatus_to_exitcode(status)
    process.stdout.close()
    process.stderr.close()

    cpu_time = used.ru_utime + used.ru_stime
    # The kernel ends a program at its CPU limit with SIGKILL, reported as 128 + 9.
    killed = process.returncode == 128 + signal.SIGKILL
    if stopped_by is None and killed and cpu_time >= limits.max_cpu_time - 0.1:
        stopped_by = "cpu"
    memory_peak = watch.megabytes
    if watch.group is not None:
        if stopped_by is None and watch.group.ran_out_of_memory():
            stopped_by = "memory"
        memory_peak = watch.group.peak_megabytes() or memory_peak
    reasons = {
        "time": f"Ran longer than {limits.max_wall_time} seconds",
        "cpu": f"Used more than {limits.max_cpu_time} seconds of CPU time",
        "memory": f"Ran out of memory. The limits are {limits.max_memory_mb} MB for each run"
        + (f" and {_groups.total_memory_mb} MB for all runs together" if _groups else ""),
        "files": f"Created more than {MAX_FILES} files",
        "output": f"Wrote more than {limits.max_output_bytes} bytes of output",
    }
    stdout, stderr = (bytes(b[: limits.max_output_bytes]) for b in output.values())
    return SandboxOutcome(
        returncode=process.returncode,
        stdout=stdout.decode("utf-8", "replace"),
        stderr=stderr.decode("utf-8", "replace"),
        stopped_by=stopped_by,
        usage=ResourceUsage(
            cpu_time=cpu_time,
            memory_peak_mb=memory_peak,
            wall_time=time.monotonic() - started,
            output_bytes=len(output[process.stdout]),
            was_killed=stopped_by is not None,
            kill_reason=reasons.get(stopped_by),
        ),
    )


def run_python(
    code: str,
    mode: str,
    limits: ResourceLimits,
    allowed_modules: list[str],
    allowed_builtins: list[str],
) -> SandboxOutcome:
    """Run code with the limited builtins of sandbox_runner.py."""
    job = {
        "code": code,
        "mode": mode,
        "allowed_modules": allowed_modules,
        "allowed_builtins": allowed_builtins,
    }
    runner = (HERE / "sandbox_runner.py").read_text(encoding="utf-8")
    return _run_interpreter(runner, json.dumps(job).encode(), limits)


def run_unrestricted_python(code: str, limits: ResourceLimits) -> SandboxOutcome:
    """Run code with full Python. The tests use this to attack the sandbox itself."""
    return _run_interpreter(code, b"", limits)


def _run_interpreter(source: str, stdin: bytes, limits: ResourceLimits) -> SandboxOutcome:
    require_isolation()
    if limits.max_file_size > 0:
        _require_file_count()
    python, mounts = _python_mounts()
    return _run(list(mounts), [python, "-I", "-S", "-B", "-c", source], stdin, limits)


def run_command(argv: list[str], limits: ResourceLimits) -> SandboxOutcome:
    """Run one system command. Only that command exists inside the sandbox."""
    require_isolation()
    if limits.max_file_size > 0:
        _require_file_count()
    name = argv[0]
    binary = shutil.which(name, path=SYSTEM_PATH) if "/" not in name else None
    if binary is None:
        raise FileNotFoundError(name)
    real = os.path.realpath(binary)
    mounts = ["--ro-bind", real, f"/bin/{name}", *_read_only(_libraries(real))]
    return _run(mounts, [f"/bin/{name}", *argv[1:]], b"", limits)


_PROBE = """
import os, socket
assert os.getpid() == 1 and os.getuid() == 65534
assert not os.path.exists("/home") and not os.path.exists("/bin/sh")
for blocked in (socket.socket, os.fork):
    try:
        blocked()
    except PermissionError:
        continue
    raise SystemExit("a blocked call worked")
print("isolated")
"""


@functools.cache
def require_isolation() -> None:
    """Check once, from the inside, that the sandbox really isolates."""
    python, mounts = _python_mounts()
    outcome = _run(
        list(mounts), [python, "-I", "-S", "-B", "-c", _PROBE], b"", ResourceLimits(max_memory_mb=256)
    )
    if outcome.returncode != 0 or outcome.stdout.strip() != "isolated":
        raise SandboxUnavailable(
            f"The sandbox self-test failed: {outcome.stderr.strip() or outcome.stdout.strip()}\n"
            "On Ubuntu 23.10 or later, AppArmor may block user namespaces. When root starts the\n"
            "sandbox, it runs as nobody, who must be able to read this folder and Python. See the README."
        )


@functools.cache
def _require_file_count() -> None:
    """Check once that a program which creates too many files is noticed."""
    python, mounts = _python_mounts()
    code = "import os\nfor n in range(10**9): os.mkdir(str(n))"
    outcome = _run(
        list(mounts),
        [python, "-I", "-S", "-B", "-c", code],
        b"",
        ResourceLimits(max_memory_mb=256, max_file_size=1),
    )
    if outcome.stopped_by != "files":
        raise SandboxUnavailable("Files inside the sandbox cannot be counted, so none may be created.")


# Set by use_control_groups().
_groups: ControlGroups | None = None


def use_control_groups(total_memory_mb: int, required: bool = False) -> str | None:
    """Limit the memory and processes of each run, and of all runs together.

    Returns None if that works, and otherwise the reason why it does not. The limits
    of isolation.py then still hold for each run, but nothing limits the total. With
    required=True, that is an error instead.
    """
    global _groups
    require_isolation()
    try:
        # The program is the only process of its run. The rest is a margin for runs that are ending.
        _groups = ControlGroups(total_memory_mb, total_processes=1000)
    except ControlGroupsUnavailable as e:
        _groups = None
        if required:
            raise SandboxUnavailable(f"Control groups are required, but cannot be used. {e}") from e
        return str(e)
    try:
        _require_memory_limit()
    except BaseException:
        _groups = None
        raise
    return None


def _require_memory_limit() -> None:
    """Check from the inside that the control group stops a program that uses too much memory."""
    python, mounts = _python_mounts()
    outcome = _run(
        list(mounts),
        [python, "-I", "-S", "-B", "-c", "x = b'x' * 100_000_000; print('used it')"],
        b"",
        ResourceLimits(max_memory_mb=50),
        address_space_mb=400,
    )
    if outcome.stopped_by != "memory":
        raise SandboxUnavailable(
            f"The control group did not stop a program at its memory limit: {outcome.stdout}{outcome.stderr}"
        )
