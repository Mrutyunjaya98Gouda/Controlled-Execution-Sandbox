"""The security boundary: runs one program in a Linux sandbox made by bubblewrap, or by gVisor.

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

from controlled_sandbox import gvisor, seccomp_filter
from controlled_sandbox.control_groups import ControlGroups, ControlGroupsUnavailable, RunGroup
from controlled_sandbox.resource_monitor import ResourceLimits, ResourceUsage

HERE = Path(__file__).resolve().parent
SYSTEM_PATH = "/usr/bin:/bin"
SCRATCH = ("/tmp", "/work")  # noqa: S108
SCRATCH_BYTES = 8 * 1024 * 1024  # each
# An empty file takes no space in SCRATCH_BYTES, but about 1 KB of the kernel's memory.
MAX_FILES = 1000
SAMPLE_SECONDS = 0.02
# Far more than all runs need. It only protects the rest of the system.
TOTAL_PROCESSES = 2000
NOBODY = 65534
# Pairs of a path on the host and the path inside.
Files = tuple[tuple[str, str], ...]
# From linux/fcntl.h, because some builds of Python lack them in the fcntl module.
_F_ADD_SEALS = 1033
_ALL_SEALS = 0x1 | 0x2 | 0x4 | 0x8  # the seals, the size (both ways) and the content are final
# All that a program finds in /proc, besides its own process. A list of what to hide would miss
# what a later kernel or a driver adds.
VISIBLE_IN_PROC = frozenset(
    "cpuinfo filesystems loadavg meminfo mounts net self stat thread-self uptime version".split()
)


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
def _libraries(*binaries: str) -> frozenset[str]:
    """The shared libraries that trusted system binaries need."""
    done = subprocess.run(["ldd", *binaries], capture_output=True, text=True, timeout=30)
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


def _same_place(paths) -> Files:
    return tuple((os.path.realpath(path), path) for path in sorted(paths))


@functools.cache
def _python_files() -> tuple[str, Files, tuple[str, ...]]:
    """The interpreter, the files it needs, and folders among them that must look empty."""
    # A virtual environment points to the real interpreter.
    python = os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable)
    stdlib = Path(sysconfig.get_path("stdlib", vars={"installed_base": sys.base_prefix}))
    modules = (str(path) for path in (stdlib / "lib-dynload").glob("*.so"))
    libraries = _libraries(python, *modules)
    # Installed packages are not part of the standard library.
    hidden = [stdlib / name for name in ("site-packages", "dist-packages")]
    return (
        python,
        (*_same_place({python, *libraries}), (str(stdlib), str(stdlib))),
        tuple(str(path) for path in hidden if path.is_dir()),
    )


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


ENVIRONMENT = {"PATH": "/bin", "HOME": "/work", "LANG": "C.UTF-8", "TZ": "UTC"}
# A user list with one entry, for programs that ask for the name of their user.
ACCOUNTS = tuple((str(HERE / "sandbox_root" / name), f"/etc/{name}") for name in ("passwd", "group"))


def _hide_in_proc() -> list[str]:
    arguments = []
    with os.scandir("/proc") as entries:
        for entry in entries:
            if entry.name.isdecimal() or entry.name in VISIBLE_IN_PROC:
                continue
            if entry.is_dir(follow_symlinks=False):
                arguments += ["--tmpfs", entry.path, "--remount-ro", entry.path]
            elif not entry.is_symlink():
                arguments += ["--ro-bind", "/dev/null", entry.path]
    return arguments


def _bubblewrap_command(
    files: Files, hidden: tuple[str, ...], command: list[str], limits: ResourceLimits, address_space_mb: int,
    info: int, hold: int, seccomp: int,
) -> list[str]:  # fmt: skip
    bwrap, prlimit = _tools()
    mounts = [part for outside, inside in files for part in ("--ro-bind", outside, inside)]
    mounts += [part for path in hidden for part in ("--tmpfs", path, "--remount-ro", path)]
    return [
        prlimit, *_limit_arguments(limits, address_space_mb), bwrap,
        "--unshare-all", "--unshare-user", "--disable-userns",
        # Without this, bubblewrap exits before it collects the program's CPU usage.
        "--as-pid-1", "--info-fd", str(info), "--block-fd", str(hold),
        "--uid", str(NOBODY), "--gid", str(NOBODY), "--hostname", "sandbox",
        "--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv",
        *(part for name, value in ENVIRONMENT.items() for part in ("--setenv", name, value)),
        *mounts,
        "--proc", "/proc", *_hide_in_proc(),
        "--dev", "/dev", "--remount-ro", "/dev",
        *_scratch_arguments(limits), "--chdir", "/work",
        "--remount-ro", "/",
        "--seccomp", str(seccomp),
        "--", *command,
    ]  # fmt: skip


def _run(
    files: Files,
    hidden: tuple[str, ...],
    command: list[str],
    stdin: bytes,
    limits: ResourceLimits,
    address_space_mb: int | None = None,
) -> SandboxOutcome:
    """address_space_mb differs from the limits only to test the control groups."""
    # Inside, the program is "nobody". Outside, it would still be root if root started it.
    user = {"user": NOBODY, "group": NOBODY, "extra_groups": []} if os.geteuid() == 0 else {}
    with contextlib.ExitStack() as cleanup:
        group = None
        if _groups is not None:
            extra = gvisor.MEMORY_MB if _use_gvisor else 0
            try:
                group = _groups.create(limits.max_memory_mb + extra, gvisor.PROCESSES if _use_gvisor else 1)
            except OSError as e:
                raise SandboxUnavailable(f"The control group for this run could not be created: {e}") from e
            cleanup.callback(group.close)

        try:
            program = seccomp_filter.build()
        except NotImplementedError as e:
            raise SandboxUnavailable(str(e)) from e
        descriptors = contextlib.ExitStack()
        with descriptors:

            def keep(fd: int, stack=descriptors) -> int:
                stack.callback(os.close, fd)
                return fd

            stdin_fd = keep(_sealed(stdin))
            # The program does not start before something is written to this pipe.
            hold_read, hold_write = os.pipe()
            keep(hold_read)
            keep(hold_write, cleanup)
            files = (*files, *ACCOUNTS)
            address_space_mb = address_space_mb or limits.max_memory_mb
            if _use_gvisor:
                bundle = gvisor.Bundle(user.get("user", os.getuid()), user.get("group", os.getgid()))
                cleanup.callback(bundle.delete)
                bundle.write(
                    command, ENVIRONMENT, files, hidden, SCRATCH, SCRATCH_BYTES, limits, address_space_mb
                )
                info_read, passed = None, [hold_read]
                if user:
                    os.fchown(hold_read, NOBODY, NOBODY)  # the shell opens it again by its path
                arguments = bundle.command(hold_read)
            else:
                # bubblewrap gets both ends as one descriptor. With the read end alone, it would also
                # start the program when this process dies, and nobody would supervise it.
                hold = keep(os.open(f"/proc/self/fd/{hold_read}", os.O_RDWR | os.O_CLOEXEC))
                info_read, info_write = os.pipe()
                keep(info_read, cleanup)
                passed = [keep(info_write), hold, keep(_sealed(program))]
                arguments = _bubblewrap_command(files, hidden, command, limits, address_space_mb, *passed)
            started = time.monotonic()
            try:
                process = subprocess.Popen(
                    arguments,
                    stdin=stdin_fd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    pass_fds=passed,
                    env={},
                    cwd="/",
                    start_new_session=True,
                    **user,
                )
            except (OSError, subprocess.SubprocessError) as e:
                raise SandboxUnavailable(f"The sandbox could not be started: {e}") from e
        try:
            watch = _Watch(process.pid, info_read, group)
            if group is not None and watch.pid is not None:
                try:
                    group.add(watch.pid)
                except OSError as e:
                    raise SandboxUnavailable(f"The program could not join its control group: {e}") from e
            with contextlib.suppress(BrokenPipeError):  # it has failed already, and its message follows
                os.write(hold_write, b"\n")
            return _supervise(process, limits, started, watch)
        except BaseException:
            # For example Ctrl+C. Nothing may keep running without supervision.
            if process.returncode is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise


class _Watch:
    """Samples the program from outside, so that the program cannot forge the result."""

    def __init__(self, pid: int, info_fd: int | None, group: RunGroup | None):
        self.pid = pid
        self._can_look_inside = info_fd is not None  # gVisor shows nothing to the host
        if info_fd is not None:
            with open(info_fd, "rb", closefd=False) as f:
                info = f.read()  # ends when bubblewrap has created the process, or has failed
            self.pid = json.loads(info)["child-pid"] if info else None
        self.group = group
        self._process = f"/proc/{self.pid}"
        self.megabytes = 0.0
        self.files = 0

    def sample(self) -> None:
        if self.pid is None or not self._can_look_inside:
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
        # bubblewrap dies, and --die-with-parent then ends everything inside. gVisor does the same.
        os.killpg(process.pid, signal.SIGKILL)
        done = os.wait4(process.pid, 0)
    _, status, used = done
    process.returncode = os.waitstatus_to_exitcode(status)
    process.stdout.close()
    process.stderr.close()

    cpu_time = used.ru_utime + used.ru_stime
    # The kernel ends a program at its CPU limit with SIGKILL, reported as 128 + 9.
    killed = process.returncode == 128 + signal.SIGKILL and cpu_time >= limits.max_cpu_time - 0.1
    # gVisor counts itself, and sends SIGXCPU.
    if stopped_by is None and (killed or (_use_gvisor and process.returncode == 128 + signal.SIGXCPU)):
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
    return _run_source(source, limits, stdin)


def _run_source(
    source: str, limits: ResourceLimits, stdin: bytes = b"", address_space_mb: int | None = None
) -> SandboxOutcome:
    python, files, hidden = _python_files()
    command = [python, "-I", "-S", "-B", "-c", source]
    return _run(files, hidden, command, stdin, limits, address_space_mb)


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
    files = ((real, f"/bin/{name}"), *_same_place(_libraries(real)))
    return _run(files, (), [f"/bin/{name}", *argv[1:]], b"", limits)


_PROBE = """
import os, socket
assert os.getpid() == 1
assert not os.path.exists("/home") and not os.path.exists("/bin/sh")
for blocked in (socket.socket, os.fork):
    try:
        blocked()
    except PermissionError:
        continue
    raise SystemExit("a blocked call worked")
print("isolated", os.getuid(), "gvisor" in os.uname().release)
"""

# Set by use_gvisor().
_use_gvisor = False


def use_gvisor(wanted: bool = True) -> None:
    """Choose gVisor or bubblewrap for all runs from now on."""
    global _use_gvisor
    if wanted and not gvisor.find():
        raise SandboxUnavailable(f"runsc of gVisor is not in {gvisor.SEARCH_PATH}. See https://gvisor.dev")
    if wanted != _use_gvisor:
        _use_gvisor = wanted
        require_isolation.cache_clear()
        _require_file_count.cache_clear()


@functools.cache
def require_isolation() -> None:
    """Check once, from the inside, that the sandbox really isolates."""
    outcome = _run_source(_PROBE, ResourceLimits(max_memory_mb=256))
    # In gVisor, the program is root of gVisor's kernel, which means nothing to the host.
    expected = "isolated 0 True" if _use_gvisor else f"isolated {NOBODY} False"
    if outcome.returncode != 0 or outcome.stdout.strip() != expected:
        raise SandboxUnavailable(
            f"The sandbox self-test failed: {outcome.stderr.strip() or outcome.stdout.strip()}\n"
            "On Ubuntu 23.10 or later, AppArmor may block user namespaces for bubblewrap and gVisor. When\n"
            "root starts the sandbox, it runs as nobody, who must be able to read this folder and Python.\n"
            "See the README."
        )


@functools.cache
def _require_file_count() -> None:
    """Check once that a program which creates too many files is noticed."""
    if _use_gvisor:
        # The host cannot count them there, but a control group limits the memory that they take.
        if _groups is None:
            raise SandboxUnavailable("With gVisor, files are only allowed if control groups limit the memory.")
        return
    code = "import os\nfor n in range(10**9): os.mkdir(str(n))"
    outcome = _run_source(code, ResourceLimits(max_memory_mb=256, max_file_size=1))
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
        _groups = ControlGroups(total_memory_mb, total_processes=TOTAL_PROCESSES)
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
    outcome = _run_source(
        "x = b'x' * 200_000_000; print('used it')", ResourceLimits(max_memory_mb=50), address_space_mb=400
    )
    if outcome.stopped_by != "memory":
        raise SandboxUnavailable(
            f"The control group did not stop a program at its memory limit: {outcome.stdout}{outcome.stderr}"
        )
