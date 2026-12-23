"""Memory and process limits from the kernel's control groups (cgroup v2).

The limits in isolation.py that every system has are set for one process at a time.
They miss the memory that the kernel uses for a program, such as pipes and page
tables, and nothing adds up what all runs use together. A control group does both:

    <the group that was delegated to this process>
    |- supervisor    this process
    '- runs          the limit for all runs together
       |- <run>      the limit for one run
       '- <run>

The kernel lets a process do this only in a group that was delegated to it. systemd
does that for a unit with Delegate=yes. Everywhere else, control_groups() returns the
reason, and isolation.py decides whether to go on without them.
"""

import contextlib
import os
import re
import time
import uuid
from pathlib import Path

CONTROLLERS = ("memory", "pids")
SUPERVISOR = "supervisor"
RUNS = "runs"


class ControlGroupsUnavailable(RuntimeError):
    """This process has no control group in which it may set limits."""


def _own_group() -> Path:
    """The cgroup v2 directory of this process."""
    try:
        groups = Path("/proc/self/cgroup").read_text(encoding="utf-8")
        mounts = Path("/proc/self/mounts").read_text(encoding="utf-8")
    except OSError as e:
        raise ControlGroupsUnavailable(f"/proc cannot be read: {e}") from e
    path = re.search(r"^0::(/.*)$", groups, re.MULTILINE)
    mount = re.search(r"^\S+ (\S+) cgroup2 ", mounts, re.MULTILINE)
    if not path or not mount:
        raise ControlGroupsUnavailable("This system does not use cgroup v2")
    return Path(mount[1]) / path[1].lstrip("/")


def _processes(group: Path) -> set[int]:
    return {int(line) for line in (group / "cgroup.procs").read_text().split()}


def _is_descendant(pid: int) -> bool:
    """True for this process and everything it started."""
    while pid > 1:
        if pid == os.getpid():
            return True
        try:
            status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True  # it has ended
        pid = int(re.search(r"^PPid:\s+(\d+)", status, re.MULTILINE)[1])
    return False


class RunGroup:
    """The control group of one run."""

    def __init__(self, path: Path):
        self._path = path

    def add(self, pid: int) -> None:
        (self._path / "cgroup.procs").write_text(str(pid))

    def peak_megabytes(self) -> float | None:
        """The highest use of memory, measured by the kernel. None before Linux 5.19."""
        try:
            return int((self._path / "memory.peak").read_text()) / 1024 / 1024
        except FileNotFoundError:
            return None

    def ran_out_of_memory(self) -> bool:
        events = dict(line.split() for line in (self._path / "memory.events").read_text().splitlines())
        return int(events["oom_kill"]) > 0

    def close(self) -> None:
        """Kill whatever is left, and remove the group."""
        with contextlib.suppress(FileNotFoundError):  # cgroup.kill is missing before Linux 5.14
            (self._path / "cgroup.kill").write_text("1")
        # A killed process leaves its group a moment later.
        for _ in range(200):
            try:
                self._path.rmdir()
                return
            except FileNotFoundError:
                return
            except OSError:
                time.sleep(0.005)
        raise RuntimeError(f"Processes of a finished run are still alive in {self._path}")


class ControlGroups:
    """Creates one group for each run, below a group with the limit for all runs."""

    def __init__(self, total_memory_mb: int, total_processes: int):
        own = _own_group()
        try:
            self._runs = self._prepare(own)
            self._limit(self._runs, total_memory_mb, total_processes)
            self._enable_controllers(self._runs)
        except OSError as e:
            raise ControlGroupsUnavailable(f"The control group {own} was not delegated: {e}") from e
        self.total_memory_mb = total_memory_mb

    @staticmethod
    def _enable_controllers(group: Path) -> None:
        available = (group / "cgroup.controllers").read_text().split()
        missing = set(CONTROLLERS) - set(available)
        if missing:
            raise ControlGroupsUnavailable(f"{group} has no controller for {', '.join(sorted(missing))}")
        (group / "cgroup.subtree_control").write_text(" ".join(f"+{name}" for name in CONTROLLERS))

    def _prepare(self, own: Path) -> Path:
        if own.name == SUPERVISOR:
            # systemd's DelegateSubgroup=, or an earlier call, has moved this process already.
            base = own.parent
        else:
            base = own
            # Groups with limits cannot hold processes themselves, so this process has to move.
            # Other people's processes stay where they are: this group is then not ours.
            strangers = [pid for pid in _processes(own) if not _is_descendant(pid)]
            if strangers:
                raise ControlGroupsUnavailable(
                    f"The control group {own} is shared with other programs, such as process {strangers[0]}"
                )
            (base / SUPERVISOR).mkdir(exist_ok=True)
            for pid in _processes(own):
                with contextlib.suppress(ProcessLookupError):
                    (base / SUPERVISOR / "cgroup.procs").write_text(str(pid))
        self._enable_controllers(base)
        runs = base / RUNS
        runs.mkdir(exist_ok=True)
        # Left behind by a supervisor that was killed. A group that is still in use cannot be removed.
        for old in runs.iterdir():
            with contextlib.suppress(OSError):
                old.rmdir()
        return runs

    @staticmethod
    def _limit(group: Path, memory_mb: int, processes: int) -> None:
        (group / "memory.max").write_text(str(memory_mb * 1024 * 1024))
        # Without this, a program over its limit is moved to the disk instead of being stopped.
        with contextlib.suppress(FileNotFoundError):  # a kernel without swap
            (group / "memory.swap.max").write_text("0")
        (group / "pids.max").write_text(str(processes))

    def create(self, memory_mb: int, processes: int) -> RunGroup:
        path = self._runs / uuid.uuid4().hex
        path.mkdir()
        group = RunGroup(path)
        try:
            self._limit(path, memory_mb, processes)
            # If one process is killed for lack of memory, the whole run ends.
            (path / "memory.oom.group").write_text("1")
        except BaseException:
            group.close()
            raise
        return group
