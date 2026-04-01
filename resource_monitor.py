"""
Resource Monitor Module
========================
Tracks and enforces resource limits on sandboxed processes.
Layer 5 of the security pipeline — prevents resource exhaustion
attacks (infinite loops, memory bombs, fork bombs).

Uses Linux resource limits (rlimit) and a watchdog thread
for enforcement.
"""

import os
import resource
import signal
import time
import threading
from dataclasses import dataclass, field
from typing import Optional, Callable


@dataclass
class ResourceLimits:
    """Configuration for resource limits."""
    max_cpu_time: int = 5            # seconds
    max_memory_mb: int = 50          # megabytes
    max_output_bytes: int = 10240    # 10 KB
    max_processes: int = 1           # no forking
    max_file_size: int = 0           # no file creation

    def to_dict(self) -> dict:
        return {
            "max_cpu_time_seconds": self.max_cpu_time,
            "max_memory_mb": self.max_memory_mb,
            "max_output_bytes": self.max_output_bytes,
            "max_processes": self.max_processes,
            "max_file_size_bytes": self.max_file_size,
        }


@dataclass
class ResourceUsage:
    """Measured resource usage of a sandboxed execution."""
    cpu_time: float = 0.0
    memory_peak_mb: float = 0.0
    wall_time: float = 0.0
    output_bytes: int = 0
    was_killed: bool = False
    kill_reason: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "cpu_time_seconds": round(self.cpu_time, 4),
            "memory_peak_mb": round(self.memory_peak_mb, 2),
            "wall_time_seconds": round(self.wall_time, 4),
            "output_bytes": self.output_bytes,
            "was_killed": self.was_killed,
            "kill_reason": self.kill_reason,
        }


class ResourceMonitor:
    """
    Monitors and enforces resource limits on sandboxed processes.

    Uses two enforcement mechanisms:
    1. OS-level resource limits via the `resource` module (rlimit)
       — hard kernel enforcement for CPU, memory, file size, processes
    2. Watchdog thread — monitors wall-clock time and kills
       processes that exceed the timeout
    """

    def __init__(self, limits: Optional[ResourceLimits] = None):
        self.limits = limits or ResourceLimits()
        self._executions = []

    @property
    def stats(self) -> dict:
        total = len(self._executions)
        killed = sum(1 for e in self._executions if e.was_killed)
        avg_cpu = (
            sum(e.cpu_time for e in self._executions) / total
            if total > 0 else 0
        )
        avg_mem = (
            sum(e.memory_peak_mb for e in self._executions) / total
            if total > 0 else 0
        )
        return {
            "total_executions": total,
            "total_killed": killed,
            "average_cpu_time": round(avg_cpu, 4),
            "average_memory_mb": round(avg_mem, 2),
        }

    def get_preexec_fn(self) -> Callable:
        """
        Returns a function to be used as subprocess preexec_fn.

        This function runs in the child process before exec and
        sets OS-level resource limits using rlimit.
        """
        limits = self.limits

        def _set_limits():
            # CPU time limit (soft, hard)
            resource.setrlimit(
                resource.RLIMIT_CPU,
                (limits.max_cpu_time, limits.max_cpu_time + 1)
            )

            # Memory limit (address space)
            mem_bytes = limits.max_memory_mb * 1024 * 1024
            resource.setrlimit(
                resource.RLIMIT_AS,
                (mem_bytes, mem_bytes)
            )

            # File size limit (prevent writing large files)
            resource.setrlimit(
                resource.RLIMIT_FSIZE,
                (limits.max_file_size, limits.max_file_size)
            )

            # Process limit (prevent fork bombs)
            # RLIMIT_NPROC counts ALL processes owned by the user,
            # so we must add the current count to allow this process to exist
            try:
                current_nproc = resource.getrlimit(resource.RLIMIT_NPROC)[0]
                # Allow current processes + max_processes (typically 0 extra)
                nproc_limit = min(current_nproc, os.getpid()) if current_nproc != resource.RLIM_INFINITY else 50
                nproc_limit = max(nproc_limit, limits.max_processes + 5)  # safety buffer
                resource.setrlimit(
                    resource.RLIMIT_NPROC,
                    (nproc_limit, nproc_limit)
                )
            except (ValueError, OSError):
                pass  # Some systems restrict NPROC changes

            # Create a new process group so we can kill all children
            os.setsid()

        return _set_limits

    def create_watchdog(self, pid: int, timeout: Optional[float] = None) -> 'WatchdogThread':
        """
        Create a watchdog thread that monitors a process.

        Args:
            pid: Process ID to monitor.
            timeout: Wall-clock timeout in seconds. Defaults to 2x CPU time limit.

        Returns:
            WatchdogThread instance (not started).
        """
        if timeout is None:
            timeout = self.limits.max_cpu_time * 2

        return WatchdogThread(pid, timeout)

    def record_execution(self, usage: ResourceUsage):
        """Record resource usage for statistics."""
        self._executions.append(usage)

    def check_output_size(self, output: bytes) -> tuple[bool, str]:
        """Check if output exceeds the limit."""
        if len(output) > self.limits.max_output_bytes:
            return False, (
                f"Output size ({len(output)} bytes) exceeds limit "
                f"({self.limits.max_output_bytes} bytes)"
            )
        return True, "Output size within limits"


class WatchdogThread(threading.Thread):
    """
    Watchdog thread that kills a process if it exceeds wall-clock timeout.

    Runs as a daemon thread and periodically checks if the monitored
    process is still alive and within time limits.
    """

    def __init__(self, pid: int, timeout: float, check_interval: float = 0.1):
        super().__init__(daemon=True)
        self.pid = pid
        self.timeout = timeout
        self.check_interval = check_interval
        self.killed = False
        self.kill_reason = None
        self._stop_event = threading.Event()

    def run(self):
        """Monitor the process and kill if timeout exceeded."""
        start_time = time.monotonic()

        while not self._stop_event.is_set():
            elapsed = time.monotonic() - start_time

            if elapsed >= self.timeout:
                self._kill_process(f"Wall-clock timeout ({self.timeout}s) exceeded")
                return

            self._stop_event.wait(self.check_interval)

    def stop(self):
        """Stop the watchdog thread."""
        self._stop_event.set()

    def _kill_process(self, reason: str):
        """Kill the monitored process and all children."""
        self.killed = True
        self.kill_reason = reason
        try:
            # Kill the entire process group
            os.killpg(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # Process already exited
        except PermissionError:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
