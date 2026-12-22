"""Resource limits, measurements and statistics."""

import threading
from dataclasses import dataclass


@dataclass
class ResourceLimits:
    """Configuration for resource limits."""

    max_cpu_time: int = 5  # seconds
    max_memory_mb: int = 128  # address space, so usable memory is lower
    max_output_bytes: int = 10240  # 10 KB
    max_file_size: int = 0  # no file creation
    max_wall_time: int = 10  # seconds, also counts sleeping

    def __post_init__(self):
        # prlimit reads -1 as "unlimited", so a wrong number must not get that far.
        for name, value in vars(self).items():
            least = 0 if name == "max_file_size" else 1
            if type(value) is not int or value < least:
                raise ValueError(f"{name} must be a whole number of at least {least}, not {value!r}")

    def to_dict(self) -> dict:
        return {
            "max_cpu_time_seconds": self.max_cpu_time,
            "max_memory_mb": self.max_memory_mb,
            "max_output_bytes": self.max_output_bytes,
            "max_file_size_bytes": self.max_file_size,
            "max_wall_time_seconds": self.max_wall_time,
        }


@dataclass
class ResourceUsage:
    """Measured resource usage of a sandboxed execution."""

    cpu_time: float = 0.0
    memory_peak_mb: float = 0.0
    wall_time: float = 0.0
    output_bytes: int = 0
    was_killed: bool = False
    kill_reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "cpu_time_seconds": round(self.cpu_time, 4),
            # A very short run can end before the first sample.
            "memory_peak_mb": round(self.memory_peak_mb, 2) or None,
            "wall_time_seconds": round(self.wall_time, 4),
            "output_bytes": self.output_bytes,
            "was_killed": self.was_killed,
            "kill_reason": self.kill_reason,
        }


class ResourceMonitor:
    """Keeps the configured limits and statistics about past runs. isolation.py enforces them."""

    def __init__(self, limits: ResourceLimits | None = None):
        self.limits = limits or ResourceLimits()
        self._lock = threading.Lock()
        self._runs = self._killed = 0
        self._cpu = self._memory = 0.0

    @property
    def stats(self) -> dict:
        with self._lock:
            runs = self._runs or 1
            return {
                "total_executions": self._runs,
                "total_killed": self._killed,
                "average_cpu_time": round(self._cpu / runs, 4),
                "average_memory_mb": round(self._memory / runs, 2),
            }

    def record_execution(self, usage: ResourceUsage) -> None:
        with self._lock:
            self._runs += 1
            self._killed += usage.was_killed
            self._cpu += usage.cpu_time
            self._memory += usage.memory_peak_mb
