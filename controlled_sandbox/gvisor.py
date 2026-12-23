"""Prepares a run in gVisor instead of bubblewrap.

gVisor is a second kernel, written in Go, that runs as an ordinary program. The untrusted
program calls that kernel, and only gVisor itself, behind its own strict filter, calls the
kernel of the host. A bug in Linux is then much harder to reach. It costs more time and memory.

https://gvisor.dev
"""

import json
import os
import shutil
import tempfile
from collections.abc import Iterable
from pathlib import Path

from controlled_sandbox import seccomp_filter
from controlled_sandbox.resource_monitor import ResourceLimits

SEARCH_PATH = "/usr/local/bin:/usr/bin"
# What gVisor needs in the control group of a run, besides the program.
MEMORY_MB = 96
PROCESSES = 256


def find() -> str | None:
    return shutil.which("runsc", path=SEARCH_PATH)


class Bundle:
    """The folder that describes one run to gVisor. It holds nothing secret and is deleted afterwards."""

    def __init__(self, user: int, group: int):
        self._owner = (user, group)
        self.path = Path(tempfile.mkdtemp(prefix="controlled-sandbox-"))
        for folder in (self.path / "root", self.path / "state"):
            folder.mkdir()
        if os.geteuid() == 0:
            for folder in (self.path, *self.path.iterdir()):
                os.chown(folder, user, group)

    def write(
        self,
        command: list[str],
        environment: dict[str, str],
        files: Iterable[tuple[str, str]],
        hidden: Iterable[str],
        scratch: Iterable[str],
        scratch_bytes: int,
        limits: ResourceLimits,
        address_space_mb: int,
    ) -> None:
        def memory(path: str, size: int, *options: str) -> dict:
            options = ["nosuid", "nodev", f"size={size}", *options]
            return {"destination": path, "type": "tmpfs", "source": "tmpfs", "options": options}

        mounts = [
            {"destination": inside, "type": "bind", "source": outside, "options": ["ro", "rbind", "nosuid", "nodev"]}
            for outside, inside in files
        ]  # fmt: skip
        mounts += [memory(path, 4096, "ro") for path in hidden]
        mounts.append({"destination": "/proc", "type": "proc", "source": "proc"})
        # Without these, gVisor adds its own, in which the program could create any number of files.
        mounts.append({"destination": "/dev", "type": "dev", "source": "dev", "options": ["ro"]})
        mounts.append(memory("/dev/shm", 4096, "ro"))
        mounts += [memory(path, scratch_bytes, *([] if limits.max_file_size else ["ro"])) for path in scratch]
        values = {
            "RLIMIT_CPU": limits.max_cpu_time,
            "RLIMIT_AS": address_space_mb * 1024 * 1024,
            "RLIMIT_FSIZE": limits.max_file_size,
            "RLIMIT_CORE": 0,
            "RLIMIT_NOFILE": 64,
        }
        rlimits = [{"type": name, "soft": value, "hard": value} for name, value in values.items()]
        # gVisor's kernel says with SIGXCPU which limit it was. The program can ignore that for a second.
        rlimits[0]["hard"] += 1
        user, group = self._owner
        config = {
            "ociVersion": "1.0.2",
            "hostname": "sandbox",
            "root": {"path": "root", "readonly": True},
            "process": {
                "user": {"uid": 0, "gid": 0},  # of gVisor's kernel, and without any capability
                "args": command,
                "env": [f"{name}={value}" for name, value in environment.items()],
                "cwd": "/work",
                "noNewPrivileges": True,
                "capabilities": {},
                "rlimits": rlimits,
            },
            "mounts": mounts,
            "linux": {
                "uidMappings": [{"containerID": 0, "hostID": user, "size": 1}],
                "gidMappings": [{"containerID": 0, "hostID": group, "size": 1}],
                "namespaces": [
                    {"type": name} for name in ("pid", "network", "ipc", "uts", "mount", "user")
                ],
                "seccomp": seccomp_filter.oci_profile(),
            },
        }
        (self.path / "config.json").write_text(json.dumps(config), encoding="utf-8")
        os.chmod(self.path / "config.json", 0o644)

    def command(self, hold: int) -> list[str]:
        """Waits for a line from the descriptor hold, then runs. If the supervisor dies before, it ends."""
        wait = f'read -r _ </proc/self/fd/{hold} || exit 1; exec "$@"'
        return [
            # Without this, the program would keep running if the supervisor is killed later.
            shutil.which("setpriv", path=SEARCH_PATH) or "setpriv", "--pdeathsig", "KILL",
            "/bin/sh", "-c", wait, "sh",
            find() or "runsc", "--root", str(self.path / "state"), "--network=none", "--ignore-cgroups",
            "--oci-seccomp", "--overlay2=none", "--host-settings=ignore",
            "run", "--bundle", str(self.path), self.path.name,
        ]  # fmt: skip

    def delete(self) -> None:
        shutil.rmtree(self.path, ignore_errors=True)
