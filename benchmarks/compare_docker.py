"""Runs the same attacks in Docker containers, for docs/COMPARISON.md. Needs Docker.

Usage: python -m benchmarks.compare_docker [--image python:3.13-slim]

"Worked" does not mean that a program reached the host. Most of these attacks only show what a
program may still do in a container, such as starting a process, and Docker is meant to allow some.
"""

import argparse
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from benchmarks.attacks import ATTACKS
from controlled_sandbox.isolation import run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits

HARDENED = [
    "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534",
    "--memory=128m", "--memory-swap=128m", "--pids-limit=1", "--ipc=none", "--cpus=1", "--ulimit=core=0",
]  # fmt: skip
# These say nothing about Docker: a container has a user list of its own, and there is no limit to raise.
WITHOUT_MEANING = {"read_passwd", "lift_limits"}
ROOMY = ResourceLimits(max_memory_mb=400)


def in_docker(image: str, options: list[str], code: str) -> str:
    done = subprocess.run(
        ["docker", "run", "--rm", *options, image, "python", "-I", "-S", "-B", "-c", code],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    if done.returncode == 125:  # Docker itself failed
        raise SystemExit(done.stderr)
    return done.stdout


def milliseconds(action, times: int = 15) -> float:
    taken = []
    for _ in range(times):
        start = time.perf_counter()
        action()
        taken.append((time.perf_counter() - start) * 1000)
    return statistics.median(taken)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--image", default="python:3.13-slim")
    image = parser.parse_args().image
    attacks = [attack for attack in ATTACKS if attack.name not in WITHOUT_MEANING]
    ways = {
        "This sandbox": lambda code: run_unrestricted_python(code, ROOMY).stdout,
        "Docker, hardened": lambda code: in_docker(image, HARDENED, code),
        "Docker, defaults": lambda code: in_docker(image, [], code),
    }
    with tempfile.TemporaryDirectory() as folder, socket.create_server(("127.0.0.1", 0)) as server:
        secret = Path(folder) / "secret.txt"
        secret.write_text("x")
        victim = subprocess.Popen(["sleep", "600"])
        values = {
            "secret": str(secret),
            "folder": folder,
            "port": server.getsockname()[1],
            "pid": victim.pid,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        }
        codes = [attack.code.format(**values) for attack in attacks]
        with ThreadPoolExecutor(3) as pool:
            results = {name: list(pool.map(run, codes)) for name, run in ways.items()}
        victim.kill()
        victim.wait()
    version = subprocess.run(["docker", "version", "-f", "{{.Server.Version}}"], capture_output=True, text=True)
    print(f"Linux {platform.release()}, {platform.machine()}, Docker {version.stdout.strip()}, {image}.\n")
    print("Hardened: `" + " ".join(HARDENED) + "`\n")
    print("| Attack | " + " | ".join(ways) + " |\n|---|" + "---|" * len(ways))
    for n, attack in enumerate(attacks):
        cells = ["worked" if "ESCAPED" in results[name][n] else "stopped" for name in ways]
        print(f"| {attack.goal} | " + " | ".join(cells) + " |")
    worked = [str(sum("ESCAPED" in out for out in results[name])) for name in ways]
    print("| **Worked** | " + " | ".join(worked) + " |")
    print("| Start and end of an empty program | ", end="")
    print(" | ".join(f"{milliseconds(lambda run=run: run('pass')):.0f} ms" for run in ways.values()) + " |")


if __name__ == "__main__":
    sys.exit(main())
