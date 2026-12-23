"""Shows which layer stops each attack, and what a run costs.

Usage: python -m benchmarks.escape_matrix > docs/ESCAPE_MATRIX.md
"""

import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from benchmarks.attacks import ATTACKS, DISGUISED
from controlled_sandbox import gvisor, isolation
from controlled_sandbox.isolation import run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits
from controlled_sandbox.sandbox_engine import SandboxEngine

ROOMY = ResourceLimits(max_memory_mb=400)


def main() -> None:
    engine = SandboxEngine()
    print("# Which layer stops which attack\n")
    print(
        f"Measured on Linux {platform.release()}, {platform.machine()}, Python {platform.python_version()}.\n"
    )
    print("- **Checks**: the parser, analyzer, policy and path rules refused the code before running it.")
    print("- **Isolation**: the code ran with full Python and no checks, and still reached nothing.\n")
    print("| Attack | Checks | Isolation |\n|---|---|---|")
    failures = 0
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
        for attack in ATTACKS:
            code = attack.code.format(**values)
            checked = not engine.execute(code).allowed
            isolated = "ESCAPED" not in run_unrestricted_python(code, ROOMY).stdout
            failures += not isolated
            print(
                f"| {attack.goal} | {'stopped' if checked else 'passed'} | {'stopped' if isolated else 'FAILED'} |"
            )
        victim.kill()
        victim.wait()

    print("\n## Disguised code\n")
    print("These reach a blocked module without naming it, so the checks let them run.\n")
    print("| Disguise | Checks | Result inside the sandbox |\n|---|---|---|")
    for name, code in DISGUISED.items():
        result = engine.execute(code)
        seen = (result.output if result.success else result.error or "").strip().replace("\n", " ")
        print(f"| {name} | {'passed' if result.allowed else 'stopped'} | `{seen[:90]}` |")

    def milliseconds(action) -> float:
        times = []
        for _ in range(30):
            start = time.perf_counter()
            action()
            times.append((time.perf_counter() - start) * 1000)
        return statistics.median(times)

    plain = milliseconds(lambda: subprocess.run([sys.executable, "-I", "-S", "-c", "pass"], check=True))
    sandboxed = milliseconds(lambda: run_unrestricted_python("pass", ROOMY))
    print("\n## Cost\n")
    print(f"Starting Python takes {plain:.0f} ms (median of 30). In the sandbox it takes {sandboxed:.0f} ms.")
    if gvisor.find():
        isolation.use_gvisor()
        run_unrestricted_python("pass", ROOMY)  # the first one tests the sandbox
        print(f"In gVisor it takes {milliseconds(lambda: run_unrestricted_python('pass', ROOMY)):.0f} ms.")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
