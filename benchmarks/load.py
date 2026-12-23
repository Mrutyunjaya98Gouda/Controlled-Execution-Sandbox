"""How many runs the server answers when many clients ask at once.

    python -m benchmarks.load [--seconds 5] [--gvisor]

Starts a server of its own on this machine, and prints a table in Markdown.
"""

import argparse
import http.client
import json
import os
import platform
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

from controlled_sandbox.security_policy import SecurityPolicy

RUN = json.dumps({"input": "sum(range(1000))"})


def client(port: int, end: float, results: list) -> None:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    while time.perf_counter() < end:
        start = time.perf_counter()
        connection.request("POST", "/api/execute", RUN, {"Content-Type": "application/json"})
        reply = connection.getresponse()
        body = json.loads(reply.read())
        right = reply.status == 429 or body.get("output") == "499500"
        results.append((reply.status if right else "wrong", (time.perf_counter() - start) * 1000))
        if reply.status == 429:
            time.sleep(0.05)
    connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--seconds", type=float, default=5)
    parser.add_argument("--gvisor", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        policy = json.loads(Path(SecurityPolicy.DEFAULT_CONFIG_PATH).read_text())
        # One user is enough here to use all places.
        load = policy["load_limits"]
        load["max_parallel_runs_per_user"] = load["max_parallel_runs"]
        load["max_waiting_runs_per_user"] = load["max_waiting_runs"]
        Path(folder, "policy.json").write_text(json.dumps(policy))
        server = subprocess.Popen(
            [sys.executable, "-m", "controlled_sandbox", "--log-dir", folder, "--policy", f"{folder}/policy.json",
             *(["--gvisor"] if args.gvisor else []), "serve", "--no-token", "--port", "0"],
            stderr=subprocess.PIPE, text=True,
        )  # fmt: skip
        try:
            port = int(re.search(r"127\.0\.0\.1:(\d+)", next(x for x in server.stderr if '"ready"' in x))[1])
            threading.Thread(target=server.stderr.read, daemon=True).start()
            print(
                f"{os.cpu_count()} processors, Linux {platform.release()}, {platform.machine()}, Python "
                f"{platform.python_version()}, {'gVisor' if args.gvisor else 'bubblewrap'}. At most "
                f"{load['max_parallel_runs']} runs at a time and {load['max_waiting_runs']} waiting.\n"
            )
            print("| Clients | Runs per second | Median | 95 % faster than | Refused (429) | Errors | Server memory |")
            print("|---|---|---|---|---|---|---|")
            for clients in (1, 2, 4, 8, 16, 32, 64):
                results, end = [], time.perf_counter() + args.seconds
                threads = [threading.Thread(target=client, args=(port, end, results)) for _ in range(clients)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                codes = Counter(code for code, _ in results)
                good = sorted(ms for code, ms in results if code == 200)
                memory = re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{server.pid}/status").read_text())[1]
                errors = len(results) - codes[200] - codes[429]
                print(
                    f"| {clients} | {len(good) / args.seconds:.0f} | {statistics.median(good):.0f} ms | "
                    f"{good[int(len(good) * 0.95)]:.0f} ms | {codes[429]} | {errors} | {int(memory) // 1024} MB |",
                    flush=True,
                )
        finally:
            server.send_signal(signal.SIGTERM)
            server.wait(20)


if __name__ == "__main__":
    main()
