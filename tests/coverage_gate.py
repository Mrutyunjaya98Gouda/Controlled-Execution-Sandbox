"""Fails if less than 85 % of the lines and branches of a module that security depends on ran in the tests.

Usage: python -m pytest --cov && python tests/coverage_gate.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

CRITICAL = [
    "audit_logger", "checks", "cli", "control_groups", "dashboard", "gvisor", "isolation", "sandbox_engine", "scheduler",
    "seccomp_filter", "security_policy", "server", "users",
]  # fmt: skip
LEAST = 85

with tempfile.TemporaryDirectory() as folder:
    report = Path(folder, "coverage.json")
    subprocess.run([sys.executable, "-m", "coverage", "json", "-q", "-o", report], check=True)
    files = json.loads(report.read_text())["files"]
failed = False
for name in CRITICAL:
    summary = files[f"controlled_sandbox/{name}.py"]["summary"]
    branches = 100 * summary["covered_branches"] / (summary["num_branches"] or 1) if summary["num_branches"] else 100
    enough = min(branches, summary["percent_covered"]) >= LEAST
    failed |= not enough
    print(f"{'ok ' if enough else 'LOW'} {name:16} {branches:5.1f} % of branches, {summary['percent_covered']:5.1f} % of all")
sys.exit(failed)
