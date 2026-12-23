#!/bin/sh
# Installs the locked tools in .venv, and runs the linter and all tests that do not change the system.
set -eu
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q --require-hashes -r requirements-dev.txt
.venv/bin/ruff check .
scope=""
if [ "$(id -u)" = 0 ]; then user=""; else user="--user"; fi
# shellcheck disable=SC2086
if systemd-run $user --scope -q -p Delegate=yes true 2>/dev/null; then
    scope="systemd-run $user --scope -q -p Delegate=yes env REQUIRE_CONTROL_GROUPS=1"
else
    echo "Without the tests of control groups, because systemd does not delegate one here."
fi
$scope .venv/bin/python -m pytest -q --cov
# Some code runs only for root, or only in a control group. CI adds the runs up, and fails if one is LOW.
.venv/bin/python tests/coverage_gate.py || true
