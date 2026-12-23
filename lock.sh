#!/bin/sh
# Renews the locked versions. Needs uv: https://docs.astral.sh/uv/
set -eu
cd "$(dirname "$0")"
lock() { uv pip compile -q --universal --python-version 3.11 --generate-hashes --custom-compile-command ./lock.sh "$@"; }
lock --upgrade pyproject.toml -o requirements.txt
lock --upgrade -c requirements.txt pyproject.toml requirements-dev.in -o requirements-dev.txt
lock --upgrade requirements-build.in -o requirements-build.txt
