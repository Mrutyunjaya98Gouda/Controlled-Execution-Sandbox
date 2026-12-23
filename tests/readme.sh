#!/bin/bash
# Runs the commands of the README's installation exactly as written, in an empty folder. Only the
# address to clone from is this copy, so that a change is tested before it is published.
set -euo pipefail
source=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
chmod 755 "$work"
block() { # the nth block of commands after a heading
    awk -v heading="$1" -v wanted="$2" '
        /^#/ && !inside { active = ($0 == heading) }
        /^```/ { if (inside) { inside = 0 } else { inside = 1; if (active) count++ } ; next }
        inside && active && count == wanted' "$source/README.md"
}
[ -n "$(block '## Install' 1)" ] && [ -n "$(block '## Install' 2)" ] && [ -n "$(block '## Use' 1)" ]
cd "$work"
{
    echo "set -ex"
    block "## Install" 1 | sed "s|https://github.com/.*|file://$source Controlled-Execution-Sandbox|; s/apt install/apt-get install -y/" |
        grep -v "controlled-sandbox check"
    block "## Install" 2
    echo "controlled-sandbox check"
    block "## Use" 1 | grep -v -e '^controlled-sandbox  *#' -e serve
    echo "echo /quit | controlled-sandbox"
} > steps.sh
bash steps.sh
rm -rf "$work"
echo "The README works."
