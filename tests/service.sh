#!/bin/bash
# Installs, attacks, upgrades, breaks and removes the real service. Changes the system that it
# runs on, so use it only on a machine that can be thrown away. CI does.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "${THROW_AWAY_MACHINE:-}" = yes ] || { echo "Set THROW_AWAY_MACHINE=yes on a machine for tests."; exit 1; }

URL=http://127.0.0.1:5000
entries() { sudo cat /var/lib/controlled-sandbox/audit_log.jsonl | wc -l; }
say() { echo "--- $*"; }
fail() { echo "FAILED: $*"; sudo journalctl -u controlled-sandbox -n 30 --no-pager; exit 1; }
run() {
    python3 -c 'import json, sys; print(json.dumps({"input": sys.argv[1]}))' "$1" |
        curl -sS --max-time 60 -u "x:$TOKEN" -H 'Content-Type: application/json' -d @- $URL/api/execute
}
expect() { case "$1" in *"$2"*) ;; *) fail "expected $2 in: $1" ;; esac }

say "install"
output=$(sudo deploy/install.sh)
TOKEN=${output##* }
expect "$(curl -sS $URL/health)" '"ok"'
expect "$(run '6 * 7')" '"output":"42"'
[ "$(curl -s -o /dev/null -w '%{http_code}' $URL/api/stats)" = 401 ] || fail "no token was needed"
! git status --porcelain --ignored | grep -qE 'build/|egg-info' || fail "files were left in the source"

say "all runs together are limited by the kernel"
expect "$(curl -sS -u "x:$TOKEN" $URL/api/stats)" '"no_control_groups":null'
group=/sys/fs/cgroup/system.slice/controlled-sandbox.service
[ "$(sudo cat $group/runs/memory.max)" = $((512 * 1024 * 1024)) ] || fail "no limit for all runs"
[ -z "$(sudo find $group/runs -mindepth 1 -type d)" ] || fail "a group was left behind"

say "the service has few rights"
pid=$(systemctl show -p MainPID --value controlled-sandbox)
grep -E '^(Uid|CapEff|CapBnd|NoNewPrivs)' "/proc/$pid/status"
grep -q '^CapBnd:.*0000000000000000$' "/proc/$pid/status" || fail "it has capabilities"
systemd-analyze security --no-pager controlled-sandbox | tail -1
for file in /etc/controlled-sandbox/users.json /var/lib/controlled-sandbox/audit_log.jsonl; do
    ! sudo -u nobody cat $file 2>/dev/null || fail "everybody can read $file"
done

say "it comes back after a crash, in the middle of a run"
run 'while True: pass' >/dev/null 2>&1 &
sleep 1
sudo kill -9 "$pid"
for _ in $(seq 60); do curl -sf $URL/health >/dev/null && break; sleep 0.5; done
expect "$(run '1 + 1')" '"output":"2"'
sudo grep -c '"event_type": "START"' /var/lib/controlled-sandbox/audit_log.jsonl

if command -v runsc >/dev/null; then
    say "it can use gVisor"
    sudo mkdir -p /etc/systemd/system/controlled-sandbox.service.d
    printf '[Service]\nExecStart=\nExecStart=%s\n' "/opt/controlled-sandbox/bin/controlled-sandbox --gvisor \
        --require-control-groups --policy /etc/controlled-sandbox/policy.json \
        serve --users /etc/controlled-sandbox/users.json" |
        sudo tee /etc/systemd/system/controlled-sandbox.service.d/gvisor.conf >/dev/null
    sudo systemctl daemon-reload
    sudo systemctl restart controlled-sandbox || fail "it does not start with gVisor"
    expect "$(run '5 * 5')" '"output":"25"'
    # This reaches the os module past the checks, to ask which kernel it is.
    expect "$(run 'import random; print(random._os.uname().release)')" gvisor
    sudo rm -r /etc/systemd/system/controlled-sandbox.service.d
    sudo systemctl daemon-reload
    sudo systemctl restart controlled-sandbox
fi

say "an upgrade keeps users, policy and log"
sudo sed -i 's/"max_cpu_time_seconds": 5/"max_cpu_time_seconds": 4/' /etc/controlled-sandbox/policy.json
before=$(entries)
sudo deploy/install.sh
expect "$(run '2 + 2')" '"output":"4"'
expect "$(curl -sS -u "x:$TOKEN" $URL/api/policy)" '"max_cpu_time_seconds":4'
[ "$(entries)" -gt "$before" ] || fail "the log is gone"

say "a version that does not start is rolled back"
broken=$(mktemp -d)
cp -r controlled_sandbox deploy pyproject.toml README.md LICENSE requirements*.txt "$broken"
echo 'raise SystemExit("broken on purpose")' >>"$broken/controlled_sandbox/server.py"
! sudo "$broken/deploy/install.sh" || fail "the broken version was accepted"
expect "$(run '3 + 3')" '"output":"6"'

say "backup and restore"
sudo tar -C / -cf /tmp/sandbox-backup.tar etc/controlled-sandbox var/lib/controlled-sandbox
sudo deploy/install.sh --purge
if [ -e /opt/controlled-sandbox ] || [ -e /etc/controlled-sandbox ] || id controlled-sandbox 2>/dev/null; then
    fail "something is left"
fi
sudo deploy/install.sh >/dev/null
sudo systemctl stop controlled-sandbox
sudo tar -C / -xf /tmp/sandbox-backup.tar
sudo chown -R root:controlled-sandbox /etc/controlled-sandbox
sudo chown -R controlled-sandbox: /var/lib/controlled-sandbox
sudo systemctl start controlled-sandbox
expect "$(run '4 + 4')" '"output":"8"'
[ "$(entries)" -gt "$before" ] || fail "the log was not restored"

sudo deploy/install.sh --purge
rm -rf "$broken"; sudo rm /tmp/sandbox-backup.tar
say "all of it works"
