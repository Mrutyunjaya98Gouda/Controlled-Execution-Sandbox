#!/bin/sh
# Installs, upgrades or removes the service on a system with systemd.
#
#   sudo deploy/install.sh            install, or upgrade and keep users, policy and log
#   sudo deploy/install.sh --remove   remove the program, and keep users, policy and log
#   sudo deploy/install.sh --purge    remove everything
set -eu

NAME=controlled-sandbox
HOME_DIR=/opt/$NAME
CONFIG=/etc/$NAME
STATE=/var/lib/$NAME
UNIT=/etc/systemd/system/$NAME.service
APPARMOR=/etc/apparmor.d/bwrap
MARK="# Lets bubblewrap, and nothing else"
SOURCE=$(cd "$(dirname "$0")/.." && pwd)

[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }

exec 9>/run/$NAME-install.lock
flock -n 9 || { echo "Another installation is running." >&2; exit 1; }

remove() {
    systemctl stop $NAME 2>/dev/null || true
    systemctl disable $NAME 2>/dev/null || true
    rm -rf "$HOME_DIR" "$HOME_DIR.old" "$HOME_DIR.new" "$UNIT"
    systemctl daemon-reload
    if grep -qs "$MARK" $APPARMOR; then
        apparmor_parser -R $APPARMOR 2>/dev/null || true
        rm $APPARMOR
    fi
}

case "${1:-}" in
    "") ;;
    --remove) remove; echo "Removed. $CONFIG and $STATE are kept."; exit ;;
    --purge)
        remove
        rm -rf "$CONFIG" "$STATE"
        if id $NAME >/dev/null 2>&1; then
            # The last process of the service can still be listed for a moment.
            tries=0
            until userdel $NAME 2>/dev/null; do
                tries=$((tries + 1))
                [ $tries -lt 20 ] || { userdel $NAME; exit 1; }
                sleep 0.5
            done
        fi
        echo "Removed everything."
        exit ;;
    *) sed -n '2,7s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac

for tool in bwrap prlimit ldd python3; do
    command -v $tool >/dev/null || { echo "Missing: $tool. sudo apt install bubblewrap python3-venv" >&2; exit 1; }
done

# Ubuntu's restriction of user namespaces. A profile that somebody else wrote stays.
if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = 1 ] &&
    [ ! -e $APPARMOR ]; then
    cp "$SOURCE/deploy/bwrap.apparmor" $APPARMOR
    apparmor_parser -r $APPARMOR
fi

# Build the new version beside the old one, so that a failure here changes nothing.
rm -rf "$HOME_DIR.new"
python3 -m venv "$HOME_DIR.new"
"$HOME_DIR.new/bin/pip" install -q --require-hashes --only-binary :all: -r "$SOURCE/requirements.txt"
"$HOME_DIR.new/bin/pip" install -q --require-hashes --only-binary :all: -r "$SOURCE/requirements-build.txt"
# In a copy, because the build leaves files behind, which would belong to root.
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
cp -r "$SOURCE/controlled_sandbox" "$SOURCE/pyproject.toml" "$SOURCE/README.md" "$SOURCE/LICENSE" "$build"
"$HOME_DIR.new/bin/pip" install -q --no-deps --no-build-isolation "$build"
"$HOME_DIR.new/bin/pip" uninstall -q -y setuptools
# A virtual environment holds its own path.
grep -rlI "$HOME_DIR.new" "$HOME_DIR.new/bin" "$HOME_DIR.new/pyvenv.cfg" | xargs sed -i "s|$HOME_DIR\.new|$HOME_DIR|g"

id $NAME >/dev/null 2>&1 || useradd --system --user-group --home-dir "$STATE" --shell /usr/sbin/nologin $NAME
install -d -m 750 -g $NAME "$CONFIG"
[ -e "$CONFIG/policy.json" ] ||
    install -m 640 -g $NAME "$SOURCE/controlled_sandbox/policy_config.json" "$CONFIG/policy.json"

if [ ! -d "$HOME_DIR" ] || ! systemctl is-active -q $NAME; then was_active=no; else was_active=yes; fi
rm -rf "$HOME_DIR.old"
systemctl stop $NAME 2>/dev/null || true
[ ! -d "$HOME_DIR" ] || mv "$HOME_DIR" "$HOME_DIR.old"
mv "$HOME_DIR.new" "$HOME_DIR"
[ ! -e "$UNIT" ] || cp "$UNIT" "$HOME_DIR/previous.service"
install -m 644 "$SOURCE/deploy/$NAME.service" "$UNIT"
systemctl daemon-reload

token=
[ -e "$CONFIG/users.json" ] || token=$("$HOME_DIR/bin/$NAME" user add admin --admin --users "$CONFIG/users.json")

systemctl enable -q $NAME
if ! systemctl restart $NAME || ! systemctl is-active -q $NAME; then
    journalctl -u $NAME -n 20 --no-pager >&2 || true
    if [ "$was_active" = yes ]; then
        echo "The new version does not start. Going back to the old one." >&2
        cp "$HOME_DIR/previous.service" "$UNIT"
        rm -rf "$HOME_DIR"
        mv "$HOME_DIR.old" "$HOME_DIR"
        systemctl daemon-reload
        systemctl restart $NAME
    fi
    exit 1
fi
rm -rf "$HOME_DIR.old"
echo "$("$HOME_DIR/bin/$NAME" --version) runs on http://127.0.0.1:5000"
[ -z "$token" ] || echo "The token of the user admin, shown only once: $token"
