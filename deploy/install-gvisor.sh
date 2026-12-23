#!/bin/sh
# Installs one version of gVisor in /usr/local/bin, after checking that the file is the expected one.
#
#   sudo deploy/install-gvisor.sh
#
# To use a newer version, change the date and both checksums. They are in gvisor.tar.bz2.sha512
# beside the file. See https://gvisor.dev/docs/user_guide/install/
set -eu

VERSION=20261222
X86_64=31e62ce6ba3725149fc4f9012794d5922fde798af6961ef17f39021f71fcf18e5db670dc0963fd79d816c88cb4efd883e3e8c329399363eb27f4bc25f8a8930c
AARCH64=f37977f9b9dc5854832312ecc3dfdf5ae02a9cbadb229dfc01e748ae33757360e75f82d89772fd344ab1f7a663ccba773bd11eb0f10c389ede44f3a50b2dbc17

[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
machine=$(uname -m)
case "$machine" in
    x86_64) checksum=$X86_64 ;;
    aarch64) checksum=$AARCH64 ;;
    *) echo "gVisor has no version for $machine." >&2; exit 1 ;;
esac
source=$(cd "$(dirname "$0")" && pwd)
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
cd "$folder"
curl -sSfL --retry 3 -o gvisor.tar.bz2 \
    "https://storage.googleapis.com/gvisor/releases/release/$VERSION/$machine/gvisor.tar.bz2"
echo "$checksum  gvisor.tar.bz2" | sha512sum -c --quiet
mkdir files
tar -xjf gvisor.tar.bz2 -C files --no-same-owner
chmod -R a+rX files
cp -r files/runsc files/gvisor-bin /usr/local/bin/

if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = 1 ] &&
    [ ! -e /etc/apparmor.d/runsc ]; then
    cp "$source/runsc.apparmor" /etc/apparmor.d/runsc
    apparmor_parser -r /etc/apparmor.d/runsc
fi
runsc --version | head -1
