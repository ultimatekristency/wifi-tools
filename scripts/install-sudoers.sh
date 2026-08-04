#!/usr/bin/env bash
#
# DEV-ONLY installer — NOT for production or shipping.
#
# One-time setup so the live-test helper can elevate without an interactive
# password prompt (needed when driven by automation without a tty). It writes
# a sudoers drop-in that whitelists ONLY scripts/live-test-root.sh for
# passwordless root for the current user; nothing else is affected and the
# rule is trivially reversible with:
#   sudo rm /etc/sudoers.d/wifiraid-dev
#
# Must be run once with sudo (this is the only password prompt you'll see):
#   sudo ./scripts/install-sudoers.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_SCRIPT="$(realpath "$SCRIPT_DIR/live-test-root.sh")"
USER="${SUDO_USER:-$(id -un)}"
SOURCE_TEMPLATE="$SCRIPT_DIR/sudoers.d/wifiraid-dev.template"
DEST="/etc/sudoers.d/wifiraid-dev"

command -v visudo >/dev/null 2>&1 || { echo "visudo not found"; exit 1; }

sed -e "s|{{USER}}|$USER|" -e "s|{{ROOT_SCRIPT}}|$ROOT_SCRIPT|" \
    "$SOURCE_TEMPLATE" >"/tmp/wifiraid-sudoers.tmp"
chmod 0440 /tmp/wifiraid-sudoers.tmp

# Validate before installing to avoid locking out sudo.
if ! visudo -cf /tmp/wifiraid-sudoers.tmp; then
    echo "generated sudoers failed validation; aborted" >&2
    rm -f /tmp/wifiraid-sudoers.tmp
    exit 1
fi

install -m 0440 -o root -g root /tmp/wifiraid-sudoers.tmp "$DEST"
rm -f /tmp/wifiraid-sudoers.tmp

echo "installed $DEST ($USER may run $ROOT_SCRIPT without a password)"
echo "remove anytime with: sudo rm $DEST"