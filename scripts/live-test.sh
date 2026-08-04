#!/usr/bin/env bash
#
# DEV-ONLY helper — NOT for production or shipping.
#
# Runs wifiraid's live hardware tests, which require root to reconfigure the
# wireless interface (monitor mode) and open AF_PACKET raw sockets.
#
# Elevating (no password is ever stored or written to disk):
#   - if you are already root (e.g. `sudo make live-test`), the tests run
#     directly;
#   - otherwise it asks for your password through `sudo`:
#       * when a graphical session is detected it pops a password WIDGET
#         (zenity / kdialog via scripts/askpass.sh);
#       * without a display it falls back to the terminal prompt.
#   Then it re-executes the root half (live-test-root.sh) under sudo.
#
# If the optional dev sudoers rule from install-sudoers.sh is installed, no
# prompt at all is needed and the script can be driven by automation.
#
# To keep your project's `target/` owned by your user, cargo builds instead
# into /tmp/wifiraid-root-target (override with CARGO_TARGET_DIR). Your real
# `target/` is never touched by root.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_SCRIPT="$SCRIPT_DIR/live-test-root.sh"
ASKPASS="$SCRIPT_DIR/askpass.sh"

[ -x "$ROOT_SCRIPT" ] || { echo "missing $ROOT_SCRIPT"; exit 1; }
[ -x "$ASKPASS" ] || { echo "missing $ASKPASS"; exit 1; }

if [ "$(id -u)" -eq 0 ]; then
    exec "$ROOT_SCRIPT"
fi

if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    if command -v zenity >/dev/null 2>&1 || command -v kdialog >/dev/null 2>&1; then
        SUDO_ASKPASS="$ASKPASS" SSH_ASKPASS="$ASKPASS" exec sudo -A "$ROOT_SCRIPT"
    fi
fi

exec sudo "$ROOT_SCRIPT"