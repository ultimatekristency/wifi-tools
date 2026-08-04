#!/usr/bin/env bash
#
# DEV-ONLY askpass helper — NOT for production or shipping.
#
# Provides a password to `sudo -A`. When a graphical session is available it
# pops a password widget (zenity on GNOME, kdialog on KDE); otherwise it falls
# back to reading the password from the controlling terminal. The password is
# printed to stdout exactly once and never stored.
set -euo pipefail

if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    if command -v zenity >/dev/null 2>&1; then
        exec zenity --password --title="wifiraid root access"
    fi
    if command -v kdialog >/dev/null 2>&1; then
        exec kdialog --password "wifiraid root access"
    fi
fi

IFS= read -r -s -p "password for $(id -un) (wifiraid root access): " password
printf '\n'
printf '%s\n' "$password"