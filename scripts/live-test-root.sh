#!/usr/bin/env bash
#
# DEV-ONLY — NOT for production or shipping.
#
# The root half of the live-test workflow. This script is the thing that
# actually runs AS root; it deliberately contains NO `sudo` calls so a sudoers
# NOPASSWD rule can whitelist this single file path safely. See live-test.sh
# (the outer, elevation-handling half) and install-sudoers.sh.
#
# Cargo under root is a rustup shim; root's own HOME has no toolchain, so we
# point rustup at the invoking user's toolchain before running.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIFIRAID_DIR="$(dirname "$SCRIPT_DIR")/wifiraid"

command -v iw >/dev/null 2>&1 \
    || { echo "live-test requires a wireless interface (iw not found)"; exit 1; }

# Under sudo the environment is sanitized (secure_path), so resolve cargo and
# rustup's homes from the invoking user's account rather than root's.
if [ -n "${SUDO_USER:-}" ]; then
    SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    CARGO_BIN="${CARGO_BIN:-$SUDO_HOME/.cargo/bin/cargo}"
    RUSTUP_HOME="${RUSTUP_HOME:-$SUDO_HOME/.rustup}"
    CARGO_HOME="${CARGO_HOME:-$SUDO_HOME/.cargo}"
else
    SUDO_HOME="$HOME"
    CARGO_BIN="${CARGO_BIN:-$(command -v cargo)}"
    RUSTUP_HOME="${RUSTUP_HOME:-$SUDO_HOME/.rustup}"
    CARGO_HOME="${CARGO_HOME:-$SUDO_HOME/.cargo}"
fi
[ -x "$CARGO_BIN" ] || { echo "cannot locate cargo ($CARGO_BIN)"; exit 1; }

HOME="$SUDO_HOME" \
RUSTUP_HOME="$RUSTUP_HOME" \
CARGO_HOME="$CARGO_HOME" \
RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" \
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/wifiraid-root-target}" \
WIFIRAID_LIVE=1 \
"$CARGO_BIN" test --offline \
    --manifest-path "$WIFIRAID_DIR/Cargo.toml" -- --ignored --test-threads=1