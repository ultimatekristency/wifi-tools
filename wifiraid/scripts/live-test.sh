#!/usr/bin/env bash
#
# Convenience wrapper so `./scripts/live-test.sh` also works from inside the
# wifiraid/ crate. The real helper lives at ../scripts/live-test.sh.
exec "$(dirname "$0")/../scripts/live-test.sh" "$@"