/home/kristency/Projects/wifi-tools/rust-skills/AGENTS.md

## wifiraid dev commands

Workspace root: this repo. wifiraid crate: `wifiraid/`.

- `make check` (in `wifiraid/`): the always-green mocked gate — `cargo fmt --all --check`, `cargo clippy --all-targets --all-features --offline -- -D warnings`, `cargo test --offline`. No hardware needed. Run this after every change.
- `make live-test` (in `wifiraid/`) — also runnable as `./scripts/live-test.sh` from inside `wifiraid/` (thin wrapper). Runs `scripts/live-test.sh` (DEV-ONLY), which elevates and runs the `#[ignore]`d live hardware tests with `WIFIRAID_LIVE=1`. It builds into `/tmp/wifiraid-root-target` via `CARGO_TARGET_DIR` so root never owns the project `target/`. The opencode Bash tool has NO tty, so an interactive sudo password prompt can't be answered by the agent.
  - Password is never stored. When a display is available, `scripts/askpass.sh` pops a **GUI password widget** (zenity/kdialog); without a display it falls back to the terminal prompt. Root runs `scripts/live-test-root.sh` (no sudo inside), which resolves the invoking user's rustup toolchain because root's own HOME has none.
  - To let the agent drive it autonomously, run ONCE: `sudo scripts/install-sudoers.sh`. That drops `/etc/sudoers.d/wifiraid-dev`, a NOPASSWD rule granting passwordless root **only** to `scripts/live-test-root.sh` (no sudo recursion inside it). After that, `make live-test` runs without a prompt. Revoke anytime with `sudo rm /etc/sudoers.d/wifiraid-dev`.
- Live tests currently in `wifiraid/tests/integration.rs`:
  - `live_real_platform_detects_interfaces` — read-only, also passes as non-root.
  - `live_packet_capture_inject_roundtrip` — inject a deauth, hear it back on the monitor socket.
  - `live_engine_drives_real_packet_layer` — engine → real AF_PACKET sockets → deauth burst over the air.

Constraints: crates.io unreachable → always `--offline`. Adapter `wlan1` (phy18) supports monitor mode; bringing it up needs root.
