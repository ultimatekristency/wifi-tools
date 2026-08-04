# WiFiRaid — Session Handoff

This file captures everything needed to resume work in a fresh conversation.
Read `AGENTS.md` (repo root) first — it holds the dev-command contract. Read
`wifiraid/docs/TESTING.md` for the layered testing philosophy and
`wifiraid/docs/EVIL_TWIN.md` for the evil-twin design.

## What this project is

**wifiraid** — a Rust Wi-Fi security testing framework (a Rust re-imagining of
wifiphisher). "Fat library, thin CLI": all logic lives in the `wifiraid`
library crate (`src/lib.rs`) so it is testable; `src/main.rs` is a stub.
Modules: `model` (domain types), `config`, `core` (engine, event bus, session,
platform/capture/injector/service traits + real impls), `attacks` (deauth,
handshake capture, evil twin behind an `Attack` trait), `portal` (axum captive
portal server).

Development is headless (no TUI yet); the engine is driven over an event bus.

## Repo layout (workspace root = /home/kristency/Projects/wifi-tools)

- `wifiraid/` — the Rust crate (workspace root for dev)
- `scripts/` — live-test elevation helpers (see below)
- `AGENTS.md` — dev commands + environment notes (read first)
- `HANDOFF.md` — this file
- other dirs (`WiPy/`, `wifiphisher/`, `roguehostapd/`, `captive-spot/`,
  `extra-phishing-pages/`) — unrelated older projects, ignore

## Dev commands (from `wifiraid/`)

- `make check` — the always-green mocked gate:
  `cargo fmt --all --check && cargo clippy --all-targets --all-features --offline -- -D warnings && cargo test --offline`.
  **Run after every change.** Currently green: 130 unit + 4 lib tests pass,
  4 live integration tests are `#[ignore]`d.
- `make live-test` — real-hardware suite, runs as root. Elevation:
  - If a display is present, `scripts/live-test.sh` pops a **zenity GUI widget**
    for the sudo password (`SUDO_ASKPASS` → `scripts/askpass.sh`); no tty
    needed, so the agent's Bash tool can drive it (human types password).
  - For fully-autonomous runs: `sudo scripts/install-sudoers.sh` installs a
    NOPASSWD rule for `scripts/live-test-root.sh` only. Revoke with
    `sudo rm /etc/sudoers.d/wifiraid-dev`.
  - `live-test-root.sh` runs `cargo test --offline -- --ignored --test-threads=1`
    as root, builds into `/tmp/wifiraid-root-target` (never root-owned target/),
    and re-points rustup at the invoking user's toolchain (root's HOME has none).

## How we test it (layers)

1. **Unit / mocked** — `make check`: pure logic + orchestration with
   `MockPlatform`/`MockController`/fake capture+injector. No hardware.
2. **Live hardware** — `make live-test`: real `iw`, AF_PACKET sockets, hostapd.
   Uses `WIFIRAID_LIVE=1` gate + `#[ignore]`. Runs serialized
   (`--test-threads=1`) because the radio tests share wlan1.
3. **Lab E2E** — future; scripted full-attack runs against a controlled AP.

## What is built (milestones done)

1. **Foundation**: model types, config (TOML), `Platform` trait + `RealPlatform`
   (`iw`-based) + mocks, event bus (`EventBus`/`StatusEvent`/`ControlEvent`),
   `Session` (records + JSON export), `Attack` trait + registry + `AttackManager`.
2. **Real packet layer** (`src/core/packet.rs`): `MonitorCapture` (AF_PACKET,
   radiotap + 802.11 decode, nonblocking) + `SocketInjector` (AF_PACKET
   transmit); `Platform::set_channel`. Exported as `core::MonitorCapture` /
   `core::SocketInjector`.
3. **Deauth attack**: `attacks/deauth.rs`, driven over the bus, injects frames.
4. **Handshake capture** (`attacks/handshake_capture.rs`, `core/wpa.rs`):
   EAPOL parse, PMK/PTK derivation (`pbkdf2`-style in Rust), MIC verify —
   native verifier, no aircrack dependency.
5. **Evil twin + portal** (`attacks/evil_twin.rs`, `portal/mod.rs`): twin
   lifecycle phases (wait-for-handshake → portal up → verify/harvest), captive
   portal with two modes — `PortalMode::VerifyHandshake` (checks each typed
   password against the captured handshake) and `PortalMode::AcceptEverything`
   (logs everything). hostapd/dnsmasq/iptables config generation
   (`hostapd_config()`, `dnsmasq_config()`, `iptables_rules()`).
6. **Physical service layer** (`src/core/service.rs`): `ServiceController` trait,
   `RealController` (writes configs to `/tmp/wifiraid-twin-<pid>`, runs
   hostapd `-B`, dnsmasq `-C`, iptables redirects; teardown reverses rules,
   `pkill -f` only own configs), `MockController` test double. Exported as
   `core::{RealController, ServiceController, TwinRuntime}`.
7. **Engine wiring** (`src/core/engine.rs`): 9-arg `Engine::new` (config,
   platform, scan, capture, injector, status_tx, control_rx, status_rx,
   forward). `set_twin_services(Arc<dyn ServiceController>)` attaches services;
   `StartAttack(EvilTwin)` brings the twin up and, when `portal_ready()`,
   brings up hostapd + dnsmasq + iptables via the controller. `poll_capture` /
   `poll_twin` route manager output into `self.injector.inject()`.

## Latest session's work (already verified green)

- Wired `ServiceController` into the engine: `Engine::set_twin_services()`
  (`src/core/engine.rs`), runner `.with_services()` in `start_evil_twin`.
- Added live test **`live_evil_twin_services_up_and_down`**
  (`tests/integration.rs`): loads `mac80211_hwsim`, starts real
  hostapd+dnsmasq+iptables on the virtual AP radio via `RealController`,
  verifies the rogue AP serves (`iw dev <iface> info` → `type AP`), confirms
  hostapd/dnsmasq processes and the DNAT rule are live, tears down, asserts
  clean removal. Uses an RAII guard so teardown + `modprobe -r` run even on
  panic. hwsim radios are detected via `/sys/class/net/<iface>/device/driver`
  (works whether or not the module was pre-loaded).
- Fixed live-suite reliability: added `--test-threads=1` to
  `scripts/live-test-root.sh` (the roundtrip failure was parallel contention
  for wlan1 between `live_packet_capture_inject_roundtrip` and
  `live_engine_drives_real_packet_layer`).

**Live tests currently all green** (via `make live-test`):
`live_real_platform_detects_interfaces`,
`live_packet_capture_inject_roundtrip`,
`live_engine_drives_real_packet_layer`,
`live_evil_twin_services_up_and_down`.

## Hardware / environment facts

- wlan0 = built-in iwlwifi, supports AP mode; carries the PC's uplink. Never
  lose this one.
- wlan1 = external USB rtl8187 (phy18), monitor-capable; used by live tests.
- Virtual radios: `mac80211_hwsim` (loads as wlan2/wlan3) for self-contained
  AP tests; all hwsim radios share one virtual airspace.
- crates.io is unreachable → always `--offline`; cached crates include libc,
  socket2, nix. Tools present: hostapd, dnsmasq, iptables, iw, ip, pkill,
  zenity (DISPLAY=:0).
- Live runs must never cut the PC's network (uplink is wlan0).

## Next steps (plan, in order)

1. **Full client-association live test**: wpa_supplicant on the second hwsim
   radio → real M1/M2 EAPOL → `EvilTwinRunner` in `VerifyHandshake` mode
   captures handshake → portal verifies the real passphrase. This proves the
   complete physical evil-twin pipeline in one test.
2. Consider running live evil-twin tests against wlan0 (real AP) instead of /
   in addition to hwsim, careful to preserve uplink.
3. `drive_headless` in `src/lib.rs` still passes `NullCapture`/`NullInjector`
   and never calls `set_twin_services` — could gain a headless
   CLI flag/config to run a full twin attack end to end.
4. Back to the roadmap: TUI (`ui` module, ratatui) or polish docs as planned
   in `docs/`.

## Gotchas

- `hostapd -B`/`dnsmasq -C` run daemonized; teardown matches only our config
  paths via `pkill -f`, never blanket-kill.
- iptables `-D` delete errors ("Bad rule") are expected when a rule is already
  gone — suppression uses `>/dev/null 2>&1`.
- Default `PortalMode` is `VerifyHandshake`, so a unit test driving the runner
  must set `AcceptEverything` to reach the services-bring-up path.
- Tests in one binary run in parallel by default; radio tests must stay
  serialized (`--test-threads=1`) or they stomp wlan1.
- `.output()` in `service.rs::shell` captures stderr (no console noise);
  raw `Command::status()` in tests inherits it.
