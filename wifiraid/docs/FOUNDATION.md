# WiFiRaid — Foundation Plan

## Goal of the Foundation

Build the skeleton that makes everything else possible — the architecture is the deliverable, not the features. Every principle from `WIFIPHISHER_IDEAS.md` (portability, adaptability, extensibility, modularity, observability, "config is a citizen") is enforced here. Foundation proves: **tool launches, TUI renders, interfaces detected, attacks plug in, config loads, session logs**.

## Verified Environment

- cargo/rustc 1.97.1 stable available
- All system tools present: `iw`, `airmon-ng`, `airodump-ng`, `aireplay-ng`, `hostapd`, `dnsmasq`, `iptables`
- wifiraid/ has only README + docs — clean slate

## Project Structure (module boundaries from day one)

```
wifiraid/
├── Cargo.toml
├── wifiraid.toml              # default config, generated on first run
├── data/                      # bundled data: templates, OUI, known beacons
│   └── templates/
├── src/
│   ├── main.rs                # entry, runtime bootstrap, root check
│   ├── config.rs              # load/validate .toml
│   ├── model/                 # shared domain types — every layer speaks the same typed language
│   │   ├── mac.rs             #   MacAddress (parse/format/serialize)
│   │   ├── network.rs         #   Network / AP (bssid, ssid, ch, enc, pwr)
│   │   ├── client.rs          #   Client (mac, ip, vendor, os)
│   │   ├── target.rs          #   Target = (ssid, channel) stable identity
│   │   ├── frame.rs           #   Frame (802.11) — sniffed + to-inject
│   │   └── types.rs           #   Channel, Signal, Encryption
│   ├── core/                  # engine (pure logic + platform traits)
│   │   ├── mod.rs
│   │   ├── error.rs           #   typed errors, never silently swallowed
│   │   ├── event.rs           #   event bus (control + status channels)
│   │   ├── session.rs         #   structured logging + JSON export
│   │   └── platform/          #   OS-coupled code, behind a mockable trait
│   │       ├── mod.rs         #   Platform trait
│   │       ├── interface.rs   #   iw: detect, capabilities, monitor toggle
│   │       └── tools.rs       #   dependency detection, graceful degradation
│   ├── attacks/               # one file per attack; registry in mod.rs
│   │   ├── mod.rs             #   Attack trait + registry + manager
│   │   └── deauth.rs          #   first real attack (placeholder logic)
│   ├── ui/
│   │   ├── mod.rs             #   ratatui run loop, no blocking
│   │   ├── state.rs           #   shared AppState
│   │   ├── panels/            #   interfaces, scan, attacks, log, statusbar
│   │   └── keys.rs            #   keybindings
│   └── portal/                # later phase (axum) — empty for now
│       └── mod.rs
└── tests/
    └── integration.rs
```

### Why this structure

- **`model/`** — shared domain types so attacks, UI, core, and scanning all speak the same language. Without it, types get duplicated or scattered.
- **`core::platform`** — iw/tools/monitor are OS-coupled subprocess code. They sit behind a `Platform` trait so pure logic (rotation scoring, handshake verify) stays unit-testable without real WiFi hardware.
- **One file per module** (attacks, panels, templates) — the project grows by adding files, never by editing existing ones.
- **`utils/` avoided** — small helpers fold into `model/` or `core/`; no junk drawer.

## The Attack Trait (extensibility contract)

From `WIFIPHISHER_IDEAS.md` — the Rust translation of wifiphisher's extension interface:

```rust
pub trait Attack: Send + Sync {
    fn name(&self) -> &str;
    fn channels(&self) -> Vec<u8>;
    fn on_packet(&mut self, frame: &Frame) -> Vec<Frame>;  // sniffed → to inject
    fn on_tick(&mut self);                                  // time-based work
    fn output(&self) -> Vec<LogLine>;                       // → TUI log
    fn cleanup(&mut self);
}
```

- Attacks **never touch the TUI** — they emit `output()` events; the UI renders them
- Registry: `register("deauth", Deauth::new)` — adding a module = one file, no core edits

## Foundation Phases

| # | Phase | Deliverable | Verifies |
|---|---|---|---|
| **F1** | Cargo scaffold + deps | Project compiles, module tree in place | `cargo build` clean |
| **F2** | Domain types + config | `wifiraid.toml` loads, typed Mac/Channel/Signal | `cargo test` unit tests |
| **F3** | Tool + interface detection | Lists interfaces, tags `[MON]/[AP]/[BOTH]`, detects missing tools with warnings | Live `iw` output parsed |
| **F4** | Event bus | `ControlEvent` + `StatusEvent` over tokio mpsc, typed channels | Unit test: events flow core↔ui |
| **F5** | Attack trait + manager | `deauth` module plugs in, registry iterates attacks | Fake attack in test emits events |
| **F6** | TUI skeleton | Panels render (interfaces/scan/attacks/log/statusbar), keyboard nav, no flicker | Manual: launches, renders, quits cleanly |
| **F7** | Session logging | Every event → structured session log + JSON export | Test: run → JSON parses |
| **F8** | Cleanup/teardown path | Quit restores interfaces, kills nothing orphaned | Test: no leftover processes |

## Key Dependencies

```toml
[dependencies]
tokio = { version = "1", features = ["full"] }
ratatui = "0.29"
crossterm = "0.28"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
anyhow = "1"        # app-level errors
thiserror = "2"     # library-level typed errors
tracing = "0.1"     # structured logging
tracing-subscriber = "0.3"
```

## Interface Allocation (propose-with-confirm)

From `WIFIPHISHER_IDEAS.md`. Foundation includes detection + proposal logic (F3):

```
Detect: wlan0 [AP], wlan1mon [MON]
Propose: Deauth=wlan1mon  AP=wlan0
Prompt:  Use these? [Y/n]  → user can override
```

The proposal lives in `core/interface.rs`; the confirm prompt is a TUI modal (deferred to F6, stubbed in F3). The user can always decide — proposal is convenience, never a lockout.

## What "Done" Looks Like

1. `cargo build --release` → one binary, no Python
2. Launches as root, detects all tools present, lists interfaces with capability badges
3. TUI renders all 5 panels, keyboard nav works, quits cleanly restoring state
4. A fake attack module can be added in 1 file and shows output in the log panel
5. `wifiraid.toml` governs behavior (rotation, notification, modes)
6. Every state change visible; every stall has a prompt; nothing silent (observability)

## Deliberately Out of Scope for Foundation

- Real deauth packet injection (F5 stub only)
- Scanning/channel hopping
- Portal server (axum)
- Evil twin pipeline
- MAC rotation handling

## Decisions Locked In

1. **Single crate with modules** — not a workspace. Clean module boundaries now; split into a workspace later without rewriting.
2. **Async model** — tokio tasks for attacks + mpsc channels to UI (matches F4). Answers GOALS.md's "attacks as background tokio tasks."
3. **Real `iw` parsing** in foundation, behind a `trait` so tests can mock it.
4. **`config.rs` + `wifiraid.toml` in foundation** — config is a citizen.
5. **`docs/ARCHITECTURE.md`** written alongside, capturing module boundaries + Attack trait contract as we build.
