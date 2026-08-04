# WiFiRaid — Testing Strategy

## Why This Exists

WiFi operations need **root + real hardware + airtime** — things that can't run in a plain `cargo test` on any machine. If we only ever ran "real" tests, development would grind to a halt without a card plugged in. If we only ever ran mocked tests, the tool would be untested against reality and look like a joke when published.

The answer is **layered testing**: each layer covers a different cost, and every phase knows exactly which layers it must pass.

## The 4 Layers

| Layer | What it tests | When it runs | Needs hardware? |
|---|---|---|---|
| **1. Unit** | Pure logic — parsing, scoring, crypto math, config validation | `cargo test` — every phase, anywhere | No |
| **2. Platform-mocked** | Orchestration — attack manager, session, event flow, TUI state — using `MockPlatform` | `cargo test` — every phase | No |
| **3. Live hardware** | Real integration — `iw` detection, monitor toggle, actual scan | `make live-test` — when a card + root present | Yes |
| **4. Lab E2E** | Whole attacks (deauth, evil twin) against a controlled AP | Scripted, semi-manual | Yes + victim |

## The Seam: `Platform` Trait

Layer 2 only works because of the `Platform` trait (FOUNDATION). Every hardware call goes through it:

```rust
trait Platform {
    fn detect_interfaces(&self) -> Result<Vec<Interface>>;
    fn set_monitor_mode(&self, iface: &str, on: bool) -> Result<()>;
    // ...
}
```

- Production: `LinuxPlatform` wrapping `iw` / `airmon-ng` / `hostapd`
- Tests: `MockPlatform` (via `mockall`) returning canned data

Pure logic never touches hardware directly — it calls the trait. That's what makes Layer 1+2 fast and deterministic, and Layer 3 meaningful.

## Per-Phase Test Matrix

| Phase | Layer 1 | Layer 2 | Layer 3 | Layer 4 |
|---|---|---|---|---|
| F1 scaffold | ✅ | — | — | — |
| F2 config | ✅ | ✅ | — | — |
| F3 interface detect | — | ✅ MockPlatform | ✅ live `iw` | — |
| F4 event bus | ✅ | ✅ | — | — |
| F5 attack trait | ✅ | ✅ | — | — |
| F6 TUI | ✅ | ✅ state logic | — | — |
| F7 session | ✅ | ✅ | ✅ real file | — |
| F8 cleanup | ✅ | ✅ | ✅ | — |
| Deauth | ✅ | ✅ | — | ✅ |
| Evil Twin | ✅ | ✅ | ✅ | ✅ |

## The Ritual (every phase)

```
make check        # fmt + clippy -D warnings + cargo test   (layers 1+2)
make live-test    # layers 1+2+3, only if card present
```

Both must pass before a phase is considered done. The command is the same every time — no per-phase setup.

## Layer 3 Protocol (live hardware)

Layer-3 tests are marked `#[ignore]` so normal `cargo test` skips them. They run only under `make live-test`, which:

1. Requires root (checks `geteuid() == 0`)
2. Requires a wireless adapter (`iw dev` returns an interface)
3. Sets `WIFIRAID_LIVE=1` so tests self-skip if hardware is absent

```rust
// Pattern for a live test
#[test]
#[ignore = "requires live WiFi hardware + root"]
fn real_interface_detection() {
    if std::env::var("WIFIRAID_LIVE").is_err() {
        eprintln!("skipping: WIFIRAID_LIVE not set");
        return;
    }
    // ... real test
}
```

**Safety rule:** live tests must **never alter system state permanently** (no monitor-mode toggles that aren't restored, no hostapd left running). Cleanup is mandatory even on panic (RAII guard).

## Hardware Reference (observed)

Current test rig — verified with `iw phy info`:

| Interface | Chipset | Modes | Role |
|---|---|---|---|
| **wlan1** (external, USB) | rtl8187 | `managed`, `monitor`, `IBSS` — no AP | Monitor: deauth, scan, handshake capture |
| **wlan0** (internal) | — | `AP`, `AP/VLAN`, `monitor` | AP: hostapd, evil twin, portal |

This matches the propose-with-confirm interface allocation: external → monitor, internal → AP.

## Publishing Quality Bar

For an open-source release, the minimum bar is:

1. `make check` green on a clean clone (layers 1+2) — CI does this
2. Documented `make live-test` for anyone with hardware
3. Lab E2E covered by a documented test plan (not asserted in CI)
4. No test uses `#[ignore]` to hide a broken test — `#[ignore]` is only for the hardware boundary
