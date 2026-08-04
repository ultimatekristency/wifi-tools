# Ideas Taken From Wifiphisher

## What Wifiphisher Taught Us

Wifiphisher is the most feature-complete reference we have. It confirmed several of our own designs (handshake-verified portal) and introduced concepts we hadn't planned (extension system, interface opmodes, KARMA-family attacks, victim fingerprinting). This doc captures what we take, what we leave, and the design principles we bake in from the foundation up.

---

## 1. Extension System (attacks as pluggable modules)

Every attack in wifiphisher is a class with a fixed interface. A central Extension Manager (EM) runs a monitor-mode socket, feeds every captured packet to each extension, and broadcasts crafted frames back out.

Each extension implements:

| Callback | Purpose |
|---|---|
| `__init__(shared_data)` | Receive shared context (target, channels, args) |
| `send_channels()` | Which channels this extension cares about |
| `get_packet(pkt)` | Process one sniffed frame, return frames to inject |
| `send_output()` | Log lines for the UI |
| `on_exit()` | Cleanup |
| backend funcs | Registered methods callable by the portal to verify credentials |

### For wifiraid

Attacks are defined by a `trait Attack` (or enum-based dispatcher) with the same shape:

```rust
trait Attack {
    fn channels(&self) -> Vec<u8>;
    fn on_packet(&mut self, frame: &Frame) -> Vec<Frame>;
    fn on_tick(&mut self);            // time-based work
    fn output(&self) -> Vec<LogLine>;
    fn cleanup(&mut self);
}
```

Deauth, KARMA beacons, handshake capture, lure10, and the portal all slot in uniformly. New attacks = new module, no changes to the core engine.

---

## 2. Handshake-Verified Portal (our design, confirmed)

Wifiphisher's `handshakeverify` extension validates a victim's submitted password against a **pre-captured handshake** using `cowpatty`:

```
cowpatty -f keyfile -r handshake.cap -s ESSID   → success / fail / unknown
```

This is exactly the verify-against-handshake mode we designed in `EVIL_TWIN.md`. Wifiphisher shells out to `cowpatty`; wifiraid implements the check natively in Rust (PMK → PTK → MIC), per `EVIL_TWIN.md`.

---

## 3. Interface Allocation (OPMODE) — propose, but let user decide

Wifiphisher auto-detects card capabilities and picks an operating mode (OPMODE 0x01–0x10):

- **0x01**: 1 card (AP+MON) → evil twin, no channel hopping
- **0x02**: 2 cards → evil twin + channel hopping
- **0x03/0x04**: + a STA card → internet / MITM
- **0x05–0x10**: all remaining combinations

### For wifiraid — DECISION (locked in)

The tool scans interfaces, detects capabilities (monitor / AP / both), and **proposes** a default allocation:

```
Deauth interface: wlan1mon (external, monitor)   [proposed]
AP interface:     wlan0 (internal, AP)           [proposed]

Use these? [Y]  or  select manually
```

The user can always override. Proposal is convenience, never a lockout. This is the "displays it in a corner, asks which" flow — smart-defaulted.

---

## 4. Template System (config.ini + html dir)

Wifiphisher templates are folders, each with a `config.ini` and an `html/` tree:

```
wifi_connect/
├── config.ini      # [info] Name, Description, PayloadPath | [context] vars
└── html/
    ├── index.html
    ├── behavior.js
    └── static/...
```

- `TemplateManager` validates structure, loads metadata, injects payloads
- TUI picker shows each template's name + description
- The `extra-phishing-pages` repo uses this exact format → drops straight in

### For wifiraid

Adopt the same folder convention: `<template>/config.ini` + `<template>/html/`. Templates ship as data files alongside the binary (or embedded — resolved later).

---

## 5. Victim Fingerprinting

- **MAC → vendor**: OUI prefix table (614KB file)
- **Requested URL → OS**: `wifiphisher-os-initial-requests`
- Victim objects keyed by MAC + IP with timestamps; UI shows recent victims

### For wifiraid

Pairs with client-count tracking and MAC-rotation handling. The vendor prefix survives MAC randomization, aiding re-identification after rotation. OS fingerprinting helps rank targets (a connected Windows box > a connected smart plug).

---

## 6. KARMA-Family Attacks (auto-association)

New attack modules we hadn't planned:

- **Known Beacons** — broadcast a rotating bucket of known SSIDs to trigger device auto-connect
- **Lure10** — spoof beacons to fool Windows Location Service → forced association

These solve the "target has 0 clients / nobody connects" problem — the AP *attracts* devices instead of waiting for them. Adds:
- [ ] `karma` — respond to probe requests (via roguehostapd-style beaconing)
- [ ] `known_beacons` — rotating known SSID bucket
- [ ] `lure10` — Windows Location Service spoof

---

## 7. What We Do NOT Take From Wifiphisher

| Wifiphisher | wifiraid replaces with |
|---|---|
| curses TUI | ratatui TUI |
| Tornado portal server | axum server (resolved later) |
| scapy packet crafting | pnet / raw sockets in Rust |
| Python extension system | Rust trait system |
| cowpatty shell-out | native Rust PMK → PTK → MIC verifier |

---

# Design Principles — Baked In From The Foundation Up

The user's words: "wifiraid should be portable, adaptable, and other stuff I couldn't find a name for." These qualities are requirements, not afterthoughts. Every architecture decision in wifiraid must serve them.

## Portability

- **Linux-only is the hardware floor** (monitor mode), but the *code* must not assume a distro
- No hard-coded paths (`/usr/bin/airodump-ng`), no distro-specific commands
- Interface names discovered, never assumed (`wlan0` is a convention, not a contract)
- Tool dependencies detected and reported (`iw`, `hostapd`, `dnsmasq`, `iptables`) — graceful degradation if missing
- Runs on: Ubuntu/Debian, Arch, Kali, Raspberry Pi OS — same binary, no edits
- Single release binary + bundled data; copy to target machine, run

## Adaptability

- Runtime behavior driven by configuration, not code edits (`.toml` config: rotation, notification, modes)
- Attack behavior parameterized (deauth broadcast vs targeted, channel auto vs fixed, verify vs accept)
- Interface allocation adaptive: 1 card, 2 cards, or more — the tool figures out what it can do and proposes the best mode (OPMODE concept)
- Graceful capability degradation: fewer cards → fewer features, never a crash

## Extensibility

- New attacks = new module implementing the Attack trait. No core changes
- New portal templates = drop a folder in the templates dir. No code changes
- New verification backends (Rust native now, maybe others later) behind a trait
- Clean boundaries: `ui / core / attacks / portal / utils` — no cross-layer imports
- The tool grows by *adding files*, not by *editing existing ones*

## Modularity

- Every layer has one responsibility (see GOALS.md layout)
- Attacks never touch the TUI directly — they emit events, the UI renders
- Shared state passes through typed channels, not globals
- Every module can be unit-tested in isolation

## Maintainability

- Types over strings: MAC, channel, signal are real types, not raw strings
- Errors are typed and surfaced, never silently swallowed (learned from demonx's silent MAC-rotation failure)
- Logging is structured (session events, not print noise)
- Tests for core logic: correlation scoring, handshake verification, template validation

## Observability (the "other stuff")

- Every state change visible in the TUI (state machine: scanning → attacking → waiting → failed)
- Every stall point has a decision prompt — the tool never silently hangs or silently gives up
- Session logs replayable, exportable to JSON
- The operator always knows: what the tool is doing, why, and what it needs next

---

## Principles That Guide Every Decision

1. **We orchestrate, we don't rebuild** — hostapd, dnsmasq, iptables, aircrack-ng suite stay as tools. We add native Rust only where it's genuinely better (packet crafting, handshake verify, TUI).
2. **The TUI is functional first, flashy second** — movie-hacker vibes are a bonus, never the goal.
3. **No silent failure** — if the target rotated its MAC, if a client dropped, if an attack failed: the operator is told, and offered a next step.
4. **One decision at a time** — prompts propose a default and allow override, never block progress unnecessarily.
5. **Config is a citizen** — behavior lives in `.toml`, documented, overridable, not hardcoded.

---

## Reference Projects Summary

| Project | We Take | We Leave |
|---|---|---|
| captive-spot | Portal flow, auth, session logging, template concept | Flask, Python |
| demonx | Deauth flow, scan/attack UX | Python, silent failures |
| wifiphisher | Extension system, OPMODE, handshake-verify, KARMA, victim fingerprinting, template format | Python, curses, Tornado, scapy, cowpatty |
| roguehostapd | KARMA attack logic, hostapd config approach | C bindings, ctypes |
| WiPy | nl80211 socket concept | Python |
| extra-phishing-pages | Template files (wifiphisher format) | — |
