# WiFiRaid — Aims & Goals

## What is WiFiRaid?

WiFiRaid is a TUI-based WiFi security testing framework built in Rust. It provides an interactive, real-time interface for WiFi auditing operations — from scanning and deauthentication to captive portal attacks and credential harvesting.

It is NOT a clone of existing tools. It is a new orchestration layer that solves the problems existing tools don't address well.

---

## Why This Exists

Existing WiFi security tools have clear limitations:

- **wifiphisher**: Great concept but Python-based TUI is sluggish, hard to extend, and the attack pipeline is rigid
- **wifite/wifite2**: CLI-only, no real-time feedback, linear attack flow, no interactive target inspection
- **aircrack-ng suite**: Powerful but fragmented — each tool is a separate binary with its own interface, no unified experience
- **captive-spot**: Working captive portal but standalone, no integration with deauth/scanning, no TUI
- **demonx**: Basic deauth loop, no portal integration, no handshake capture

WiFiRaid solves the **orchestration problem** — bringing scanning, attacks, and portal operations into a single interactive session with real-time feedback.

---

## Core Aims

### 1. Cross-Platform Support

- Works on any Linux system where a WiFi interface can be put into monitor mode
- No hard-coded paths or distro-specific assumptions
- Auto-detects available tools and adapts
- Tested on: Ubuntu/Debian, Arch, Kali, Raspberry Pi OS

### 2. Interactive TUI (Not CLI)

- Real-time updating interface — no polling, no screen refreshes
- Multiple panels: interface list, scan results, attack status, log stream
- Keyboard-driven navigation — no mouse dependency
- Color-coded status indicators
- Live packet/attempt counters
- The interface should be useful, not just pretty

### 3. Modular Attack System

Each attack is an independent module that plugs into the TUI:

| Attack | Description | Status |
|--------|-------------|--------|
| **Deauth** | Targeted deauthentication of clients/APs | Planned |
| **Evil Twin** | Clone target AP, present captive portal | Planned |
| **Handshake Capture** | Passive WPA handshake monitoring | Planned |
| **Captive Portal** | Open AP with web-based credential harvesting | Planned |
| **KARMA** | Respond to all probe requests (via roguehostapd) | Planned |
| **PMKID** | Clientless WPA attack | Planned |

Attacks can be combined:
- Deauth → forces clients to reconnect → handshake capture
- Deauth → forces clients to reconnect → evil twin + portal
- Scan → select target → auto-configure attack pipeline

### 4. Real-Time Feedback

The TUI shows what's happening RIGHT NOW:

- Networks discovered count (incrementing live)
- Clients connected to each AP
- Handshake capture progress
- Deauth packets sent counter
- Portal authentication attempts (live log)
- Channel being scanned
- Interface status (monitor/managed)

### 5. Session Logging & Tracking

- Every session is logged with timestamps
- Captured credentials stored with client metadata
- Device fingerprinting (user-agent, device type)
- Session replay capability — review what happened
- Export to JSON for external tools

### 6. Template System for Portals

- Pluggable phishing page templates
- Template = directory with HTML/CSS/JS + metadata
- Built-in templates: generic login, router firmware, social media clones
- Custom templates easy to add — just drop a folder
- Template selection via TUI

### 7. Single Binary Deployment

- `cargo build --release` → one executable
- No Python runtime needed on target
- No pip install, no virtualenv
- Copy to USB, plug into target machine, run
- Templates bundled into binary or shipped alongside

---

## Technical Requirements

### Language: Rust

- Core framework in Rust
- Async runtime: tokio
- TUI: ratatui + crossterm
- Raw packets: pnet (for 802.11 frame injection)
- HTTP server: axum (for captive portal)
- Serialization: serde + serde_json

### External Tool Integration

WiFiRaid orchestrates — it does not replace:

- `iw` — interface management
- `airmon-ng` — monitor mode toggle (fallback if nl80211 socket unavailable)
- `hostapd` — access point daemon (for evil twin, captive portal)
- `dnsmasq` — DHCP/DNS server (for captive portal)
- `iptables` — traffic redirection (for captive portal)

These are called as subprocesses when native Rust implementations aren't available. Over time, critical paths get native Rust implementations (e.g., nl80211 sockets for monitor mode).

### Raw 802.11 Operations (Native Rust)

Where Rust provides real value over subprocess calls:

- **Deauth frame injection** — raw socket, no aircrack dependency
- **Probe request sniffing** — channel hopping + passive capture
- **Handshake capture** — monitor mode + packet filtering
- **Channel hopping** — kernel-level, no sleep loops

### TUI Layout

```
┌──────────────────────────────────────────────────────────────┐
│ WiFiRaid v0.1                            [Channel: 6] [MON] │
├──────────────┬───────────────────────────────────────────────┤
│              │                                               │
│ INTERFACES   │  Scan Results                                 │
│ ──────────── │  ┌────┬──────────────┬───────────┬────┬────┐ │
│ > wlan0 [MON]│  │ #  │ ESSID       │ BSSID     │ CH │ PWR│ │
│   wlan1 [MAN]│  ├────┼──────────────┼───────────┼────┼────┤ │
│              │  │ 1  │ HomeNetwork │ aa:bb:cc   │  6 │ -42│ │
│ MODE         │  │ 2  │ Office_5G   │ dd:ee:ff   │ 36 │ -58│ │
│ ──────────── │  │ 3  │ Free_WiFi   │ 11:22:33   │ 11 │ -71│ │
│ ● Scanning   │  └────┴──────────────┴───────────┴────┴────┘ │
│   Attacking  │                                               │
│   Portal     │  Active Attacks                               │
│              │  ─────────────────────────────────────         │
│ TARGETS      │  [DEAUTH] HomeNetwork → 3 clients (-42dB)     │
│ ──────────── │    Sent: 1,247  |  Elapsed: 02:34             │
│ ☑ HomeNetwork│                                               │
│ ☑ Office_5G  │  Log                                          │
│ ☐ Free_WiFi  │  ─────────────────────────────────────         │
│              │  [12:04:31] Captured handshake from aa:bb:cc   │
│              │  [12:04:33] Deauth sent to 11:22:33:44:55      │
│              │  [12:04:35] Client 192.168.50.12 connected     │
│              │  [12:04:36] Portal auth attempt: "password123" │
│              │                                               │
├──────────────┴───────────────────────────────────────────────┤
│ [S]can  [A]ttack  [P]ortal  [L]og  [Q]uit    Targets: 2/3  │
└──────────────────────────────────────────────────────────────┘
```

### Keybindings

| Key | Action |
|-----|--------|
| `Tab` | Switch between panels |
| `↑/↓` | Navigate list |
| `Space` | Select/deselect target |
| `S` | Start/stop scanning |
| `A` | Open attack menu for selected target |
| `P` | Start captive portal on target |
| `L` | Toggle log panel |
| `Q` | Quit (with cleanup prompt) |
| `Esc` | Back / cancel |
| `?` | Help overlay |

---

## Reference Projects & What We Take From Each

| Project | What We Use | What We Don't Use |
|---------|-------------|-------------------|
| **captive-spot** | Portal concept, auth flow, session logging, template system | Flask server (replaced with axum), Python orchestration |
| **demonx** | Deauth logic, scan/attack flow, target selection UX | Python code, subprocess-heavy approach |
| **wifiphisher** | Attack mode ideas, template engine concept, KARMA attack | Python codebase, complex extension system |
| **roguehostapd** | KARMA attack logic, hostapd config approach | C bindings, Python ctypes wrapper |
| **WiPy** | nl80211 socket communication concept | Python implementation |
| **extra-phishing-pages** | HTML/CSS templates for portal pages | None — direct reuse |

---

## What We Are NOT Building

- We are NOT rewriting aircrack-ng, hostapd, or dnsmasq
- We are NOT building a password cracker (use hashcat/john externally)
- We are NOT making a "movie hacker" toy — the TUI must be functional first
- We are NOT supporting Windows or macOS (monitor mode is Linux-only for now)
- We are NOT building a GUI — TUI only, terminal-native

---

## Milestones

### Milestone 1: Foundation
- [ ] Rust project setup with cargo
- [ ] TUI skeleton with ratatui (panels, status bar, key handling)
- [ ] WiFi interface detection (iw-based)
- [ ] Monitor mode toggle (airmon-ng fallback)
- [ ] Basic channel hopping scanner

### Milestone 2: Scanning
- [ ] Parse airodump-ng output OR raw probe responses
- [ ] Display networks in TUI table (live updating)
- [ ] Client discovery per AP
- [ ] Target selection (checkboxes in TUI)
- [ ] Sort by signal strength, channel, encryption

### Milestone 3: Deauth Attack
- [ ] Raw 802.11 deauth frame injection (pnet)
- [ ] Targeted deauth (specific client or broadcast)
- [ ] Live packet counter in TUI
- [ ] Channel-accurate injection

### Milestone 4: Captive Portal
- [ ] Hostapd orchestration (start/stop/config)
- [ ] Dnsmasq orchestration (DHCP + DNS hijack)
- [ ] iptables rule management
- [ ] Axum HTTP server for portal
- [ ] Template rendering (Jinja-like or tera)
- [ ] Credential capture + logging
- [ ] Auto-shutdown on success

### Milestone 5: Evil Twin
- [ ] Clone target AP (copy SSID, channel, BSSID)
- [ ] Deauth original AP while twin is up
- [ ] Serve captive portal on twin
- [ ] Combined deauth + portal attack mode

### Milestone 6: Handshake Capture
- [ ] Passive WPA handshake monitoring
- [ ] EAPOL frame detection and assembly
- [ ] Save capture file (for external cracking)
- [ ] Live handshake status in TUI

### Milestone 7: Polish
- [ ] Session replay / review mode
- [ ] JSON export of session data
- [ ] Configuration file support
- [ ] Error recovery (interface crashes, tool failures)
- [ ] Man page / --help documentation

---

## Success Criteria

1. **Launches on any Linux box** with a WiFi adapter — no Python, no pip, no venv
2. **TUI is responsive** — no lag, no flicker, smooth keyboard input
3. **Scanning shows real results** — networks appear as they're discovered
4. **Deauth actually works** — clients disconnect when targeted
5. **Portal captures credentials** — logged to file with metadata
6. **All attacks stop cleanly** — interfaces restored, iptables flushed, processes killed
7. **Single binary** — `scp wifiraid user@pi:/tmp/ && ssh user@pi './wifiraid'`

---

## Open Questions

- [ ] Should we bundle templates in the binary or ship them as files alongside?
- [ ] Do we need a config file (.toml) or is CLI flags + TUI enough?
- [ ] How much of the airodump output parsing do we do vs. raw 802.11?
- [ ] Should attacks run as background tokio tasks or in a dedicated thread?
- [ ] Do we support multiple simultaneous attacks on different targets?
