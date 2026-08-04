# WiFiRaid

A TUI-based WiFi security testing framework built in Rust.

Interactive, real-time interface for scanning, deauthentication, evil twin attacks, captive portals, and handshake capture.

## Why?

Existing tools are either CLI-only with no live feedback, or Python-based TUIs that are sluggish. WiFiRaid solves the orchestration problem — one interactive session, real-time updates, modular attacks.

## Requirements

- Linux with a WiFi adapter that supports monitor mode
- `iw`, `hostapd`, `dnsmasq`, `iptables` installed
- Root privileges

## Build

```bash
cargo build --release
sudo ./target/release/wifiraid
```

## Docs

- [GOALS.md](docs/GOALS.md) — Full aims, architecture, and milestones
