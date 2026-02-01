# Demon-X: Aircrack-ng Python Implementation

This module provides a Python wrapper for the `aircrack-ng` suite, allowing for automated Wi-Fi auditing and management.

## Features

- **Interface Management**: List interfaces and toggle monitor mode.
- **Network Scanning**: Discover Access Points (APs) and their details (BSSID, Channel, ESSID, Encryption).
- **Client Discovery**: Identify clients connected to a specific AP.
- **Deauthentication Attacks**: Send deauth packets to a specific client or the entire network.
- **Handshake Capture**: Automatically listen for and capture WPA handshakes for offline cracking.

## Files

- `wifi_controller.py`: The core logic that wraps `airodump-ng`, `aireplay-ng`, and `airmon-ng`.
- `app.py`: An interactive CLI for easy usage.

## Usage

Demon-X is now a fully automated Wi-Fi auditor inspired by **wifite**. It follows a simple, clean workflow:

1.  **Init**: Select your interface and auto-enable monitor mode.
2.  **Scan**: Discovery phase where it finds all nearby Access Points. Press `Ctrl+C` when you see your targets.
3.  **Select**: Choose which networks you want to audit.
4.  **Infinity**: The tool enters a loop, attacking each network one by one (Handshake capture + Deauth) and repeats the process indefinitely.

```bash
sudo python3 demonx/app.py
```

### Manual Controls

The core logic is still available in `wifi_controller.py` if you wish to build custom tools.

## Requirements

- `aircrack-ng` suite installed on the system.
- `iw` tool for interface listing.
- Python 3.
- Root privileges (sudo).

## Safety Warning

This tool is for educational and authorized security testing purposes only. Unauthorized access to Wi-Fi networks is illegal.