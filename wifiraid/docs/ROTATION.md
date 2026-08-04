# Ghost AP Follow — BSSID Rotation Handling

## Problem

iPhone Personal Hotspots (and similar iOS devices) randomize their BSSID periodically. The SSID stays the same, but the MAC address rotates. Clients stay connected through the rotation — they barely notice it.

When a deauth tool targets the old BSSID:

```
aireplay-ng --deauth 0 -a A2:DB:22:AF:08:A0 wlan1
```

the attack silently dies. The command keeps running but the AP is gone (new MAC). The operator only discovers this by stopping, rescanning, and seeing the same SSID under a new BSSID.

## Key Insight

- **Target identity = SSID + channel** (permanent)
- **BSSID = mutable attribute** (changes over time)
- Track the AP by its stable identity, and treat the BSSID as something the tool watches, detects, and updates automatically.
- The locally-administered bit is the randomization fingerprint: `MAC[0] & 0x02 == 1` (e.g. `A2` = `1010 0010` → bit set = randomized MAC). Real hardware OUIs rarely set this.

## Algorithm: Self-Healing Attack Loop

```
loop {
    if bssid_alive(current_bssid) {          // quick targeted scan, ~2s
        send_deauth_burst(50 pkts)            // keep attacking
    } else {
        rotated = find_candidate(ssid, channel)   // full rescan
        if rotated.confidence >= threshold {
            update target.bssid
            NOTIFY (bip + popup: old → new)
            restart deauth immediately
        } else {
            retry; if timeout → pause + warn "target lost"
        }
    }
    sleep(recheck_interval)                    // default 120s
}
```

Instead of one long-running `aireplay-ng --deauth 0`, the attack runs in bursts with BSSID liveness checks between bursts. It self-heals across rotations — no need to stop and restart.

## Rotation Detection (Candidate Correlation)

When the old BSSID vanishes, every AP with the **same SSID** is scored:

| Signal | Points |
|--------|--------|
| Same channel | +0.30 |
| Signal within ~10dB of old | +0.25 |
| Locally-administered bit set (`MAC[0] & 0x02`) | +0.15 |
| Same privacy/cipher/auth (WPA2→WPA2) | +0.15 |
| Appeared within `watch_window` of old vanishing | +0.15 |
| **Auto-follow if ≥ 0.70** | |

- No candidate ≥ threshold within window → pause attack, show `[!] Target lost — press R to rescan`.
- All correlation events are logged (old MAC, new MAC, confidence score, timestamp).

## Configuration

```toml
[rotation]
enabled = true                # master switch
recheck_interval = 120         # pause attack, re-verify BSSID every 2 min
confirm_threshold = 0.70       # correlation score to auto-follow
watch_window = 60              # seconds to look for a new BSSID before warning
restart_immediately = true     # resume deauth as soon as rotation confirmed

[notification]
sound = "bip"                  # terminal bell / beep
popup = true                   # in-TUI popup: "Rotation: A2:..:A0 → E4:..:C1"
```

## Behavior Summary

- **Auto-follow**: rotation detected above threshold → silently follow the new BSSID, log it, bip, restart attack immediately. No blocking prompt.
- **Popup is notification-only** (non-blocking): `[ROTATION] A2:DB:22:AF:08:A0 → E4:FA:5C:..:.. (92% match)` with `[Follow]` / `[Hold]` actions if the operator wants manual control.
- **Clients stay connected through rotation** → deauth targets the AP (broadcast), not individual clients; no need to re-discover clients on rotation.
