# Evil Twin with Handshake-Verified Portal

## Problem

Two existing tools (demonx, captive-spot) solve separate halves of the evil twin attack, but running them together requires two terminals, manual interface selection, and manual coordination:

- **demonx** (monitor iface): deauths the real AP → clients get kicked
- **captive-spot** (AP iface): brings up a rogue AP with the same SSID + captive portal → kicked clients reconnect to the fake

More importantly, captive-spot validates portal input against a **hardcoded password** (`CORRECT_PASSWORD = "SecurePass123"`), which requires knowing the target's password in advance — pointless for a real attack.

## The Core Idea

Capture a real WPA handshake from the target first, then validate every portal input **against the handshake** — like cracking, but a single check, no bruteforce. The portal no longer needs to know the password in advance; it just recognizes the right one when a victim types it.

## What happens when a victim types a password (the two modes)

There are two ways the portal can react to the password a victim submits. **The user picks which mode at runtime:**

| Mode | What it does | When to use it |
|---|---|---|
| **Verify against handshake** | A full WPA2 handshake must be captured FIRST. Each typed password is tested against the captured handshake. Only the real password passes. | Real attack — you want proof the password is correct |
| **Accept everything** | Every submitted password is logged and treated as valid (success page shown, session ends). No verification at all. | Testing, or you don't care if passwords are real — just harvest what people type |

The old captive-spot behavior (hardcoded password) is a third variant: compare against a known string. Keep it as a fallback option.

- If **verify mode** is chosen → the tool waits for the handshake before accepting any correct answer.
- If **accept mode** is chosen → no handshake needed; portal goes up immediately.

## How "check a password against a .cap" works

The 4-way WPA2 handshake contains enough data to test any candidate password:

```
candidate_password + SSID ──PBKDF2-SHA1(4096)──► PMK
PMK + (AP_MAC, Client_MAC, ANonce, SNonce) ──PRF──► PTK
PTK split → KCK (for MIC)
compute MIC over the captured EAPOL frame body
MIC matches the one in the capture? → password is CORRECT
```

One password = milliseconds. No dictionary, no bruteforce — exact single check.

## Implementation detail: how the check runs (not a user choice)

The *user-facing* choice above is just **verify vs accept**. Under the hood, the verify check itself can be done two ways — this is an implementation decision, not something the user picks at runtime:

| | Option A: shell out to aircrack-ng | Option B: native Rust verifier |
|---|---|---|
| How | `aircrack-ng -w /tmp/one_pw.txt cap.cap` | parse .cap, compute PMK→PTK→MIC in Rust |
| Deps | needs aircrack-ng installed | `pbkdf2`, `hmac`, `sha1` crates — self-contained |
| Speed | ~seconds (process spawn) | ~milliseconds (in-process) |
| Fits wifiraid? | "works today" | the Rust-elegant path |

**Recommendation: Option B** — pure computation, no I/O, removes a dependency, fast enough to check every portal attempt instantly. aircrack-ng is the pragmatic fallback.

## The Full Pipeline

```
MODE CHOSEN AT START: Verify-against-handshake  OR  Accept-everything
        │
        ▼
PHASE 1 ── HANDSHAKE CAPTURE (monitor iface)   ← verify mode only, MUST complete first
   • deauth broadcast → force real clients to reconnect
   • airodump passive capture until full 4-way handshake (EAPOL frames)
   • save .cap + extract (SSID, AP_MAC, Client_MAC, ANonce, SNonce, MIC)
   • [STATUS in TUI: "Handshake captured ✓"]  → only then does the portal start
   • (accept-everything mode: skips this phase entirely)
        │
        ▼
PHASE 2 ── EVIL TWIN + PORTAL (AP iface)
   • bring up twin with SAME SSID (auto-channel to match)
   • deauth continues on monitor iface → clients migrate to twin
   • victim connects → portal → types password
   • verify mode:   password tested against .cap → ✓ correct / ✗ wrong, retry
   • accept mode:   any password → success
   • ✓ CORRECT → success path (shutdown, log credential)
        │
        ▼
CLEANUP ── deauth stops, hostapd/dnsmasq/iptables torn down,
           both interfaces restored, single coordinated teardown
```

**Handshake timing (your decision, locked in):** in **verify mode**, the handshake must be **fully captured before the portal starts**. No parallel portal, no holding verifications. The portal only comes up once the handshake is secured.

**No artificial timeouts on the handshake.** The capture tool (e.g. airodump-ng) already has its own lifecycle/timeout. We **wait for its success or failure and act on that result** — never wrap it in our own timeout, or we risk cutting it off mid-capture. Decisions after that are made on the tool's actual result, not on our clock.

**Timeouts ARE fine on clients** — e.g. waiting for a client to appear on a target, or for a client to join the twin. Those are things we control and can time.

## Hardware / Interfaces

- **External adapter** → deauth + scan (monitor mode)
- **Internal adapter** → AP (hostapd) — the internal is only good for AP
- The tool asks which interface to use for **disconnect** and which for **AP** (defaults auto-filled from capability detection)
- **Virtual interfaces** (`iw dev wlan0 interface add wlan0mon type monitor`) — possible on drivers that support it (ath9k/ath10k, mt76, iwlwifi; many USB dongles don't). Nice-to-have for single-adapter machines, not the primary path.

## Runtime Options (user-selectable)

- **Portal mode**: verify-against-handshake (default for WPA2) vs accept-everything vs hardcoded password
- Deauth: broadcast (default) vs targeted client list
- Channel: auto-follow the target vs fixed
- On success: shutdown (default) vs keep harvesting

## Target Selection Must Show Client Count

Like wifite, the scan results must display **how many clients are associated with each target**:

```
  NUM  ESSID                   BSSID             CH  ENCR   PWR  CLIENTS
  ---  ----------------------  ----------------  ---  ----  ----  -------
   1   kristency's iphone      A2:DB:22:AF:08:A0   6  WPA2   -42    3
   2   Free_WiFi               11:22:33:44:55:66  11  WPA2   -71    0
   3   HomeNetwork             aa:bb:cc:dd:ee:ff   1  OPN    -58    0
```

This drives decisions up front:

- **A target with 0 clients** → warn: no one to kick, handshake may never capture (deauth needs a client to force reconnection). Flag it so the user doesn't waste time.
- **A target with clients** → good evil twin candidate: kick them, they migrate to the twin.
- The client count refreshes live during scan, so a target that "wakes up" becomes attackable mid-session.

## Limitation

Handshake verification only works for **WPA2 (EAPOL 4-way)**. **WPA3 (SAE)** handshakes can't be verified this way — a WPA3 target would need accept-everything or hardcoded-password mode. iPhone hotspots are WPA2, so the main target is covered.

## Open Questions

- [x] Handshake timing: fully capture handshake FIRST, portal starts only after (locked in)
- [x] No artificial timeout on handshake — wait for the tool's own success/failure (locked in)
- [x] Target selection shows live client count (locked in)
- [ ] Native Rust verifier vs aircrack-ng wrapper? (implementation detail, recommend Rust)
