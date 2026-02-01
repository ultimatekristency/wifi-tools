# Captive Portal Implementation Plan

## Overview
A Python-based captive portal system that creates an open WiFi network, captures clients, validates them through a web form, and shuts down upon successful authentication.

## System Architecture

### Components Stack
1. **hostapd** - WiFi Access Point daemon
2. **dnsmasq** - DHCP + DNS server
3. **iptables** - Traffic routing and redirection
4. **Flask** - Web server for captive portal
5. **Python 3** - Main orchestration and logic

---

## Detailed Implementation Flow

### Phase 1: System Initialization

#### 1.1 Pre-flight Checks
- Verify script is running as root/sudo
- Check if required packages are installed:
  - `hostapd`
  - `dnsmasq`
  - `iptables`
  - Python packages: `flask`, `subprocess`, `signal`
- Verify wireless interface exists and supports AP mode
- Check if any conflicting services are running (NetworkManager, wpa_supplicant)

#### 1.2 Configuration File Generation
Create temporary configuration files for:

**hostapd.conf**
```
interface=wlan0
driver=nl80211
ssid=YourPortalName
hw_mode=g
channel=6
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
```

**dnsmasq.conf**
```
interface=wlan0
dhcp-range=192.168.50.10,192.168.50.100,12h
dhcp-option=3,192.168.50.1
dhcp-option=6,192.168.50.1
address=/#/192.168.50.1
```

#### 1.3 Network Interface Setup
```bash
# Bring down interface
ip link set wlan0 down

# Set interface IP
ip addr flush dev wlan0
ip addr add 192.168.50.1/24 dev wlan0

# Bring up interface
ip link set wlan0 up
```

---

### Phase 2: Service Startup

#### 2.1 Start hostapd
```bash
hostapd /tmp/hostapd.conf -B
```
- Runs in background mode
- Creates the open WiFi network
- Clients can now connect

#### 2.2 Start dnsmasq
```bash
dnsmasq -C /tmp/dnsmasq.conf --no-daemon &
```
- Provides DHCP (assigns IPs to clients)
- Hijacks all DNS queries to point to 192.168.50.1
- Forces all domain lookups to resolve to portal server

#### 2.3 Configure iptables Rules

**Accept traffic to/from the AP interface**
```bash
iptables -I INPUT -i wlan0 -j ACCEPT
iptables -I OUTPUT -o wlan0 -j ACCEPT
```

**Redirect HTTP to Flask web server (port 5000)**
```bash
iptables -t nat -A PREROUTING -i wlan0 -p tcp --dport 80 -j REDIRECT --to-port 5000
iptables -t nat -A PREROUTING -i wlan0 -p tcp --dport 443 -j REDIRECT --to-port 5000
```

**Block all internet access initially**
```bash
iptables -I FORWARD -i wlan0 -j DROP
```

**Enable IP forwarding (for future use if needed)**
```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
```

---

### Phase 3: Captive Portal Web Interface

#### 3.1 Flask Application Structure
```
captive_portal/
├── main.py (orchestrator)
├── portal_server.py (Flask app)
├── auth.py (Authentication logic)
├── templates/
│   ├── index.html (login form)
│   └── error.html (wrong password)
└── static/
    └── style.css
```

#### 3.2 Web Server Behavior
- **Route: /** (GET)
  - Serve login page with form
  - Include SSID name and basic instructions
  
- **Route: /authenticate** (POST)
  - Receive form data (e.g., password, username)
  - Validate credentials against predefined values
  - Return success or failure

- **Route: /generate_204** (GET)
  - Android captive portal detection endpoint
  - Return HTTP 204 or redirect to login page

- **Route: /hotspot-detect.html** (GET)
  - iOS captive portal detection
  - Redirect to login page

#### 3.3 Portal Logic Flow (AJAX)
```python
@app.route('/authenticate', methods=['POST'])
def authenticate():
    password = request.form.get('password')
    
    # Validation logic uses auth.py
    if validate_password(password):
        # Trigger shutdown sequence
        shutdown_callback() 
        return {"success": True}, 200
    else:
        return {"success": False, "message": "Incorrect password"}, 401
```
- **Success**: Client-side JS redirects to `/success`
- **Failure**: Client-side JS shows error message in-place without reloading

---

### Phase 4: Authentication & Validation

#### 4.1 Validation Logic
```python
def validate_password(password):
    # Simple validation - compare with hardcoded value
    CORRECT_PASSWORD = "SecurePass123"
    return password == CORRECT_PASSWORD
    
    # OR more complex validation:
    # - Check against database
    # - Verify token
    # - Call external API
    # - Time-based codes
```

#### 4.2 Success Path
When validation returns `True`:
1. Log the successful authentication
2. Set a global flag to trigger shutdown
3. Display success message to user
4. Initiate cleanup sequence

#### 4.3 Failure Path
When validation returns `False`:
1. Log the failed attempt
2. Render error page with message
3. Allow user to retry
4. Optional: Rate limiting after N failed attempts

---

### Phase 5: Shutdown & Cleanup

#### 5.1 Shutdown Trigger
- Called when authentication succeeds
- Can also be triggered by:
  - SIGINT (Ctrl+C)
  - SIGTERM
  - Timeout (optional)

#### 5.2 Cleanup Sequence
Execute in reverse order of setup:

**1. Stop Flask Server**
```python
# Gracefully shutdown Flask
os.kill(flask_pid, signal.SIGTERM)
```

**2. Flush iptables Rules**
```bash
# Remove specific rules we added
iptables -t nat -D PREROUTING -i wlan0 -p tcp --dport 80 -j REDIRECT --to-port 5000
iptables -t nat -D PREROUTING -i wlan0 -p tcp --dport 443 -j REDIRECT --to-port 5000
iptables -D FORWARD -i wlan0 -j DROP
iptables -D INPUT -i wlan0 -j ACCEPT
iptables -D OUTPUT -o wlan0 -j ACCEPT

# OR flush entire nat table (more aggressive)
iptables -t nat -F
iptables -F
```

**3. Stop dnsmasq**
```bash
killall dnsmasq
```

**4. Stop hostapd**
```bash
killall hostapd
```

**5. Reset Network Interface**
```bash
ip addr flush dev wlan0
ip link set wlan0 down
```

**6. Disable IP Forwarding**
```bash
echo 0 > /proc/sys/net/ipv4/ip_forward
```

**7. Remove Temporary Files**
```bash
rm /tmp/hostapd.conf
rm /tmp/dnsmasq.conf
```

**8. Optional: Restart NetworkManager**
```bash
systemctl start NetworkManager
```

---

## Error Handling Strategy

### Critical Error Points
1. **Interface not found** → Exit with error message
2. **hostapd fails to start** → Clean up and exit
3. **dnsmasq fails** → Stop hostapd, clean up, exit
4. **iptables command fails** → Log warning, continue
5. **Flask server crash** → Trigger full cleanup

### Exception Handling Pattern
```python
try:
    # Start service
    start_hostapd()
except Exception as e:
    logger.error(f"Failed to start hostapd: {e}")
    cleanup()
    sys.exit(1)
```

### Signal Handlers
```python
import signal

def signal_handler(sig, frame):
    print("\n[!] Interrupt received, cleaning up...")
    cleanup()
    sys.exit(0)

signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)
```

---

## Security Considerations

### 1. Input Validation
- Sanitize all form inputs
- Prevent SQL injection (if using database)
- Rate limit authentication attempts
- CSRF protection on forms

### 2. Network Security
- This creates an OPEN network (no encryption)
- Anyone can connect and see traffic
- Consider adding WPA2 if needed
- All traffic is visible to other clients

### 3. Credential Storage
- Never hardcode passwords in production
- Use environment variables or config files
- Hash passwords if storing multiple users
- Consider using secrets management

### 4. Logging
- Log all authentication attempts
- Log client MAC addresses (optional)
- Don't log sensitive data (passwords)
- Rotate logs to prevent disk fill

---

## Testing Strategy

### Unit Tests
- Test password validation logic
- Test form parsing
- Test cleanup functions

### Integration Tests
1. **AP Creation Test**
   - Verify interface comes up
   - Verify SSID is broadcast
   - Verify clients can connect

2. **DNS Hijacking Test**
   - Connect a client
   - Try to resolve google.com
   - Verify it resolves to 192.168.50.1

3. **HTTP Redirect Test**
   - Connect a client
   - Navigate to http://example.com
   - Verify redirect to portal page

4. **Authentication Test**
   - Submit correct password → verify shutdown
   - Submit wrong password → verify error message

5. **Cleanup Test**
   - Trigger shutdown
   - Verify all services stopped
   - Verify interface reset
   - Verify iptables cleared

### Manual Testing
- Test on Android device
- Test on iOS device
- Test on Windows laptop
- Test on Linux laptop
- Verify captive portal popup appears

---

## File Structure

```
captive-portal/
├── main.py                    # Main orchestrator
├── portal_server.py           # Flask web application
├── auth.py                    # Authentication logic
├── config.py                  # Configuration variables
├── requirements.txt           # Python dependencies
├── templates/
│   ├── index.html            # Login page
│   ├── error.html            # Error page
│   └── success.html          # Success page
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
├── logs/
│   └── portal.log
└── README.md
```

---

## Configuration Variables

```python
# config.py
INTERFACE = "wlan0"
SSID = "CaptivePortal"
IP_ADDRESS = "192.168.50.1"
DHCP_RANGE_START = "192.168.50.10"
DHCP_RANGE_END = "192.168.50.100"
FLASK_PORT = 5000
CORRECT_PASSWORD = "YourPasswordHere"
LOG_FILE = "/var/log/captive_portal.log"
```

---

## Dependencies

### System Packages
```bash
sudo apt-get update
sudo apt-get install -y \
    hostapd \
    dnsmasq \
    iptables \
    python3 \
    python3-pip
```

### Python Packages
```
Flask==3.0.0
```

---

## Usage

### Installation
```bash
# Clone or create project directory
mkdir captive-portal && cd captive-portal

# Install system dependencies
sudo apt-get install hostapd dnsmasq iptables

# Install Python dependencies
pip3 install -r requirements.txt
```

### Running
```bash
# Must run as root
sudo python3 main.py
```

### Stopping
- Correct password submitted → Auto shutdown
- Manual interrupt → `Ctrl+C`
- Kill process → `sudo killall python3` (cleanup may not run)

---

## Known Limitations

1. **HTTPS Traffic** - Modern devices use HTTPS everywhere, portal relies on captive portal detection
2. **Open Network** - No encryption, traffic visible to all clients
3. **Single Password** - Only one correct password, all clients use same credential
4. **No Persistence** - State lost on restart
5. **Linux Only** - Designed for Linux, won't work on Windows/Mac
6. **Single Interface** - Assumes one WiFi interface in AP mode

---

## Future Enhancements

1. **Multi-user Support** - Database of users with unique credentials
2. **Time-based Access** - Sessions expire after X minutes
3. **MAC Whitelisting** - Auto-approve known devices
4. **Analytics** - Track connection attempts, success rates
5. **Remote API** - Validate against external authentication service
6. **WebSocket Updates** - Real-time status updates to users
7. **Email/SMS Verification** - Send codes to users
8. **Terms & Conditions** - Require acceptance before access

---

## Troubleshooting

### WiFi AP not appearing
- Check if interface supports AP mode: `iw list`
- Verify hostapd is running: `ps aux | grep hostapd`
- Check hostapd logs: `journalctl -u hostapd`

### Clients can't get IP
- Verify dnsmasq is running: `ps aux | grep dnsmasq`
- Check DHCP range doesn't conflict with existing network
- Ensure interface has correct IP: `ip addr show wlan0`

### Portal page not loading
- Check Flask is listening: `netstat -tlnp | grep 5000`
- Verify iptables redirect: `iptables -t nat -L -n -v`
- Check DNS is hijacking: `dig @192.168.50.1 google.com`

### Cleanup not working
- Manually run cleanup commands
- Check for zombie processes: `ps aux | grep -E 'hostapd|dnsmasq'`
- Reset interface: `sudo ip link set wlan0 down && sudo ip addr flush dev wlan0`

---

## References

- [hostapd documentation](https://w1.fi/hostapd/)
- [dnsmasq documentation](http://www.thekelleys.org.uk/dnsmasq/doc.html)
- [iptables tutorial](https://www.netfilter.org/documentation/HOWTO/packet-filtering-HOWTO.html)
- [Flask documentation](https://flask.palletsprojects.com/)
- [Linux wireless documentation](https://wireless.wiki.kernel.org/)
