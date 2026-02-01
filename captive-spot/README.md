# Captive Portal - Setup & Usage Guide

A Python-based captive portal system that creates an open WiFi network, authenticates clients via a web interface, and shuts down automatically upon successful authentication.

## Prerequisites

### System Requirements
- Linux operating system (tested on Ubuntu/Debian)
- Root/sudo access
- Wireless network interface that supports AP mode
- Python 3.7 or higher

### Check if your wireless interface supports AP mode:
```bash
iw list | grep -A 10 "Supported interface modes" | grep "AP"
```

## Installation

### 1. Install System Dependencies
```bash
sudo apt-get update
sudo apt-get install -y hostapd dnsmasq iptables python3 python3-pip
```

### 2. Install Python Dependencies
```bash
pip3 install -r requirements.txt
```

### 3. Project Structure
Create the following directory structure:
```
captive-portal/
├── main.py
├── portal_server.py
├── auth.py
├── requirements.txt
├── templates/
│   ├── index.html
│   ├── error.html
│   └── success.html
└── README.md
```

### 4. Configuration

Edit `main.py` to customize your settings:

```python
INTERFACE = "wlan0"           # Your wireless interface
SSID = "CaptivePortal"        # WiFi network name
IP_ADDRESS = "192.168.50.1"   # Portal IP address
CORRECT_PASSWORD = "SecurePass123"  # Authentication password
```

## Usage

### Starting the Portal

Run as root:
```bash
sudo python3 main.py
```

You should see output like:
```
2025-01-22 10:30:00 - INFO - ✓ Running as root
2025-01-22 10:30:01 - INFO - ✓ All dependencies installed
2025-01-22 10:30:02 - INFO - ✓ Interface wlan0 exists
2025-01-22 10:30:03 - INFO - ✓ hostapd started (PID: 12345)
2025-01-22 10:30:04 - INFO - ✓ dnsmasq started (PID: 12346)
2025-01-22 10:30:05 - INFO - ✓ iptables rules configured
2025-01-22 10:30:06 - INFO - ✓ Flask server started on port 5000
2025-01-22 10:30:07 - INFO - === Captive Portal Running ===
2025-01-22 10:30:07 - INFO - SSID: CaptivePortal
2025-01-22 10:30:07 - INFO - Portal: http://192.168.50.1
2025-01-22 10:30:07 - INFO - Waiting for authentication...
```

### Connecting as a Client

1. **Connect to WiFi**: Look for the WiFi network (default: "CaptivePortal")
2. **Portal Opens Automatically**: Most devices will automatically open the captive portal page
3. **Manual Access**: If not, open a browser and go to any HTTP website (e.g., http://example.com)
4. **Enter Password**: Submit the correct password (default: "SecurePass123")
5. **Success**: Portal will shut down automatically on correct password

### Stopping the Portal

The portal stops automatically when:
- Correct password is entered (automatic shutdown)
- Manual interrupt: Press `Ctrl+C`
- Process killed: `sudo killall python3`

All resources are cleaned up automatically.

## How It Works

### 1. Network Setup
- Creates a WiFi access point on your wireless interface
- Assigns IP addresses via DHCP (192.168.50.10-100)
- Sets portal server IP as 192.168.50.1

### 2. DNS Hijacking
- All DNS queries resolve to portal IP (192.168.50.1)
- Forces clients to see the portal regardless of what site they visit

### 3. HTTP Redirection
- All HTTP traffic (port 80/443) redirected to Flask server
- Client sees portal page for any web request

### 4. Authentication Flow
```
Client connects to WiFi
    ↓
Gets IP from DHCP
    ↓
Tries to browse web
    ↓
DNS redirects to portal
    ↓
HTTP redirects to login page
    ↓
User enters password
    ↓
Backend validates
    ↓
If correct: Shutdown portal
If wrong: Show error message
```

### 5. Cleanup
When shutting down, the system:
- Stops hostapd (WiFi AP)
- Stops dnsmasq (DHCP/DNS)
- Removes iptables rules
- Resets network interface
- Restarts NetworkManager
- Removes temporary config files

## Troubleshooting

### Portal Not Starting

**Error: "This script must be run as root/sudo"**
```bash
# Solution: Run with sudo
sudo python3 main.py
```

**Error: "Interface wlan0 not found"**
```bash
# Solution: Check your interface name
ip link show

# Update INTERFACE in main.py to match your wireless interface name
```

**Error: "Missing dependencies"**
```bash
# Solution: Install missing packages
sudo apt-get install hostapd dnsmasq iptables
```

### WiFi Network Not Appearing

**Check if hostapd is running:**
```bash
ps aux | grep hostapd
```

**Check interface status:**
```bash
ip addr show wlan0
```

**Try stopping conflicting services:**
```bash
sudo systemctl stop NetworkManager
sudo systemctl stop wpa_supplicant
```

### Portal Page Not Loading

**Check if Flask is running:**
```bash
netstat -tlnp | grep 5000
```

**Check iptables rules:**
```bash
sudo iptables -t nat -L -n -v
```

**Test DNS resolution:**
```bash
# From client device
nslookup google.com
# Should resolve to 192.168.50.1
```

### Authentication Not Working

**Check logs:**
```bash
tail -f /var/log/captive_portal.log
```

**Verify password in main.py:**
```python
# In auth.py
CORRECT_PASSWORD = "SecurePass123"  # Make sure this matches what you're entering
```

### Cleanup Not Working

**Manually stop services:**
```bash
sudo killall hostapd
sudo killall dnsmasq
```

**Manually reset interface:**
```bash
sudo ip link set wlan0 down
sudo ip addr flush dev wlan0
```

**Manually clear iptables:**
```bash
sudo iptables -F
sudo iptables -t nat -F
```

**Restart NetworkManager:**
```bash
sudo systemctl start NetworkManager
```

## Security Considerations

⚠️ **Important Security Notes:**

1. **Open Network**: This creates an OPEN WiFi network with NO encryption
2. **Plain Text Traffic**: All client traffic is visible to other connected clients
3. **Password in Code**: Default password is hardcoded - change it before use
4. **No Rate Limiting**: Unlimited authentication attempts allowed
5. **No Logging**: Minimal logging of authentication attempts

### Recommended Improvements for Production:

- Add WPA2 encryption to hostapd configuration
- Store passwords securely (environment variables, secrets manager)
- Implement rate limiting on authentication attempts
- Add HTTPS support for the portal (requires SSL certificate)
- Log all connection and authentication attempts
- Add timeout mechanism (auto-shutdown after X minutes)
- Implement MAC address whitelisting
- Add CAPTCHA to prevent brute force attacks

## Customization

### Change WiFi Network Name
```python
# In main.py
SSID = "MyCustomPortal"
```

### Change Password
```python
# In main.py
CORRECT_PASSWORD = "MySecurePassword123"
```

### Change IP Range
```python
# In main.py
IP_ADDRESS = "10.0.0.1"
DHCP_RANGE_START = "10.0.0.10"
DHCP_RANGE_END = "10.0.0.100"
```

### Change Portal Design
Edit the HTML templates in `templates/`:
- `index.html` - Login page
- `error.html` - Error page
- `success.html` - Success page

### Add Custom Validation Logic
```python
# In portal_server.py
def validate_password(password):
    # Add your custom logic here
    # Examples:
    # - Check against database
    # - Verify with external API
    # - Time-based one-time passwords
    # - Token validation
    return password == CORRECT_PASSWORD
```

## Advanced Usage

### Running as a Systemd Service

Create `/etc/systemd/system/captive-portal.service`:
```ini
[Unit]
Description=Captive Portal Service
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/path/to/captive-portal
ExecStart=/usr/bin/python3 /path/to/captive-portal/main.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable captive-portal
sudo systemctl start captive-portal
```

### Running on Boot

Add to `/etc/rc.local`:
```bash
#!/bin/bash
cd /path/to/captive-portal
python3 main.py &
```

## Logs

Logs are written to:
- **File**: `/var/log/captive_portal.log`
- **Console**: Real-time output when running

View logs:
```bash
# Tail logs
tail -f /var/log/captive_portal.log

# View all logs
cat /var/log/captive_portal.log

# Search logs
grep "Authentication" /var/log/captive_portal.log
```

## Testing

### Test on Different Devices
- Android phone
- iPhone
- Windows laptop
- Mac laptop
- Linux laptop

### Test Scenarios
1. Connect and enter correct password → Portal should shutdown
2. Connect and enter wrong password → Should show error and allow retry
3. Connect and press Ctrl+C → Should cleanup properly
4. Connect multiple devices → All should see portal
5. Try HTTPS sites → Should still redirect to portal

## License

This project is provided as-is for educational and testing purposes.

## Support

For issues, questions, or contributions:
1. Check the troubleshooting section
2. Review the logs at `/var/log/captive_portal.log`
3. Verify all dependencies are installed correctly
4. Ensure your wireless interface supports AP mode

## Contributing

Feel free to improve this project:
- Add features
- Fix bugs
- Improve documentation
- Add tests
- Enhance security

---

**Remember**: This creates an open, unencrypted WiFi network. Use only in controlled environments for testing and development purposes
