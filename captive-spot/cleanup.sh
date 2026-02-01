#!/bin/bash

echo "=================================="
echo "Captive Portal Emergency Cleanup"
echo "=================================="
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
   echo "❌ Please run as root"
   echo "Run: sudo ./cleanup.sh"
   exit 1
fi

INTERFACE="${1:-wlan0}"

echo "Cleaning up interface: $INTERFACE"
echo ""

echo "1️⃣  Stopping processes..."
killall hostapd 2>/dev/null && echo "   ✅ Stopped hostapd" || echo "   ⚠️  hostapd not running"
killall dnsmasq 2>/dev/null && echo "   ✅ Stopped dnsmasq" || echo "   ⚠️  dnsmasq not running"
killall -9 python3 2>/dev/null && echo "   ✅ Stopped python3" || echo "   ⚠️  python3 not running"

echo ""
echo "2️⃣  Cleaning iptables rules..."

# Remove specific rules
iptables -D INPUT -i $INTERFACE -j ACCEPT 2>/dev/null
iptables -D OUTPUT -o $INTERFACE -j ACCEPT 2>/dev/null
iptables -t nat -D PREROUTING -i $INTERFACE -p tcp --dport 80 -j REDIRECT --to-port 5000 2>/dev/null
iptables -t nat -D PREROUTING -i $INTERFACE -p tcp --dport 443 -j REDIRECT --to-port 5000 2>/dev/null
iptables -D FORWARD -i $INTERFACE -j DROP 2>/dev/null

echo "   ✅ iptables rules removed"

echo ""
echo "3️⃣  Resetting network interface..."

ip link set $INTERFACE down 2>/dev/null
ip addr flush dev $INTERFACE 2>/dev/null

echo "   ✅ Interface $INTERFACE reset"

echo ""
echo "4️⃣  Disabling IP forwarding..."

echo 0 > /proc/sys/net/ipv4/ip_forward

echo "   ✅ IP forwarding disabled"

echo ""
echo "5️⃣  Removing temporary files..."

rm -f /tmp/captive_hostapd.conf 2>/dev/null && echo "   ✅ Removed hostapd config" || echo "   ⚠️  No hostapd config found"
rm -f /tmp/captive_dnsmasq.conf 2>/dev/null && echo "   ✅ Removed dnsmasq config" || echo "   ⚠️  No dnsmasq config found"

echo ""
echo "6️⃣  Restarting NetworkManager..."

if systemctl is-active --quiet NetworkManager; then
    systemctl restart NetworkManager
    echo "   ✅ NetworkManager restarted"
else
    systemctl start NetworkManager
    echo "   ✅ NetworkManager started"
fi

echo ""
echo "=================================="
echo "✅ Cleanup Complete!"
echo "=================================="
echo ""
echo "Your system should be back to normal."
echo ""