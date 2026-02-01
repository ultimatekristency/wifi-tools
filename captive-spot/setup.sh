#!/bin/bash

echo "=================================="
echo "Captive Portal Setup Script"
echo "=================================="
echo ""

# Check if running as root
if [ "$EUID" -eq 0 ]; then 
   echo "⚠️  Please don't run setup as root"
   echo "Run: ./setup.sh"
   echo "The main script will ask for sudo when needed"
   exit 1
fi

# Check if on Linux
if [[ "$OSTYPE" != "linux-gnu"* ]]; then
    echo "❌ This script only works on Linux"
    exit 1
fi

echo "1️⃣  Checking system dependencies..."

# Check for required packages
MISSING_PACKAGES=()

if ! command -v hostapd &> /dev/null; then
    MISSING_PACKAGES+=("hostapd")
fi

if ! command -v dnsmasq &> /dev/null; then
    MISSING_PACKAGES+=("dnsmasq")
fi

if ! command -v iptables &> /dev/null; then
    MISSING_PACKAGES+=("iptables")
fi

if ! command -v python3 &> /dev/null; then
    MISSING_PACKAGES+=("python3")
fi

if ! command -v pip3 &> /dev/null; then
    MISSING_PACKAGES+=("python3-pip")
fi

if [ ${#MISSING_PACKAGES[@]} -gt 0 ]; then
    echo "❌ Missing packages: ${MISSING_PACKAGES[*]}"
    echo ""
    echo "Install with:"
    echo "sudo apt-get update"
    echo "sudo apt-get install -y ${MISSING_PACKAGES[*]}"
    exit 1
else
    echo "✅ All system dependencies installed"
fi

echo ""
echo "2️⃣  Installing Python dependencies..."

if pip3 install -q -r requirements.txt; then
    echo "✅ Python dependencies installed"
else
    echo "❌ Failed to install Python dependencies"
    exit 1
fi

echo ""
echo "3️⃣  Making scripts executable..."

chmod +x main.py
chmod +x setup.sh

echo "✅ Scripts are now executable"

echo ""
echo "4️⃣  Checking wireless interface..."

# Check for wireless interfaces
WIRELESS_INTERFACES=$(iw dev | grep Interface | awk '{print $2}')

if [ -z "$WIRELESS_INTERFACES" ]; then
    echo "❌ No wireless interfaces found"
    exit 1
else
    echo "✅ Found wireless interface(s):"
    echo "$WIRELESS_INTERFACES" | while read -r iface; do
        echo "   - $iface"
    done
    
    # Check if wlan0 exists (default in main.py)
    if echo "$WIRELESS_INTERFACES" | grep -q "wlan0"; then
        echo "✅ Default interface 'wlan0' found"
    else
        FIRST_IFACE=$(echo "$WIRELESS_INTERFACES" | head -n 1)
        echo "⚠️  Interface 'wlan0' not found"
        echo "   Your interface is: $FIRST_IFACE"
        echo "   You may need to edit main.py and change:"
        echo "   INTERFACE = \"wlan0\"  →  INTERFACE = \"$FIRST_IFACE\""
    fi
fi

echo ""
echo "=================================="
echo "✅ Setup Complete!"
echo "=================================="
echo ""
echo "To start the captive portal:"
echo "  sudo ./main.py"
echo ""
echo "Or:"
echo "  sudo python3 main.py"
echo ""
echo "Default password: SecurePass123"
echo "Change it in main.py before use!"
echo ""