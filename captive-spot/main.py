#!/usr/bin/env python3
"""
Captive Portal Main Orchestrator
Simplified and Clean Console Output
"""

import os
import sys
import signal
import subprocess
import time
import logging
import argparse
import threading
import auth

# Configuration
LOG_FILE = "/var/log/captive_portal.log"
HOSTAPD_CONF = "/tmp/captive_hostapd.conf"
DNSMASQ_CONF = "/tmp/captive_dnsmasq.conf"

# Setup logging (File only, Console will use custom clean print)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE)
    ]
)
logger = logging.getLogger(__name__)

# Global flag for shutdown
shutdown_flag = threading.Event()

def clean_log(msg, type="info"):
    """Prints a clean message to the console"""
    prefix = {
        "info": "[*]",
        "success": "[+]",
        "error": "[-]",
        "warning": "[!]",
        "auth": "[AUTHENTICATION]"
    }
    symbol = prefix.get(type, "[*]")
    print(f"{symbol} {msg}")
    # Also log to file
    if type == "error":
        logger.error(msg)
    elif type == "warning":
        logger.warning(msg)
    else:
        logger.info(msg)

class CaptivePortal:
    def __init__(self, interface, ssid, password, template):
        self.interface = interface
        self.ssid = ssid
        self.password = password
        self.template = template
        self.ip_address = "192.168.50.1"
        self.flask_port = 5000
        self.processes = {}
        
        # Update shared auth config
        auth.update_config(new_ssid=ssid, new_password=password)
        
    def check_root(self):
        if os.geteuid() != 0:
            clean_log("This script must be run as root/sudo", "error")
            sys.exit(1)
        clean_log("Running as root", "success")
    
    def check_dependencies(self):
        dependencies = ['hostapd', 'dnsmasq', 'iptables', 'ip']
        missing = []
        for dep in dependencies:
            result = subprocess.run(['which', dep], capture_output=True)
            if result.returncode != 0:
                missing.append(dep)
        if missing:
            clean_log(f"Missing dependencies: {', '.join(missing)}", "error")
            sys.exit(1)
        clean_log("All system dependencies verified", "success")
    
    def check_interface(self):
        result = subprocess.run(['ip', 'link', 'show', self.interface], capture_output=True)
        if result.returncode != 0:
            clean_log(f"Interface {self.interface} not found", "error")
            sys.exit(1)
        clean_log(f"Interface {self.interface} found", "success")

    def check_template(self):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        template_path = os.path.join(base_dir, 'templates', self.template)
        if not os.path.isdir(template_path):
            clean_log(f"Template '{self.template}' not found in templates/ directory", "error")
            sys.exit(1)
        clean_log(f"Template '{self.template}' validated", "success")
    
    def stop_conflicting_services(self):
        services = ['NetworkManager', 'wpa_supplicant']
        for service in services:
            subprocess.run(['systemctl', 'stop', service], stderr=subprocess.DEVNULL)
            clean_log(f"Stopped {service}")
    
    def create_hostapd_config(self):
        config = f"""interface={self.interface}
driver=nl80211
ssid={self.ssid}
hw_mode=g
channel=6
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
"""
        with open(HOSTAPD_CONF, 'w') as f:
            f.write(config)
        clean_log("Created hostapd configuration", "success")
    
    def create_dnsmasq_config(self):
        config = f"""interface={self.interface}
dhcp-range=192.168.50.10,192.168.50.100,12h
dhcp-option=3,{self.ip_address}
dhcp-option=6,{self.ip_address}
address=/#/{self.ip_address}
"""
        with open(DNSMASQ_CONF, 'w') as f:
            f.write(config)
        clean_log("Created dnsmasq configuration", "success")
    
    def setup_interface(self):
        commands = [
            ['ip', 'link', 'set', self.interface, 'down'],
            ['ip', 'addr', 'flush', 'dev', self.interface],
            ['ip', 'addr', 'add', f'{self.ip_address}/24', 'dev', self.interface],
            ['ip', 'link', 'set', self.interface, 'up']
        ]
        for cmd in commands:
            subprocess.run(cmd, capture_output=True)
        clean_log(f"Network interface {self.interface} configured", "success")
    
    def start_hostapd(self):
        cmd = ['hostapd', HOSTAPD_CONF]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(2)
        if proc.poll() is not None:
            raise Exception("hostapd failed to start")
        self.processes['hostapd'] = proc
        clean_log(f"Access Point active (SSID: {self.ssid})", "success")
    
    def start_dnsmasq(self):
        cmd = ['dnsmasq', '-C', DNSMASQ_CONF, '--no-daemon']
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(1)
        if proc.poll() is not None:
            raise Exception("dnsmasq failed to start")
        self.processes['dnsmasq'] = proc
        clean_log("DNS and DHCP services active", "success")
    
    def configure_iptables(self):
        rules = [
            ['iptables', '-I', 'INPUT', '-i', self.interface, '-j', 'ACCEPT'],
            ['iptables', '-I', 'OUTPUT', '-o', self.interface, '-j', 'ACCEPT'],
            ['iptables', '-t', 'nat', '-A', 'PREROUTING', '-i', self.interface, 
             '-p', 'tcp', '--dport', '80', '-j', 'REDIRECT', '--to-port', str(self.flask_port)],
            ['iptables', '-t', 'nat', '-A', 'PREROUTING', '-i', self.interface, 
             '-p', 'tcp', '--dport', '443', '-j', 'REDIRECT', '--to-port', str(self.flask_port)],
            ['iptables', '-I', 'FORWARD', '-i', self.interface, '-j', 'DROP'],
        ]
        for rule in rules:
            subprocess.run(rule, stderr=subprocess.DEVNULL)
        with open('/proc/sys/net/ipv4/ip_forward', 'w') as f:
            f.write('1')
        clean_log("Traffic redirection rules configured", "success")
    
    def start_flask_server(self):
        from portal_server import app, set_shutdown_callback, init_app
        init_app(self.template)
        set_shutdown_callback(self.trigger_shutdown)
        
        # Suppress Flask/Werkzeug console output
        log = logging.getLogger('werkzeug')
        log.setLevel(logging.ERROR)
        
        def run_flask():
            app.run(host='0.0.0.0', port=self.flask_port, debug=False, use_reloader=False)
        
        threading.Thread(target=run_flask, daemon=True).start()
        clean_log(f"Web portal started with template '{self.template}'", "success")
    
    def trigger_shutdown(self):
        shutdown_flag.set()
    
    def cleanup(self):
        clean_log("Shutting down and cleaning up resources...")
        for name, proc in self.processes.items():
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except: pass
        subprocess.run(['killall', 'hostapd', 'dnsmasq'], stderr=subprocess.DEVNULL)
        subprocess.run(['iptables', '-t', 'nat', '-F'], stderr=subprocess.DEVNULL)
        subprocess.run(['iptables', '-F'], stderr=subprocess.DEVNULL)
        with open('/proc/sys/net/ipv4/ip_forward', 'w') as f:
            f.write('0')
        subprocess.run(['ip', 'addr', 'flush', 'dev', self.interface], stderr=subprocess.DEVNULL)
        subprocess.run(['ip', 'link', 'set', self.interface, 'down'], stderr=subprocess.DEVNULL)
        try: os.remove(HOSTAPD_CONF)
        except: pass
        try: os.remove(DNSMASQ_CONF)
        except: pass
        try: subprocess.run(['systemctl', 'start', 'NetworkManager'], stderr=subprocess.DEVNULL)
        except: pass
        clean_log("Cleanup complete", "success")

    def run(self):
        try:
            clean_log("--- CAPTIVE PORTAL STARTING ---")
            self.check_root()
            self.check_dependencies()
            self.check_interface()
            self.check_template()
            self.stop_conflicting_services()
            self.create_hostapd_config()
            self.create_dnsmasq_config()
            self.setup_interface()
            self.start_hostapd()
            self.start_dnsmasq()
            self.configure_iptables()
            self.start_flask_server()
            
            clean_log("SYSTEM READY - WAITING FOR CLIENTS", "success")
            clean_log(f"SSID: {self.ssid} | Password: {self.password}")
            
            shutdown_flag.wait()
            clean_log("Authentication successful! Shutting down...", "success")
        except KeyboardInterrupt:
            clean_log("Process interrupted by user", "warning")
        except Exception as e:
            clean_log(f"Fatal Error: {e}", "error")
        finally:
            self.cleanup()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Captive Portal Orchestrator')
    parser.add_argument('--interface', '-i', default='wlan0', help='Wireless interface')
    parser.add_argument('--ssid', '-s', default='CaptivePortal', help='Wi-Fi SSID')
    parser.add_argument('--password', '-p', default='SecurePass123', help='Portal Password')
    parser.add_argument('--template', '-t', default='default', help='Template directory')
    
    args = parser.parse_args()
    
    def signal_handler(sig, frame):
        shutdown_flag.set()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    portal = CaptivePortal(args.interface, args.ssid, args.password, args.template)
    portal.run()
