import time
import json
from datetime import datetime
import os

# Configuration (Defaults)
SSID = "CaptivePortal"
CORRECT_PASSWORD = "SecurePass123"
LOG_FILE = "session_logs.txt"

# Session metadata
SESSION_START_TIME = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
SESSION_ID = int(time.time())

def update_config(new_ssid=None, new_password=None):
    """Updates the global configuration at runtime"""
    global SSID, CORRECT_PASSWORD
    if new_ssid:
        SSID = new_ssid
    if new_password:
        CORRECT_PASSWORD = new_password

def log_attempt(ip, password, success, user_agent):
    """Logs an authentication attempt with client details"""
    log_entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "session_start": SESSION_START_TIME,
        "ssid": SSID,
        "client_ip": ip,
        "attempted_password": password,
        "success": success,
        "device_info": user_agent
    }
    
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(log_entry) + "\n")

def validate_password(password, ip=None, user_agent=None):
    """
    Validates the provided password and logs the attempt.
    """
    is_valid = password == CORRECT_PASSWORD
    
    if ip:
        log_attempt(ip, password, is_valid, user_agent)
        
    return is_valid
