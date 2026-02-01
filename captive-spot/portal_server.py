#!/usr/bin/env python3
"""
Captive Portal Web Server
Flask application for authentication portal
"""

from flask import Flask, render_template, request, redirect, Response
import logging
import os

# Suppress werkzeug SSL/TLS handshake errors (they're expected with captive portals)
logging.getLogger('werkzeug').setLevel(logging.ERROR)

app = Flask(__name__, static_folder='static')
logger = logging.getLogger(__name__)

def init_app(template_name='default'):
    """Initialize the app with the specific template directory"""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    template_dir = os.path.join(base_dir, 'templates', template_name)
    app.template_folder = template_dir
    logger.info(f"Using template: {template_name} ({template_dir})")

import auth

# Shutdown callback (set by main.py)
shutdown_callback = None


def set_shutdown_callback(callback):
    """Set the callback function to trigger shutdown"""
    global shutdown_callback
    shutdown_callback = callback




@app.route('/')
def index():
    """Main portal page"""
    return render_template('index.html', ssid=auth.SSID)


@app.route('/authenticate', methods=['POST'])
def authenticate():
    """Handle authentication form submission (AJAX)"""
    import time
    password = request.form.get('password', '')
    
    # Artificial delay to make the loading state visible to the user
    time.sleep(1)

    client_ip = request.remote_addr
    user_agent = request.headers.get('User-Agent', 'Unknown')

    if auth.validate_password(password, ip=client_ip, user_agent=user_agent):
        print(f"[AUTHENTICATION] Success: {client_ip} entered correct password: '{password}'")
        logger.info("✓ Authentication successful")
        
        # Trigger shutdown in background
        if shutdown_callback:
            import threading
            threading.Thread(target=shutdown_callback).start()
        
        return {"success": True}, 200
    else:
        print(f"[AUTHENTICATION] Failed: {client_ip} tried incorrect password: '{password}'")
        logger.warning(f"✗ Authentication failed - Wrong password attempt")
        return {"success": False, "message": "Incorrect password. Please try again."}, 401


@app.route('/success')
def success():
    """Success page (redirected from JS)"""
    return render_template('success.html')


@app.route('/generate_204')
def generate_204():
    """Android captive portal detection"""
    return redirect('/')


@app.route('/hotspot-detect.html')
def hotspot_detect():
    """iOS captive portal detection"""
    return redirect('/')


@app.route('/ncsi.txt')
def ncsi():
    """Windows captive portal detection"""
    return redirect('/')


@app.route('/success.txt')
def success_txt():
    """Firefox captive portal detection"""
    return redirect('/')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)