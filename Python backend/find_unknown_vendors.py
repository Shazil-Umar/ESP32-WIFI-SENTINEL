#!/usr/bin/env python3
"""
Assistant script for Enhanced WiFi Analyzer
Identifies "Unknown Vendor" entries in the latest scan and updates mac_vendors.json
"""

import requests
import json
import os
import time

# Configuration - must match your scanner code
VENDOR_DB_FILE = "mac_vendors.json"

def lookup_vendor_online(mac_prefix):
    """
    Look up vendor using online API with a small delay to respect rate limits
    """
    try:
        # api.macvendors.com has a rate limit for free users
        time.sleep(1) 
        url = f"https://api.macvendors.com/{mac_prefix}"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            return response.text
        return "Unknown"
    except:
        return "Unknown"

def get_latest_scan_json():
    """
    Finds the most recent JSON data file in the scan folders
    """
    # Find all directories starting with "scan_"
    scan_folders = [d for d in os.listdir('.') if d.startswith("scan_") and os.path.isdir(d)]
    if not scan_folders:
        return None
    
    # Sort folders by name (timestamp) to get the newest
    latest_folder = sorted(scan_folders, reverse=True)[0]
    
    # Look for the JSON file inside that folder
    for file in os.listdir(latest_folder):
        if file.endswith(".json") and file.startswith("scan_data_"):
            return os.path.join(latest_folder, file)
    return None

def update_vendor_database():
    json_file = get_latest_scan_json()
    if not json_file:
        print("❌ No JSON scan data found. Run the scanner first!")
        return

    print(f"🔍 Analyzing latest scan: {json_file}")
    
    # Load existing database
    if os.path.exists(VENDOR_DB_FILE):
        try:
            with open(VENDOR_DB_FILE, 'r') as f:
                vendor_db = json.load(f)
        except Exception as e:
            print(f"⚠️ Error loading existing database: {e}. Starting fresh.")
            vendor_db = {}
    else:
        vendor_db = {}

    new_entries_found = 0
    
    # Read the JSON scan data
    try:
        with open(json_file, 'r') as f:
            scan_data = json.load(f)
            
            # Loop through the list of network dictionaries
            for row in scan_data:
                if row.get('vendor') == 'Unknown Vendor':
                    mac = row.get('bssid', '')
                    if not mac:
                        continue
                        
                    oui = mac[:8].upper()
                    
                    if oui not in vendor_db:
                        print(f"🌐 Looking up OUI: {oui} ({row.get('ssid', 'Hidden')})...", end="", flush=True)
                        vendor_name = lookup_vendor_online(oui)
                        
                        if vendor_name != "Unknown":
                            vendor_db[oui] = vendor_name
                            new_entries_found += 1
                            print(f" Found: {vendor_name}")
                        else:
                            print(" Still Unknown")
    except Exception as e:
        print(f"❌ Error reading JSON file: {e}")
        return

    if new_entries_found > 0:
        # Save updated database back to JSON
        with open(VENDOR_DB_FILE, 'w') as f:
            json.dump(vendor_db, f, indent=4)
        print(f"\n✅ Success! Added {new_entries_found} new vendors to {VENDOR_DB_FILE}")
    else:
        print("\n✨ No new unknown vendors to add.")

if __name__ == "__main__":
    update_vendor_database()