#!/usr/bin/env python3
#Original Author:Shazil Umar
#Time Spent On This:9 hours(feel free to update)
#No of Errors Resolved:79
#Wifi Sentinel
import serial
import serial.tools.list_ports
import time
import json
import os
from datetime import datetime
from collections import defaultdict
import re

# Configuration
BAUD_RATE = 115200
BASELINE_FILE = "network_baseline.json"
VENDOR_DB_FILE = "mac_vendors.json"
#to check directly
INITIAL_MAC_VENDORS = {
    "00:18:E7": "TP-Link", "00:27:19": "TP-Link", "10:FE:ED": "TP-Link",
    "14:CF:92": "TP-Link", "1C:3B:F3": "TP-Link", "30:B5:C2": "TP-Link",
    "00:18:82": "Huawei", "00:1E:10": "Huawei", "00:25:9E": "Huawei",
    "08:26:AE": "ZTE", "20:08:ED": "ZTE", "24:1F:A0": "ZTE",
    "00:B0:0C": "Tenda", "C8:3A:35": "Tenda", "E0:05:C5": "Tenda",
    "DC:A6:32": "Raspberry Pi", "B8:27:EB": "Raspberry Pi",
}
#ISP verification
PAKISTAN_ISP_PATTERNS = {
    'PTCL': {'ssid_patterns': [r'PTCL-BB', r'PTCL.*GPON', r'PTCL.*Fiber'], 'common_vendors': ['Huawei', 'ZTE', 'TP-Link']},
    'StormFiber': {'ssid_patterns': [r'StormFiber', r'SF-.*'], 'common_vendors': ['Huawei', 'TP-Link']},
    'Nayatel': {'ssid_patterns': [r'Nayatel', r'NT-.*'], 'common_vendors': ['ZTE', 'TP-Link']},
}
#known vendor vulnerabilitiesw
VULNERABLE_VENDORS = {
    "D-Link": ["Multiple models have default admin:admin credentials", "CVE-2019-16920: RCE in DIR-655", "WPS PIN can be brute-forced"],
    "Linksys": ["WRT54G series uses default admin password", "CVE-2014-8244: Command injection", "WPS implementation vulnerable"],
    "Netgear": ["Default admin/password on many models", "CVE-2016-6277: Password disclosure", "DNS hijacking possible"],
    "TP-Link": ["Default admin/admin on older models", "CVE-2022-30075: RCE in Archer AX21", "WPS enabled by default"],
    "Huawei": ["Multiple backdoors discovered", "CVE-2017-17215: RCE in HG532", "Hidden admin interfaces"],
    "ZTE": ["Default admin/admin on many models", "CVE-2014-2321: Backdoor in SOHO routers", "TR-069 vulnerabilities"],
    "Tenda": ["Default admin password blank", "CVE-2022-24355: Pre-auth RCE", "Firmware rarely updated"],
    "Mercusys": ["Default admin/admin credentials", "Inherits TP-Link vulnerabilities", "WPS enabled by default"],
    "Asus": ["CVE-2018-14710: Authentication bypass", "CVE-2022-26376: AiCloud vulnerabilities"],
    "Xiaomi": ["CVE-2019-18370: Authentication bypass", "CVE-2020-14091: Command injection"],
    "Ring": ["CVE-2019-9483: WiFi passwords exposed", "Neighbor access feature raises privacy concerns"],
    "Google Nest": ["CVE-2019-9489: Microphone vulnerability", "Guest network sharing can be exploited"],
    "Amazon Echo": ["Always-on microphone raises privacy concerns", "Bluetooth vulnerabilities in older models"],
    "Philips Hue": ["CVE-2020-6007: Buffer overflow", "Zigbee protocol vulnerabilities"],
    "HP Printers": ["Default admin password often blank", "WiFi Direct creates open network by default"],
    "Vivo": ["WiFi hotspot passwords often simple by default"],
    "Oppo": ["WiFi hotspot may use weak default passwords"],
    "Infinix": ["Default hotspot passwords may be weak on some models"],
    "Tecno": ["Default WiFi hotspot passwords may be predictable"]
}
#IOT checklist
IOT_KEYWORDS = [
    'iot', 'smart', 'smarthome', 'camera', 'cameras', 'cctv', 'ipcam', 'webcam', 'doorbell',
    'ring', 'blink', 'arlo', 'wyze', 'eufy', 'hikvision', 'dahua', 'nest_cam', 'nestcam', 
    'alexa', 'echo', 'google_home', 'googlehome', 'google_nest', 'nest', 'homepod', 'siri',
    'homekit', 'smartthings', 'hubitat', 'home_assistant', 'hue', 'philips', 'lifx', 
    'nanoleaf', 'wemo', 'lights', 'bulb', 'lamp', 'led', 'sonos', 'roku', 'chromecast', 
    'firetv', 'appletv', 'sensor', 'sensors', 'motion', 'door', 'window', 'temperature', 
    'humidity', 'smoke', 'leak', 'flood', 'thermostat', 'ac', 'heater', 'fan', 'purifier',
    'vacuum', 'roomba', 'robot', 'fridge', 'washer', 'dryer', 'oven', 'microwave', 'alarm', 
    'security', 'simplisafe', 'adt', 'lock', 'august', 'yale', 'kwikset', 'schlage', 
    'garage', 'genie', 'chamberlain', 'myq', 'outdoor', 'sprinkler', 'irrigation', 
    'scale', 'fitness', 'watch', 'tracker', 'health', 'repeater', 'extender', 'mesh', 
    'beacon', 'node', 'xiaomi', 'yeelight', 'aqara', 'tuya', 'shelly', 'tasmota', 'esphome', 
    'sonoff', 'ptcl_smarttv', 'ptcl_cam', 'jazz_iot', 'telenor_iot', 'esp32', 'esp8266', 
    'arduino', 'raspberry', 'raspi', 'rpi', 'nodemcu', 'wemos', 'pi', 'device', 'devices', 
    'auto', 'automation', 'control', 'monitor', 'hub', 'bridge', 'gateway'
]
#supplementary functions for evaluation 

def detect_isp_pakistan(ssid, vendor):
    for isp_name, isp_info in PAKISTAN_ISP_PATTERNS.items():
        for pattern in isp_info['ssid_patterns']:
            if re.search(pattern, ssid, re.IGNORECASE):
                return {'isp': isp_name, 'confidence': 'HIGH'}
    return None

class EnhancedWiFiAnalyzer:
    def __init__(self, port=None):
        self.port = port
        self.serial_conn = None
        self.scan_data = []
        self.current_scan = []
        self.scan_number = 0
        self.in_scan = False
    
        self.scan_id = None
        self.scan_folder = None
        self.SUMMARY_FILE = None
        self.VULN_REPORT_FILE = None
        self.JSON_FILE = None 
  
        self.mac_vendor_db = self.initialize_vendor_db()
        self.baseline_networks = self.load_baseline()
#brings vendor,json into the scope 
    def initialize_vendor_db(self):
        if not os.path.exists(VENDOR_DB_FILE):
            print(f"Creating {VENDOR_DB_FILE} from initial list...")
            with open(VENDOR_DB_FILE, 'w') as f:
                json.dump(INITIAL_MAC_VENDORS, f, indent=4)
            return INITIAL_MAC_VENDORS
        try:
            with open(VENDOR_DB_FILE, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading {VENDOR_DB_FILE}: {e}")
            return {}
#extracts the vendor OUI and compares 
    def get_vendor_from_mac(self, mac):
        oui = mac[:8].upper()
        return self.mac_vendor_db.get(oui, "Unknown Vendor")
#brings baseline into scope if setup
    def load_baseline(self):
        if os.path.exists(BASELINE_FILE):
            with open(BASELINE_FILE, 'r') as f:
                return json.load(f)
        return {}
# a set baseline function for terminal linked to a button on the react front
    def save_baseline(self):
        if not self.current_scan:
            return

        print("\n📝 Creating new network baseline from current scan...")
        for net in self.current_scan:
            self.baseline_networks[net['bssid']] = {
                'ssid': net['ssid'],
                'vendor': net['vendor'],
                'encryption': net['encryption'],
                'first_seen': net['timestamp']
            }

        try:
            with open(BASELINE_FILE, 'w') as f:
                json.dump(self.baseline_networks, f, indent=4)
            print(f"✓ Successfully saved {len(self.baseline_networks)} networks to {BASELINE_FILE}")
        except Exception as e:
            print(f"❌ Error saving baseline: {e}")
#esp connection verification
    def connect(self):
        if not self.port:
            ports = serial.tools.list_ports.comports()
            for p in ports:
                if any(x in p.description for x in ['CP210', 'CH340', 'USB']):
                    self.port = p.device
                    break
        if not self.port: return False
        try:
            self.serial_conn = serial.Serial(self.port, BAUD_RATE, timeout=1)
            time.sleep(2)
            return True
        except: return False
#breaks the network data stream into each of the 6 fundamental parts a
    def parse_network_line(self, line):
        try:
            parts = line.strip().split('|')
            if len(parts) != 7 or parts[0] != 'NETWORK': return None
            
            bssid = parts[6]
            vendor = self.get_vendor_from_mac(bssid)
            
            return {
                'index': int(parts[1]), 'ssid': parts[2], 'rssi': int(parts[3]),
                'encryption': parts[4], 'channel': int(parts[5]), 'bssid': bssid,
                'vendor': vendor, 'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'scan_number': self.scan_number
            }
        except: return None
#iot crosscheck functiona
    def is_iot_network(self, ssid):
        return any(k in ssid.lower() for k in IOT_KEYWORDS)
#checks with previous function to check for known vulnerabilities 
    def analyze_vendor_vulnerabilities(self):
        vuln_networks = []
        for net in self.current_scan:
            vendor = net['vendor']
            for v_name, v_issues in VULNERABLE_VENDORS.items():
                if v_name in vendor: 
                    vuln_networks.append({'ssid': net['ssid'], 'vendor': vendor, 'issues': v_issues})
        return vuln_networks
#signal strength analysis 
    def analyze_signal_anomalies(self):
        anomalies = []
        for net in self.current_scan:
            if net['rssi'] > -30:
                anomalies.append({
                    'ssid': net['ssid'],
                    'type': 'Unusually Strong Signal',
                    'rssi': net['rssi'],
                    'warning': 'Possible close-proximity attack device'
                })
        return anomalies
#Evil twin and extra APs flagged
    def detect_rogue_aps(self):
        rogues = []
        if not self.baseline_networks: return []
        for net in self.current_scan:
            bssid = net['bssid']
            ssid = net['ssid']
            
            if bssid not in self.baseline_networks:
                for known_bssid, known_data in self.baseline_networks.items():
                    if known_data['ssid'] == ssid and known_bssid != bssid:
                        rogues.append({
                            'type': 'Evil Twin',
                            'ssid': ssid,
                            'bssid': bssid,
                            'rssi': net['rssi'],
                            'reason': f"Same SSID as known network but different MAC (known: {known_bssid})"
                        })
                        break
                else:
                    rogues.append({
                        'type': 'New Network',
                        'ssid': ssid,
                        'bssid': bssid,
                        'rssi': net['rssi'],
                        'reason': 'Not in baseline - first time seen'
                    })
        return rogues
#output to display on terminal and also saved to a text file which is sent to react
    def analyze_current_scan(self):
        if not self.current_scan: return
        log_buffer = []
        def log(text=""):
            print(text)
            log_buffer.append(text)

        log("\n" + "="*70)
        log(f"ENHANCED SECURITY ANALYSIS - SCAN #{self.scan_number}")
        log("="*70)

        log("\n📡 PAKISTANI ISP DETECTION:")
        isp_networks = defaultdict(list)
        for net in self.current_scan:
            isp_info = detect_isp_pakistan(net['ssid'], net['vendor'])
            if isp_info:
                isp_networks[isp_info['isp']].append(net)
        
        if isp_networks:
            for isp_name, networks in isp_networks.items():
                log(f"\n  {isp_name}:")
                for net in networks:
                    log(f"     - {net['ssid']:25} | {net['encryption']:8} | {net['vendor']}")
        else:
            log("  No Pakistani ISP networks detected in this scan")

        log(f"\n📊 BASIC STATISTICS:")
        log(f"Total networks found: {len(self.current_scan)}")
        
        enc_count = defaultdict(int)
        for net in self.current_scan:
            enc_count[net['encryption']] += 1
        
        log("\n🔐 ENCRYPTION DISTRIBUTION:")
        for enc_type, count in sorted(enc_count.items()):
            percentage = (count / len(self.current_scan)) * 100
            log(f"  {enc_type:12} : {count:3} ({percentage:.1f}%)")
        
        vendor_count = defaultdict(int)
        for net in self.current_scan:
            vendor_count[net['vendor']] += 1
        
        log("\n🏢 VENDOR DISTRIBUTION:")
        for vendor, count in sorted(vendor_count.items(), key=lambda x: x[1], reverse=True)[:10]:
            log(f"  {vendor:20} : {count:3}")
        
        log("\n⚠️  SECURITY WARNINGS:")
        
        open_networks = [n for n in self.current_scan if n['encryption'] == 'OPEN']
        if open_networks:
            log(f"\n  🚨 CRITICAL: {len(open_networks)} OPEN network(s) detected:")
            for net in open_networks[:5]:
                log(f"     - {net['ssid']:25} | {net['vendor']:15} | RSSI: {net['rssi']} dBm")
        
        weak_networks = [n for n in self.current_scan if n['encryption'] in ['WEP', 'WPA']]
        if weak_networks:
            log(f"\n  ⚠️  WARNING: {len(weak_networks)} weak encryption network(s):")
            for net in weak_networks:
                log(f"     - {net['ssid']:25} | {net['encryption']:8} | {net['vendor']}")
        
        vuln_networks = self.analyze_vendor_vulnerabilities()
        if vuln_networks:
            log(f"\n  🔴 VULNERABILITY: {len(vuln_networks)} network(s) from vulnerable vendors:")
            for net in vuln_networks:
                log(f"     - {net['ssid']:25} | {net['vendor']}")
                for vuln in net['issues'][:2]:
                    log(f"       └─ {vuln}")
        
        iot_networks = [n for n in self.current_scan if self.is_iot_network(n['ssid'])]
        if iot_networks:
            log(f"\n📱 IOT NETWORK ANALYSIS:")
            log(f"  Detected {len(iot_networks)} IoT-related network(s):")
            for net in iot_networks:
                security_status = "✓ SECURE" if net['encryption'] in ['WPA2', 'WPA3'] else "⚠️ INSECURE"
                log(f"     - {net['ssid']:25} | {net['encryption']:8} | {security_status}")
        
        if self.baseline_networks:
            rogue_aps = self.detect_rogue_aps()
            if rogue_aps:
                log(f"\n🎭 ROGUE ACCESS POINT DETECTION:")
                log(f"  Detected {len(rogue_aps)} suspicious network(s):")
                for ap in rogue_aps:
                    log(f"     - [{ap['type']}] {ap['ssid']}")
                    log(f"       BSSID: {ap['bssid']} | RSSI: {ap['rssi']} dBm")
                    log(f"       Reason: {ap['reason']}")
        
        anomalies = self.analyze_signal_anomalies()
        if anomalies:
            log(f"\n📡 SIGNAL ANOMALIES:")
            for anom in anomalies:
                log(f"     - {anom['ssid']:25} | RSSI: {anom['rssi']} dBm")
                log(f"       Warning: {anom['warning']}")
        
        channel_count = defaultdict(int)
        for net in self.current_scan:
            channel_count[net['channel']] += 1
        
        log("\n📻 CHANNEL DISTRIBUTION:")
        for channel in sorted(channel_count.keys()):
            bar = '█' * channel_count[channel]
            congestion = " ⚠️ CONGESTED" if channel_count[channel] > 5 else ""
            log(f"  Ch {channel:3} : {bar} ({channel_count[channel]}){congestion}")
        
        sorted_by_rssi = sorted(self.current_scan, key=lambda x: x['rssi'], reverse=True)
        log("\n📶 TOP 5 STRONGEST SIGNALS:")
        for i, net in enumerate(sorted_by_rssi[:5], 1):
            log(f"  {i}. {net['ssid']:20} | {net['rssi']:4} dBm | {net['encryption']:10} | {net['vendor']:15}")
        
        log("\n" + "="*70 + "\n")

        with open(self.SUMMARY_FILE, 'w') as f:
            f.write("\n".join(log_buffer))
        print(f"✓ Terminal output mirrored to {self.SUMMARY_FILE}")
#uses all data collected for a score 
    def generate_vulnerability_report(self):
        if not self.current_scan: return
        
        with open(self.VULN_REPORT_FILE, 'w') as f:
            f.write("="*70 + "\n")
            f.write(f"VULNERABILITY ASSESSMENT REPORT - SCAN #{self.scan_number}\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*70 + "\n\n")

            open_count = sum(1 for n in self.current_scan if n['encryption'] == 'OPEN')
            weak_count = sum(1 for n in self.current_scan if n['encryption'] in ['WEP', 'WPA'])
            vuln_vendors = self.analyze_vendor_vulnerabilities()
            
            risk_score = (open_count * 10) + (weak_count * 5) + (len(vuln_vendors) * 3)
            risk_level = "HIGH" if risk_score > 20 else "MEDIUM" if risk_score > 10 else "LOW"

            f.write(f"RISK LEVEL: {risk_level} (Score: {risk_score})\n")
            f.write("-" * 30 + "\n\n")

            f.write("1. CRITICAL VULNERABILITIES\n")
            if open_count > 0:
                f.write(f"   [!] {open_count} Open Networks detected (Data interception risk)\n")
                for n in [x for x in self.current_scan if x['encryption'] == 'OPEN']:
                    f.write(f"       - SSID: {n['ssid']}\n")
            else:
                f.write("   [✓] No open networks detected.\n")

            f.write("\n2. VENDOR SPECIFIC VULNERABILITIES\n")
            if vuln_vendors:
                for v in vuln_vendors:
                    f.write(f"   [!] Vendor: {v['vendor']} (Device: {v['ssid']})\n")
                    for issue in v['issues']:
                        f.write(f"       -> {issue}\n")
            else:
                f.write("   [✓] No known vendor vulnerabilities detected.\n")

            f.write("\n3. RECOMMENDATIONS\n")
            f.write("   - Hide SSIDs for critical infrastructure.\n")
            f.write("   - Isolate IoT devices on a separate VLAN.\n")
            f.write("   - Update firmware for all identified vendors.\n")

        print(f"✓ Detailed Vulnerability Report saved to {self.VULN_REPORT_FILE}")
#to set as baseline as txt file is harder to read and compare from 
    def save_to_json(self):
        if not self.current_scan or not self.JSON_FILE: 
            return
        try:
            with open(self.JSON_FILE, 'w') as f:
                json.dump(self.current_scan, f, indent=4)
            print(f"✓ Saved raw data to {self.JSON_FILE}")
        except Exception as e:
            print(f"❌ Error saving JSON: {e}")
#error definition for connection error 
    def listen(self):
        if not self.connect():
            print("Failed to connect to ESP32")
            return
        
        print(f"\nMonitoring {self.port}...\n")
        try:
            while True:
                if self.serial_conn.in_waiting > 0:
                    line = self.serial_conn.readline().decode('utf-8', errors='ignore').strip()
                    if line: print(f"[ESP] {line}")

                    if "--- SCAN DATA START ---" in line:
                        self.in_scan = True
                        self.scan_number += 1
                        self.current_scan = []
                        
                        self.scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
                        self.scan_folder = f"scan_{self.scan_id}"
                        os.makedirs(self.scan_folder, exist_ok=True)
                        
                        self.SUMMARY_FILE = os.path.join(self.scan_folder, f"scan_summary_{self.scan_id}.txt")
                        self.VULN_REPORT_FILE = os.path.join(self.scan_folder, f"vulnerability_report_{self.scan_id}.txt")
                        self.JSON_FILE = os.path.join(self.scan_folder, f"scan_data_{self.scan_id}.json")
                        
                    elif self.in_scan and line.startswith("NETWORK|"):
                        net = self.parse_network_line(line)
                        if net:
                            self.current_scan.append(net)
                            self.scan_data.append(net)
                            
                    elif "--- SCAN DATA END ---" in line:
                        self.in_scan = False
                        
                        self.baseline_networks = self.load_baseline()
                        
                        self.analyze_current_scan()          
                        self.generate_vulnerability_report() 
                        self.save_to_json()

                        if not self.baseline_networks and self.current_scan:
                            self.save_baseline()
                            
                        print("\nMonitoring for next scan... (Press button on ESP32)\n")
                time.sleep(0.01)
        except KeyboardInterrupt:
            print("\nExiting...")
        finally:
            if self.serial_conn: self.serial_conn.close()
#main function where we call the class and all attributed functions


if __name__ == "__main__":
    analyzer = EnhancedWiFiAnalyzer()
    analyzer.listen()