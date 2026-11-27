---
# 📡 ESP32 WiFi Sentinel
A complete hardware and software stack for passive WiFi security assessment. This project uses an ESP32 microcontroller to sniff local WiFi networks and feeds the data into a real-time, dark-themed React dashboard to analyze vulnerabilities, detect rogue Access Points (Evil Twins), and identify insecure IoT devices.
## ✨ Key Features
* **Passive Scanning:** Safely listens to environmental WiFi traffic without connecting.
* **Vulnerability Assessment:** Flags networks with weak/open encryption (WEP/WPA) and cross-references MAC addresses with a database of known vulnerable router manufacturers.
* **Rogue AP Detection:** Saves a trusted "Network Baseline" and alerts you if a suspicious Access Point mimics a known network (Evil Twin) or if unexpected devices appear.
* **IoT Device Profiling:** Identifies smart home devices and cameras that might be misconfigured.
* **Regional ISP Detection:** Automatically identifies common local ISP default networks (e.g., PTCL, StormFiber, Nayatel).
* **Live Dashboard:** A sleek, matrix-style React web interface that updates in real-time as the ESP32 scans.
---
## 🏗️ System Architecture
The project is split into three decoupled components:
Wifi-Dashboard/
├── scanner/       # Python script connecting to ESP32 via Serial
├── server/        # Node.js Express API serving the scan reports
└── client/        # React Web Dashboard (UI)
1. **The Hardware & Scanner:** The ESP32 collects raw WiFi data and sends it over Serial. `wifi_analyzer.py` parses this data, generates security reports, and saves them as text files.
2. **The Server:** `server.js` watches the scanner directory and provides a REST API to access the latest (and historical) scan logs.
3. **The Client:** A React front-end that fetches data from the API and displays it in a readable, interactive format.
---
## 🛠️ Prerequisits
Before you begin, ensure you have the following installed on your machine:
* **Python 3.x** (with `pyserial` installed)
* **Node.js** (v14 or higher) & **npm**,express, scans, cors ,react,axios,lucide-react
* **Arduino IDE** (or PlatformIO) configured for ESP32
---
## 🚀 Simplified Setup Guide
### Phase 1: The Hardware
1. Flash your ESP32 with the WiFi scanning C++ code using the Arduino IDE.
2. Plug the ESP32 into your computer via USB.
### Phase 2: The Python Scanner
1. Open a terminal and navigate to the `scanner` directory.
2. Install the required Python library:
pip install pyserial
3. Ensure `wifi_analyzer.py` and `mac_vendors.json` are in this folder.
### Phase 3: The Node.js Server
1. Open a terminal and navigate to the `server` directory.
2. Install the backend dependencies:
npm install express cors
### Phase 4: The React Dashboard

1. Open a terminal and navigate to the `client` directory.
2. Install the frontend dependencies:
```bash
npm install
npm install axios lucide-react

```



---

## 🏃‍♂️ How to Run the Project

To bring the Sentinel online, you need to run all three components simultaneously. Open three separate terminal windows:

**Terminal 1: Start the Server**

```bash
cd Wifi-Dashboard/server
node server.js

```

**Terminal 2: Start the Web Dashboard**

```bash
cd Wifi-Dashboard/client
npm start

```

*(Your browser will automatically open to `http://localhost:3000`)*

**Terminal 3: Start the Scanner**

```bash
cd Wifi-Dashboard/scanner
python wifi_analyzer.py

```

### 🎯 Usage Workflow

1. Once all three terminals are running, press the **EN / RESET** button on your ESP32 to trigger a fresh scan.
2. The Python script will output the results to the terminal and prompt you:
`💾 Do you want to save this scan as the new trusted baseline? (y/n):`
3. Hit `y` or `n`. As soon as the files are saved, your React Dashboard will instantly update with the Live Terminal Output and the Vulnerability Report.
4. Hover over the left side of the web dashboard to open the **History Sidebar** and view previous scans. Toggle between "Live" and "Paused" modes using the top-right button.





