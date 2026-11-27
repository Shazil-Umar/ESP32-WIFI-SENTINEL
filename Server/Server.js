const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(cors()); // Unlocks the server so React can fetch data
app.use(express.json());

// --- SET YOUR PYTHON FOLDER PATH HERE ---
// Change this to the exact folder where scanner.py lives!
const SCAN_DIR = '/home/kali/esp32-python/Python backend'; 

// Helper function to safely read files
const readFileSafely = (filepath) => {
    try {
        if (fs.existsSync(filepath)) {
            return fs.readFileSync(filepath, 'utf8');
        }
    } catch (err) {
        console.error(`Error reading ${filepath}:`, err);
    }
    return "Data not available yet...";
};

// Helper function to get and sort scan folders (newest first)
const getScanFolders = () => {
    try {
        // Changed __dirname to SCAN_DIR
        const items = fs.readdirSync(SCAN_DIR);
        const folders = items.filter(item => 
            item.startsWith('scan_') && fs.statSync(path.join(SCAN_DIR, item)).isDirectory()
        );
        return folders.sort().reverse();
    } catch (err) {
        console.error("Error reading scan directory:", err);
        return [];
    }
};

// 1. Get the latest scan
app.get('/api/latest', (req, res) => {
    const folders = getScanFolders();
    
    if (folders.length === 0) {
        return res.json({ 
            scan_id: null, 
            summary: "Waiting for ESP32 to finish first scan...", 
            vulnerability: "Waiting for ESP32..." 
        });
    }
    
    const latestFolder = folders[0];
    const scanId = latestFolder.replace('scan_', '');
    
    // Changed __dirname to SCAN_DIR
    const summaryPath = path.join(SCAN_DIR, latestFolder, `scan_summary_${scanId}.txt`);
    const vulnPath = path.join(SCAN_DIR, latestFolder, `vulnerability_report_${scanId}.txt`);
    
    res.json({
        scan_id: scanId,
        summary: readFileSafely(summaryPath),
        vulnerability: readFileSafely(vulnPath)
    });
});

// 2. Get the list of all historical scans for the sidebar
app.get('/api/scans', (req, res) => {
    res.json(getScanFolders());
});

// 3. Load a specific historical scan
app.get('/api/scan/:scan_folder', (req, res) => {
    const scanFolder = req.params.scan_folder;
    const scanId = scanFolder.replace('scan_', '');
    
    // Changed __dirname to SCAN_DIR
    const summaryPath = path.join(SCAN_DIR, scanFolder, `scan_summary_${scanId}.txt`);
    const vulnPath = path.join(SCAN_DIR, scanFolder, `vulnerability_report_${scanId}.txt`);
    
    res.json({
        scan_id: scanId,
        summary: readFileSafely(summaryPath),
        vulnerability: readFileSafely(vulnPath)
    });
});

// 4. Handle the "Save as Baseline" button click from React
app.post('/api/set-baseline/:scan_id', (req, res) => {
    const scanId = req.params.scan_id;
    
    // Changed __dirname to SCAN_DIR
    const jsonPath = path.join(SCAN_DIR, `scan_${scanId}`, `scan_data_${scanId}.json`);
    
    if (!fs.existsSync(jsonPath)) {
        return res.status(404).json({ status: "error", message: "Raw JSON data not found for this scan!" });
    }
    
    try {
        const rawData = fs.readFileSync(jsonPath, 'utf8');
        const scanData = JSON.parse(rawData);
        
        const baselineDict = {};
        
        scanData.forEach(net => {
            baselineDict[net.bssid] = {
                ssid: net.ssid,
                vendor: net.vendor,
                encryption: net.encryption,
                first_seen: net.timestamp
            };
        });
        
        // Save it exactly where the Python scanner expects to find it
        // Changed __dirname to SCAN_DIR
        const baselinePath = path.join(SCAN_DIR, 'network_baseline.json');
        fs.writeFileSync(baselinePath, JSON.stringify(baselineDict, null, 4));
        
        res.json({ 
            status: "success", 
            message: `Saved ${Object.keys(baselineDict).length} networks as baseline.` 
        });
        
    } catch (err) {
        console.error("Baseline Error:", err);
        res.status(500).json({ status: "error", message: err.message });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`📡 Wehshi API Server Running on http://localhost:${PORT}`);
    console.log(`📂 Now watching folder: ${SCAN_DIR}`);
});
