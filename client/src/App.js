import React, { useState, useEffect } from 'react';
import axios from 'axios';
// We added FileText to your imports here
import { Menu, ShieldAlert, Terminal, Play, Pause, Save, FileText } from 'lucide-react'; 
import './App.css';

function App() {
  const [isLive, setIsLive] = useState(true);
  const [data, setData] = useState({ summary: "Waiting for scanner...", vulnerability: "", scan_id: null });
  const [history, setHistory] = useState([]);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const fetchLatest = async () => {
    try {
      const res = await axios.get(`http://localhost:5000/api/latest?t=${new Date().getTime()}`);
      if (res.data) setData(res.data);
    } catch (err) { console.error("Server not running..."); }
  };

  const fetchHistory = async () => {
    try {
      const res = await axios.get(`http://localhost:5000/api/scans?t=${new Date().getTime()}`);
      setHistory(res.data);
    } catch (err) { }
  };

  const loadHistoryItem = async (id) => {
    setIsLive(false); 
    try {
      const res = await axios.get(`http://localhost:5000/api/scan/${id}?t=${new Date().getTime()}`);
      setData(res.data);
    } catch (err) { }
  };

  const handleSetBaseline = async () => {
    if (!data.scan_id) return;
    try {
      const res = await axios.post(`http://localhost:5000/api/set-baseline/${data.scan_id}`);
      alert(`✅ Success: ${res.data.message}`);
    } catch (err) {
      // THIS WILL NOW SHOW THE ACTUAL SERVER ERROR!
      if (err.response && err.response.data) {
        alert(`❌ Server Error: ${err.response.data.message}`);
      } else {
        alert(`❌ Network Error: ${err.message}`);
      }
    }
  };

  useEffect(() => {
    fetchHistory();
    if (isLive) {
      const interval = setInterval(() => {
        fetchLatest();
        fetchHistory();
      }, 2000); 
      return () => clearInterval(interval);
    }
  }, [isLive]);

  return (
    <div className="dashboard">
      {/* --- UPDATED SIDEBAR --- */}
      <div 
        className={`sidebar ${sidebarOpen ? 'open' : ''}`}
        onMouseEnter={() => setSidebarOpen(true)}
        onMouseLeave={() => setSidebarOpen(false)}
      >
        <div className="sidebar-header">
          <Menu className="menu-icon" size={24} /> 
          <span className="sidebar-text">History</span>
        </div>
        
        <div className="history-list">
          {history.map(scanFolder => (
            <div key={scanFolder} onClick={() => loadHistoryItem(scanFolder)} className="history-item">
              <FileText className="file-icon" size={20} />
              <span className="sidebar-text">{scanFolder.replace('scan_', '')}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="content">
        <div className="header">
          <h1>📡 WiFi Sentinel Dashboard</h1>
          
          <div style={{display: 'flex', gap: '10px'}}>
            <button 
              className="toggle-btn" 
              style={{backgroundColor: '#2d3748', border: '1px solid #4a5568', cursor: data.scan_id ? 'pointer' : 'not-allowed', opacity: data.scan_id ? 1 : 0.5}}
              onClick={handleSetBaseline}
              disabled={!data.scan_id}
            >
              <Save size={16}/> Save as Baseline
            </button>

            <button 
              className={`toggle-btn ${isLive ? 'live' : 'paused'}`}
              onClick={() => setIsLive(!isLive)}
            >
              {isLive ? <><Pause size={16}/> Live Updates ON</> : <><Play size={16}/> PAUSED</>}
            </button>
          </div>
        </div>

        <div className="grid">
          <div className="panel">
            <h2><Terminal size={18}/> Live Terminal Output</h2>
            <pre className="terminal-text">{data.summary}</pre>
          </div>

          <div className="panel">
            <h2><ShieldAlert size={18}/> Vulnerability Report</h2>
            <pre className="report-text">{data.vulnerability}</pre>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
