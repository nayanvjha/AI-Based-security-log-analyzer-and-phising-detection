# 🚀 Quick Start Guide

## System Ready ✅

Your **Multi-Format Security Log Analyzer** with MITRE ATT&CK detection is ready!

## Start the Application

```powershell
python app.py
```

Then open your browser to: **http://127.0.0.1:5000/**

## Supported File Types

Upload any of these log formats:
- `.evtx` - Windows Event Logs
- `.csv` - CSV exports from SIEM
- `.json` - JSON logs (Sysmon, ELK)
- `.xml` - XML event logs
- `.txt` / `.log` - Plain text logs

## What You'll See

### 1. Threat Score (0-100)
- **0-9**: Normal activity
- **10-29**: Low risk
- **30-49**: Medium risk  
- **50-69**: High risk
- **70-100**: **Critical threat detected!** 🚨

### 2. MITRE ATT&CK Techniques
- Clickable badges linking to MITRE documentation
- Color-coded by severity (critical, high, medium, low)
- Shows attack tactics and event counts

### 3. Indicators of Compromise (IOCs)
Organized tabs showing:
- Suspicious processes (mimikatz, psexec, etc.)
- Malicious commands
- Registry persistence keys
- File paths
- IP addresses
- Domains
- Network ports

### 4. Attack Scenarios
Matched attack patterns with:
- Credential Dumping
- Lateral Movement
- Defense Evasion
- Persistence
- PowerShell Attacks

Each with **mitigation recommendations**!

### 5. Advanced Analysis Tabs
- **Timeline**: Interactive event visualization
- **Lateral Movement**: Attacker movement tracking
- **Persistence**: Backdoor detection
- **Credential Access**: Password dumping attempts

## Test with Real Attack Samples

Download the EVTX-ATTACK-SAMPLES repository:
```powershell
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git
```

Then upload any `.evtx` file from the repository to analyze known attack patterns!

### Recommended Test Files:
1. **Credential Dumping** - Upload files from `Credential Access/`
2. **Lateral Movement** - Upload files from `Lateral Movement/`
3. **Defense Evasion** - Upload log clearing samples
4. **Persistence** - Upload scheduled task samples

## Features Overview

✅ **5 Log Formats** - EVTX, CSV, JSON, XML, TXT  
✅ **35+ MITRE Techniques** - Across 9 attack tactics  
✅ **Multi-Factor Threat Scoring** - 0-100 severity scale  
✅ **8 IOC Categories** - Comprehensive indicator extraction  
✅ **Attack Pattern Matching** - Known scenario detection  
✅ **Interactive Timeline** - Zoom/pan event visualization  
✅ **Forensic Analysis** - Lateral movement, persistence, cred access  
✅ **Modern UI** - Responsive, color-coded, animated  

## System Architecture

```
Upload Log → Auto-Detect Format
    ↓
Parse & Normalize Events
    ↓
┌─────────────────────────┐
│   Attack Analysis       │
├─────────────────────────┤
│ • MITRE Mapping         │
│ • IOC Extraction        │
│ • Threat Scoring        │
│ • Pattern Matching      │
│ • ML Anomaly (optional) │
└─────────────────────────┘
    ↓
Rich Dashboard with Visualizations
```

## Need Help?

- **README**: Comprehensive documentation in [README.md](file:///d:/D_downloads/DSCI_hackathon-main/DSCI_hackathon-main/README.md)
- **Walkthrough**: Detailed implementation guide in walkthrough.md
- **Test Script**: Run `python test_system.py` to verify installation

---

**Ready to hunt threats!** 🛡️🔍
