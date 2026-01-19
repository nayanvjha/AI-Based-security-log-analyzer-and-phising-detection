# Multi-Format Security Log Analyzer

Advanced threat detection system with MITRE ATT&CK mapping, multi-format log support, and ML-powered anomaly detection.

![Version](https://img.shields.io/badge/version-2.0-blue)
![Python](https://img.shields.io/badge/python-3.8+-green)
![License](https://img.shields.io/badge/license-GPL-orange)

## 🚀 Features

### Multi-Format Log Support
- **EVTX** - Windows Event Logs (native format)
- **CSV** - Exported logs from SIEM systems
- **JSON** - Sysmon JSON, ELK stack exports
- **XML** - Windows Event XML exports
- **TXT/LOG** - Plain text log files

### Advanced Threat Detection
- **MITRE ATT&CK Mapping** - Automatic detection of 50+ attack techniques
- **Threat Scoring** - Multi-factor severity assessment (0-100)
- **IOC Extraction** - Identify suspicious processes, commands, IPs, domains, file paths
- **Attack Scenarios** - Recognize known attack patterns:
  - Credential Dumping (Mimikatz)
  - Lateral Movement (PSExec, WMI)
  - Defense Evasion (Log clearing, AV disable)
  - Persistence Mechanisms
  - PowerShell Attacks

### Machine Learning
- **PCA-based Anomaly Detection** - Detects unusual behavior patterns
- **Behavioral Profiling** - Compares against trained normal baselines

### Forensic Analysis
- **Interactive Timeline** - Visualize event sequences
- **Lateral Movement Detection** - Track attacker movement between systems
- **Persistence Analysis** - Identify backdoors and persistence mechanisms
- **Credential Access** - Detect password dumping and brute force

### Rich Visualizations
- Threat score gauges with severity levels
- MITRE ATT&CK technique badges with links
- Tabbed IOC display (processes, commands, IPs, etc.)
- Attack scenario recommendations
- Event timeline with zoom/pan

## 📋 Prerequisites

- Python 3.8 or higher
- Windows (for EVTX parsing) or Linux/macOS (for other formats)

## 🔧 Installation

### 1. Clone or Download

```powershell
cd d:\D_downloads\DSCI_hackathon-main\DSCI_hackathon-main
```

### 2. Create Virtual Environment

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```powershell
pip install -r requirements.txt
```

**Dependencies:**
- Flask - Web framework
- python-evtx - EVTX parsing
- numpy - Numerical operations
- scikit-learn - ML models
- pandas - CSV parsing
- xmltodict - XML parsing
- python-dateutil - Date parsing

### 4. Verify Model File

Ensure `behavior_model.pkl` is present in the project root (required for ML anomaly detection).

## 🎯 Quick Start

### 1. Start the Application

```powershell
python app.py
```

The server will start on `http://127.0.0.1:5000/`

### 2. Upload a Log File

1. Open your browser to `http://127.0.0.1:5000/`
2. Click "Choose log file" and select:
   - Windows Event Log (`.evtx`)
   - CSV export (`.csv`)
   - JSON logs (`.json`)
   - XML export (`.xml`)
   - Text logs (`.txt`, `.log`)
3. Click "Upload & Analyze"

### 3. Review Results

The analysis will display:
- **Threat Score** - Overall severity (0-100)
- **ML Anomaly** - Behavioral deviation score
- **MITRE Techniques** - Detected attack techniques with severity
- **IOCs** - Suspicious indicators organized by type
- **Attack Scenarios** - Matched attack patterns with recommendations
- **Timeline** - Interactive event visualization
- **Advanced Tabs** - Lateral movement, persistence, credential access

## 📊 Testing with EVTX-ATTACK-SAMPLES

This project is designed to work with the [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) repository containing 200+ real attack scenarios.

### Download Sample Attack Logs

```powershell
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git
cd EVTX-ATTACK-SAMPLES
```

### Test with Known Attacks

1. **Credential Dumping**
   ```
   Upload: Credential Access/credential_dumping_*.evtx
   Expected: Detects T1003 (Credential Dumping), high threat score
   ```

2. **Lateral Movement**
   ```
   Upload: Lateral Movement/lateral_movement_*.evtx
   Expected: Detects T1021 (Remote Services), PSExec activity
   ```

3. **Defense Evasion**
   ```
   Upload: Defense Evasion/log_clearing_*.evtx
   Expected: Detects T1070 (Clear Logs), critical threat score
   ```

4. **Persistence**
   ```
   Upload: Persistence/scheduled_task_*.evtx
   Expected: Detects T1053 (Scheduled Task), persistence indicators
   ```

## 🔍 Understanding Results

### Threat Score Interpretation

- **0-9**: Informational - Normal activity
- **10-29**: Low Risk - Minor suspicious indicators
- **30-49**: Medium Risk - Multiple suspicious activities
- **50-69**: High Risk - Significant attack indicators
- **70-100**: Critical Threat - Active attack detected

### Severity Levels

- **Critical** (Red) - Immediate investigation required
- **High** (Orange) - High priority review
- **Medium** (Yellow) - Monitor and investigate
- **Low** (Blue) - Informational

### IOC Categories

- **Suspicious Processes** - Known attack tools (mimikatz, psexec)
- **Suspicious Commands** - Malicious command patterns
- **Registry Keys** - Persistence locations
- **File Paths** - Suspicious file access
- **IP Addresses** - External connections
- **Domains** - Suspicious domain resolutions
- **Ports** - High-risk network ports
- **Hashes** - File/process hashes

## 🏗️ Architecture

```
┌─────────────────┐
│  Frontend (UI)  │  Bootstrap 5, vis-timeline
├─────────────────┤
│  Flask Backend  │  app.py
├─────────────────┤
│ Log Parsers     │  log_parsers.py (5 formats)
├─────────────────┤
│ Attack Detection│  attack_detection.py
├─────────────────┤
│ MITRE Mapping   │  mitre_attack_mapping.json
├─────────────────┤
│ IOC Database    │  suspicious_patterns.json
├─────────────────┤
│ ML Anomaly      │  extract_behavior_from_evtx.py
└─────────────────┘
```

## 📁 Project Structure

```
DSCI_hackathon-main/
├── app.py                          # Flask web server
├── log_parsers.py                  # Multi-format parser
├── attack_detection.py             # MITRE ATT&CK detection
├── extract_behavior_from_evtx.py   # ML anomaly detection
├── mitre_attack_mapping.json       # Event ID → Technique mapping
├── suspicious_patterns.json        # IOC database
├── behavior_model.pkl              # Trained ML model
├── requirements.txt                # Dependencies
├── README.md                       # Documentation
├── templates/
│   └── index.html                  # Web UI
└── static/
    ├── app.js                      # Frontend logic
    └── styles.css                  # Styling
```

## 🎨 Supported Event Sources

### Windows Security Events
- Event ID 4624, 4625 - Logon/Failed Logon
- Event ID 4688 - Process Creation
- Event ID 4698 - Scheduled Task
- Event ID 4697, 7045 - Service Installation
- Event ID 1102, 104 - Log Clearing
- Event ID 5001, 5007 - Windows Defender

### Sysmon Events
- Event ID 1 - Process Creation
- Event ID 3 - Network Connection
- Event ID 7 - Image Loaded
- Event ID 8 - CreateRemoteThread
- Event ID 10 - Process Access
- Event ID 11 - File Created
- Event ID 12, 13 - Registry Modification
- Event ID 22 - DNS Query

## 🛡️ MITRE ATT&CK Coverage

Detects techniques across multiple tactics:
- **Initial Access** - T1078 (Valid Accounts)
- **Execution** - T1059 (Command Interpreter), T1053 (Scheduled Task)
- **Persistence** - T1136 (Create Account), T1543 (Windows Service)
- **Privilege Escalation** - T1055 (Process Injection)
- **Defense Evasion** - T1070 (Clear Logs), T1562 (Disable Tools)
- **Credential Access** - T1003 (Credential Dumping), T1110 (Brute Force)
- **Lateral Movement** - T1021 (Remote Services)
- **Collection** - T1005 (Local Data)
- **Command & Control** - T1071 (Application Layer Protocol)

## 🔬 Advanced Features

### Custom Attack Patterns

Edit `suspicious_patterns.json` to add custom IOCs:

```json
{
  "processes": ["custom_malware.exe"],
  "commands": ["custom_attack_command"],
  "network_ports": [9999]
}
```

### Export Format Support

Future versions will support:
- PDF forensic reports
- JSON export for SIEM integration
- CSV export for analysis

## 🐛 Troubleshooting

### ImportError: python-evtx

```powershell
pip install python-evtx
```

### No events detected

- Verify log file format is supported
- Check file is not corrupted
- Try a different log format

### ML model not available

- Ensure `behavior_model.pkl` is in project root
- Model is optional; attack detection will still work

## 🤝 Contributing

Built for DSCI Hackathon. Contributions welcome:
1. Fork the repository
2. Create feature branch
3. Submit pull request

## 📄 License

GNU General Public License v3.0

## 🙏 Acknowledgments

- **EVTX-ATTACK-SAMPLES** by [@sbousseaden](https://github.com/sbousseaden) - Attack scenario samples
- **MITRE ATT&CK** - Framework for adversary tactics and techniques
- **vis-timeline** - Timeline visualization library
- **Bootstrap** - UI framework

## 📞 Support

For issues or questions, please create an issue in the repository.

---

**Built with ❤️ for digital forensics and threat hunting**
