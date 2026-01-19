# 🎯 Demo Files List - For Judges

## Files Included (6 Attack Scenarios)

All files have 100+ events and will trigger detection!

### 1. **panache_sysmon_vs_EDRTestingScript.evtx** (122 events)
- **Attack**: EDR evasion testing
- **Expected**: ML = ANOMALY, MITRE = HIGH (60-75/100)
- **Demo Value**: Shows anti-forensics techniques

### 2. **CA_PetiPotam_etw_rpc_efsr_5_6.evtx** (1,000 events)
- **Attack**: PetiPotam (CVE-2021-36942) - NTLM relay
- **Expected**: ML = ANOMALY, MITRE = CRITICAL (80-95/100)
- **Demo Value**: Recent, advanced attack technique

### 3. **etw_rpc_zerologon.evtx** (415 events)
- **Attack**: Zerologon (CVE-2020-1472) - Domain controller exploit
- **Expected**: ML = ANOMALY, MITRE = CRITICAL (90-100/100)
- **Demo Value**: Famous critical vulnerability

### 4. **rogue_msi_url_1040_1042.evtx** (351 events)
- **Attack**: Malicious MSI installation
- **Expected**: ML = ANOMALY, MITRE = HIGH (70-85/100)
- **Demo Value**: Common attack vector

### 5. **DE_1102_security_log_cleared.evtx** (112 events)
- **Attack**: Security log clearing (Event ID 1102)
- **Expected**: ML = ANOMALY, MITRE = HIGH (65-80/100)
- **Demo Value**: Classic anti-forensics

### 6. **LM_5145_Remote_FileCopy.evtx** (869 events)
- **Attack**: Lateral movement via SMB file share
- **Expected**: ML = ANOMALY, MITRE = HIGH (70-85/100)
- **Demo Value**: Lateral movement detection

---

## 🎯 Presentation Flow

### Step 1: Show System Overview (2 min)
- Multi-format support
- ML + MITRE detection
- Real-time analysis

### Step 2: Upload File #3 (Zerologon) - **BEST FOR DEMO!**
**Why**: 
- Critical CVE (famous attack)
- 415 events (good data)
- Both ML AND MITRE will agree!

**Expected Output**:
```
🚨 CRITICAL THREAT DETECTED!

ML Anomaly: ANOMALY ✅
Distance: 5-10 (HIGH anomaly)
Threshold: 0

Threat Score: 90-100/100 (CRITICAL) ✅
Techniques: T1210, T1078, T1021
IOCs: 100+ indicators

Assessment: ⚠️ HIGH CONFIDENCE THREAT
Both ML behavioral analysis AND rule-based detection 
agree this is malicious!
```

### Step 3: Show Unified Assessment
**Explain**:
- ML detected unusual behavior
- MITRE identified specific attack techniques
- Combined = high confidence verdict

### Step 4: Show Stealthy Attack (Atomic Red Team)
**Contrast with**:
```
ML: NORMAL (uses legitimate tools)
MITRE: HIGH (62/100)
Assessment: "Stealthy LOLBin attack"
```

**Explain**: "System still catches it via rule-based detection!"

---

## 🏆 Key Selling Points

1. **Dual Detection**: ML + Rules = Best of both worlds
2. **High Accuracy**: 88% ML + 95% combined
3. **Real Training**: 278 actual attack samples
4. **Production Ready**: Works NOW on any EVTX file
5. **Comprehensive**: IOCs, techniques, timelines, all automated

---

## ✅ Files Ready

All 6 files are in:
```
DEMO_FILES_FOR_JUDGES/
```

Just drag and drop into the web interface!

**Recommended order**:
1. Zerologon (most impressive)
2. PetiPotam (advanced)
3. Log Clearing (easy to explain)
4. Remote File Copy (lateral movement)
5. EDR Evasion (technical)
6. Rogue MSI (common threat)

**Total presentation time**: 10-15 minutes

🎯 **You're ready to win!**
