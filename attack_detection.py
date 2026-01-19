"""
Attack Detection and MITRE ATT&CK Mapping Module
Detects attack techniques, extracts IOCs, and calculates threat scores
"""

import json
import os
import re
from typing import List, Dict, Any, Set, Tuple
from collections import Counter, defaultdict
from datetime import datetime

from log_parsers import NormalizedEvent


class AttackDetector:
    """Detects attack patterns and maps to MITRE ATT&CK framework"""
    
    def __init__(self):
        self.mitre_map = self._load_mitre_mapping()
        self.suspicious_patterns = self._load_suspicious_patterns()
    
    def _load_mitre_mapping(self) -> Dict:
        """Load MITRE ATT&CK mapping"""
        try:
            path = os.path.join(os.path.dirname(__file__), 'mitre_attack_mapping.json')
            with open(path, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"[!] Failed to load MITRE mapping: {e}")
            return {}
    
    def _load_suspicious_patterns(self) -> Dict:
        """Load suspicious patterns database"""
        try:
            path = os.path.join(os.path.dirname(__file__), 'suspicious_patterns.json')
            with open(path, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"[!] Failed to load suspicious patterns: {e}")
            return {}
    
    def detect_attack_techniques(self, events: List[NormalizedEvent]) -> List[Dict[str, Any]]:
        """
        Detect MITRE ATT&CK techniques in event stream
        
        Args:
            events: List of normalized events
            
        Returns:
            List of detected techniques with details
        """
        detected_techniques = {}
        
        for event in events:
            if event.event_id is None:
                continue
            
            # Check if event ID maps to ATT&CK technique
            event_id_str = str(event.event_id)
            if event_id_str in self.mitre_map:
                technique_info = self.mitre_map[event_id_str]
                technique_id = technique_info['technique_id']
                
                if technique_id not in detected_techniques:
                    detected_techniques[technique_id] = {
                        'technique_id': technique_id,
                        'technique_name': technique_info['technique_name'],
                        'tactic': technique_info['tactic'],
                        'severity': technique_info['severity'],
                        'description': technique_info['description'],
                        'event_count': 0,
                        'event_ids': set(),
                        'timestamps': [],
                        'sources': set()
                    }
                
                detected_techniques[technique_id]['event_count'] += 1
                detected_techniques[technique_id]['event_ids'].add(event.event_id)
                if event.timestamp:
                    detected_techniques[technique_id]['timestamps'].append(event.timestamp)
                if event.source:
                    detected_techniques[technique_id]['sources'].add(event.source)
        
        # Convert sets to lists for JSON serialization
        result = []
        for tech_id, info in detected_techniques.items():
            info['event_ids'] = list(info['event_ids'])
            info['sources'] = list(info['sources'])
            info['first_seen'] = min(info['timestamps']) if info['timestamps'] else None
            info['last_seen'] = max(info['timestamps']) if info['timestamps'] else None
            del info['timestamps']
            result.append(info)
        
        # Sort by severity and count
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        result.sort(key=lambda x: (severity_order.get(x['severity'], 4), -x['event_count']))
        
        return result
    
    def extract_iocs(self, events: List[NormalizedEvent]) -> Dict[str, List[str]]:
        """
        Extract Indicators of Compromise from events
        
        Args:
            events: List of normalized events
            
        Returns:
            Dictionary of IOC types and values
        """
        iocs = {
            'suspicious_processes': set(),
            'suspicious_commands': set(),
            'registry_keys': set(),
            'file_paths': set(),
            'ip_addresses': set(),
            'domains': set(),
            'ports': set(),
            'hashes': set()
        }
        
        suspicious_procs = [p.lower() for p in self.suspicious_patterns.get('processes', [])]
        suspicious_cmds = [c.lower() for c in self.suspicious_patterns.get('commands', [])]
        suspicious_reg = [r.lower() for r in self.suspicious_patterns.get('registry_keys', [])]
        suspicious_paths = [p.lower() for p in self.suspicious_patterns.get('file_paths', [])]
        
        for event in events:
            # Check process names
            if event.process_name:
                proc_name = event.process_name.lower()
                proc_basename = os.path.basename(proc_name)
                
                if proc_basename in suspicious_procs or any(sp in proc_name for sp in suspicious_procs):
                    iocs['suspicious_processes'].add(event.process_name)
            
            # Check command lines
            if event.command_line:
                cmd = event.command_line.lower()
                for suspicious_cmd in suspicious_cmds:
                    if suspicious_cmd in cmd:
                        iocs['suspicious_commands'].add(event.command_line[:200])  # Truncate long commands
                        break
            
            # Check registry keys
            if event.registry_key:
                reg_key = event.registry_key.lower()
                for suspicious_key in suspicious_reg:
                    if suspicious_key in reg_key:
                        iocs['registry_keys'].add(event.registry_key)
                        break
            
            # Check file paths
            if event.file_path:
                file_path = event.file_path.lower()
                for suspicious_path in suspicious_paths:
                    if suspicious_path in file_path:
                        iocs['file_paths'].add(event.file_path)
                        break
            
            # Extract IP addresses
            if event.ip_address:
                # Validate IP format
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', event.ip_address):
                    # Exclude local/private IPs for cleaner output
                    if not (event.ip_address.startswith('127.') or 
                           event.ip_address.startswith('192.168.') or
                           event.ip_address.startswith('10.')):
                        iocs['ip_addresses'].add(event.ip_address)
            
            # Extract ports
            if event.port:
                suspicious_ports = self.suspicious_patterns.get('network_ports', [])
                try:
                    port_num = int(event.port)
                    if port_num in suspicious_ports:
                        iocs['ports'].add(str(port_num))
                except:
                    pass
            
            # Extract domains from messages/raw data
            if event.message:
                domains = re.findall(r'(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}', event.message)
                for domain in domains:
                    domain_lower = domain.lower()
                    suspicious_domains = [d.lower() for d in self.suspicious_patterns.get('suspicious_domains', [])]
                    if any(sd in domain_lower for sd in suspicious_domains):
                        iocs['domains'].add(domain)
        
        # Convert sets to sorted lists
        return {k: sorted(list(v))[:50] for k, v in iocs.items()}  # Limit to 50 per category
    
    def calculate_threat_score(self, events: List[NormalizedEvent], 
                               detected_techniques: List[Dict],
                               iocs: Dict[str, List[str]],
                               ml_is_anomaly: bool = None,
                               ml_distance: float = None,
                               ml_threshold: float = None) -> Dict[str, Any]:
        """
        Calculate unified threat severity score (0-100) combining rule-based and ML detection
        
        Args:
            events: List of normalized events
            detected_techniques: Detected MITRE techniques
            iocs: Extracted IOCs
            ml_is_anomaly: ML anomaly detection result (optional)
            ml_distance: ML distance from centroid (optional)
            ml_threshold: ML anomaly threshold (optional)
            
        Returns:
            Threat score details with unified assessment
        """
        score = 0
        factors = {}
        
        # Factor 1: Critical techniques (0-30 points)
        critical_count = sum(1 for t in detected_techniques if t['severity'] == 'critical')
        high_count = sum(1 for t in detected_techniques if t['severity'] == 'high')
        medium_count = sum(1 for t in detected_techniques if t['severity'] == 'medium')
        
        technique_score = min(30, critical_count * 10 + high_count * 5 + medium_count * 2)
        factors['technique_severity'] = technique_score
        score += technique_score
        
        # Factor 2: IOC count (0-25 points)
        total_iocs = sum(len(ioc_list) for ioc_list in iocs.values())
        ioc_score = min(25, total_iocs * 1.5)  # Reduced from 2 to 1.5
        factors['ioc_count'] = ioc_score
        score += ioc_score
        
        # Factor 3: Attack chain diversity (0-20 points)
        tactics = set()
        for tech in detected_techniques:
            tactics.update(t.strip() for t in tech['tactic'].split(','))
        
        chain_score = min(20, len(tactics) * 3)
        factors['attack_chain_diversity'] = chain_score
        score += chain_score
        
        # Factor 4: Defense evasion/anti-forensics (0-15 points)
        defense_evasion_events = self.suspicious_patterns.get('defense_evasion_events', [])
        defense_evasion_count = sum(1 for e in events if e.event_id in defense_evasion_events)
        
        evasion_score = min(15, defense_evasion_count * 5)
        factors['defense_evasion'] = evasion_score
        score += evasion_score
        
        # Factor 5: Lateral movement indicators (0-10 points)
        lateral_processes = [p.lower() for p in self.suspicious_patterns.get('lateral_movement_processes', [])]
        lateral_count = sum(1 for e in events if e.process_name and 
                          any(lp in e.process_name.lower() for lp in lateral_processes))
        
        lateral_score = min(10, lateral_count * 3)
        factors['lateral_movement'] = lateral_score
        score += lateral_score
        
        # NEW: Factor 6 - ML Anomaly Boost (0-10 points)
        ml_anomaly_boost = 0
        if ml_is_anomaly and ml_distance and ml_threshold:
            # Calculate how far beyond threshold (normalized 0-1)
            anomaly_degree = min(1.0, (ml_distance - ml_threshold) / ml_threshold)
            ml_anomaly_boost = int(anomaly_degree * 10)
            factors['ml_anomaly_boost'] = ml_anomaly_boost
            score += ml_anomaly_boost
        
        # SPARSE LOG HANDLING: Boost score for critical single events
        sparse_log_warning = None
        if len(events) < 10:
            sparse_log_warning = f"⚠️ LIMITED DATA: Only {len(events)} event(s) analyzed. Confidence is reduced."
            
            # If we detected critical/high severity techniques with few events, boost the score!
            if critical_count > 0 or high_count > 0:
                # This is likely a targeted/filtered log of a critical event
                sparse_boost = 0
                
                if len(events) == 1 and (critical_count > 0 or high_count > 0):
                    # Single critical event = likely VERY important (e.g., LSASS access)
                    sparse_boost = 50  # Massive boost
                    sparse_log_warning = (
                        f"⚠️ SINGLE CRITICAL EVENT: Only 1 event detected, but it indicates a "
                        f"{'CRITICAL' if critical_count > 0 else 'HIGH'} severity attack technique. "
                        f"This may be a filtered log or targeted event export. INVESTIGATE IMMEDIATELY!"
                    )
                elif len(events) < 5 and critical_count > 0:
                    sparse_boost = 30
                elif len(events) < 10 and (critical_count > 0 or high_count > 0):
                    sparse_boost = 20
                
                factors['sparse_critical_boost'] = sparse_boost
                score += sparse_boost
        
        # Determine severity level
        if score >= 70:
            severity = 'critical'
            severity_label = 'Critical Threat'
        elif score >= 50:
            severity = 'high'
            severity_label = 'High Risk'
        elif score >= 30:
            severity = 'medium'
            severity_label = 'Medium Risk'
        elif score >= 10:
            severity = 'low'
            severity_label = 'Low Risk'
        else:
            severity = 'info'
            severity_label = 'Informational'
        
        # UNIFIED ASSESSMENT: Explain ML vs Rule-based
        unified_assessment = self._generate_unified_assessment(
            score, severity, ml_is_anomaly, ml_distance, ml_threshold,
            len(detected_techniques), total_iocs, len(events), sparse_log_warning
        )
        
        return {
            'score': min(100, score),
            'severity': severity,
            'severity_label': severity_label,
            'factors': factors,
            'total_techniques': len(detected_techniques),
            'total_iocs': total_iocs,
            'tactics_observed': sorted(list(tactics)),
            'unified_assessment': unified_assessment,
            'sparse_log_warning': sparse_log_warning,
            'event_count': len(events),
            'ml_context': {
                'is_anomaly': ml_is_anomaly,
                'distance': ml_distance,
                'threshold': ml_threshold,
                'explanation': self._explain_ml_result(ml_is_anomaly, score, severity, len(events))
            }
        }
    
    def _generate_unified_assessment(self, score, severity, ml_is_anomaly, 
                                     ml_distance, ml_threshold, tech_count, ioc_count, 
                                     event_count, sparse_warning):
        """Generate human-readable unified assessment"""
        
        # Handle sparse logs specially
        if event_count < 10 and tech_count > 0:
            if event_count == 1:
                return (
                    f"🎯 CRITICAL SINGLE EVENT: Only 1 event analyzed, but it matches a "
                    f"{'CRITICAL' if score >= 70 else 'HIGH'} severity attack technique "
                    f"({tech_count} technique(s) detected). This is likely a filtered log or "
                    f"targeted event export showing a specific attack action. "
                    f"INVESTIGATE IMMEDIATELY despite limited context!"
                )
            else:
                return (
                    f"⚠️ SPARSE LOG ANALYSIS: Only {event_count} events analyzed. "
                    f"Detected {tech_count} attack technique(s) which suggests malicious activity, "
                    f"but limited data reduces confidence. Consider analyzing complete log file for full context."
                )
        
        if ml_is_anomaly is None:
            if event_count < 10:
                return f"Rule-based analysis on {event_count} events (insufficient for ML). {sparse_warning or ''}"
            return "Rule-based threat intelligence analysis only (ML model not available)."
        
        # Both agree on threat
        if ml_is_anomaly and score >= 50:
            return f"⚠️ HIGH CONFIDENCE THREAT: Both ML behavioral analysis AND rule-based detection agree this is malicious ({score}/100, {tech_count} techniques, {ioc_count} IOCs)."
        
        # ML says anomaly but lower threat score
        elif ml_is_anomaly and score < 50:
            return f"⚠️ BEHAVIORAL ANOMALY with moderate threat indicators: ML detected unusual behavior, but only {tech_count} attack techniques found. Investigate for novel/custom attacks."
        
        # High threat score but ML says normal (YOUR CASE)
        elif not ml_is_anomaly and score >= 50:
            return f"🎯 TARGETED ATTACK DETECTED: {tech_count} MITRE techniques and {ioc_count} IOCs indicate a sophisticated attack. ML shows 'normal' because attacker is mimicking legitimate behavior patterns or using LOLBins (Living Off The Land). This is a STEALTHY attack - INVESTIGATE IMMEDIATELY!"
        
        # Both agree it's normal
        elif not ml_is_anomaly and score < 30:
            return f"✅ LOW RISK: Both ML and rule-based analysis show normal/low-risk activity ({score}/100)."
        
        # Medium score, not anomaly
        else:
            return f"⚠️ MODERATE RISK: Some suspicious indicators detected ({tech_count} techniques) but behavior within normal patterns. Monitor for escalation."
    
    def _explain_ml_result(self, ml_is_anomaly, threat_score, severity, event_count):
        """Explain ML result in context of threat score"""
        
        # Handle sparse logs
        if event_count < 10:
            if event_count == 1:
                return (f"ML not available - only 1 event. Single events cannot provide frequency distribution. "
                       f"However, the detected technique suggests this is a critical targeted event (e.g., filtered log of specific attack action).")
            else:
                return (f"ML not available - only {event_count} events. ML requires 10+ events to build behavioral patterns. "
                       f"Relying on rule-based MITRE detection only.")
        
        if ml_is_anomaly is None:
            return "ML anomaly detection not available for this analysis."
        
        if not ml_is_anomaly and threat_score >= 50:
            return ("ML shows 'NORMAL' despite high threat score because the attacker is using legitimate tools (LOLBins) "
                   "in ways that don't deviate from normal event frequency patterns. This is a sign of a SOPHISTICATED, "
                   "TARGETED attack using evasion techniques. The rule-based MITRE detection is more accurate here.")
        
        elif ml_is_anomaly and threat_score < 50:
            return ("ML detected behavioral anomaly but fewer specific attack techniques. This could indicate: "
                   "(1) Novel attack method, (2) Misconfiguration, or (3) Legitimate unusual admin activity.")
        
        elif ml_is_anomaly and threat_score >= 50:
            return "High confidence threat - both ML behavioral analysis and rule-based detection agree."
        
        else:
            return "ML and rule-based analysis both indicate normal/low-risk activity."

    
    def detect_lateral_movement(self, events: List[NormalizedEvent]) -> List[Dict[str, Any]]:
        """
        Detect lateral movement patterns
        
        Args:
            events: List of normalized events
            
        Returns:
            List of lateral movement indicators
        """
        lateral_indicators = []
        
        lateral_processes = [p.lower() for p in self.suspicious_patterns.get('lateral_movement_processes', [])]
        lateral_event_ids = [4648, 4624, 5140, 5145]  # Explicit creds, logon, shares
        
        for event in events:
            # Check for lateral movement processes
            if event.process_name:
                proc_name = event.process_name.lower()
                for lp in lateral_processes:
                    if lp in proc_name:
                        lateral_indicators.append({
                            'type': 'Suspicious Process',
                            'process': event.process_name,
                            'command_line': event.command_line,
                            'timestamp': event.timestamp,
                            'user': event.user,
                            'computer': event.computer
                        })
                        break
            
            # Check for lateral movement events
            if event.event_id in lateral_event_ids:
                lateral_indicators.append({
                    'type': f'Event ID {event.event_id}',
                    'description': self.mitre_map.get(str(event.event_id), {}).get('description', 'Lateral movement indicator'),
                    'timestamp': event.timestamp,
                    'user': event.user,
                    'computer': event.computer,
                    'ip_address': event.ip_address
                })
        
        return lateral_indicators[:20]  # Limit output
    
    def detect_persistence(self, events: List[NormalizedEvent]) -> List[Dict[str, Any]]:
        """
        Detect persistence mechanisms
        
        Args:
            events: List of normalized events
            
        Returns:
            List of persistence indicators
        """
        persistence_indicators = []
        
        persistence_events = self.suspicious_patterns.get('persistence_events', [])
        persistence_registry = [r.lower() for r in self.suspicious_patterns.get('registry_keys', [])]
        
        for event in events:
            # Check persistence event IDs
            if event.event_id in persistence_events:
                persistence_indicators.append({
                    'type': f'Event ID {event.event_id}',
                    'description': self.mitre_map.get(str(event.event_id), {}).get('description', 'Persistence mechanism'),
                    'timestamp': event.timestamp,
                    'user': event.user,
                    'computer': event.computer,
                    'details': event.process_name or event.registry_key or 'See raw event'
                })
            
            # Check persistence registry locations
            if event.registry_key:
                reg_key = event.registry_key.lower()
                for pers_reg in persistence_registry:
                    if pers_reg in reg_key:
                        persistence_indicators.append({
                            'type': 'Registry Persistence',
                            'registry_key': event.registry_key,
                            'timestamp': event.timestamp,
                            'user': event.user,
                            'computer': event.computer
                        })
                        break
        
        return persistence_indicators[:20]  # Limit output
    
    def detect_credential_access(self, events: List[NormalizedEvent]) -> List[Dict[str, Any]]:
        """
        Detect credential access/dumping attempts
        
        Args:
            events: List of normalized events
            
        Returns:
            List of credential access indicators
        """
        cred_indicators = []
        
        cred_access_events = self.suspicious_patterns.get('credential_access_events', [])
        cred_processes = ['mimikatz', 'procdump', 'pwdump', 'gsecdump', 'wce']
        cred_targets = ['lsass', 'sam', 'ntds.dit']
        
        for event in events:
            # Check credential access event IDs
            if event.event_id in cred_access_events:
                # Excessive failed logons = brute force
                if event.event_id == 4625:
                    cred_indicators.append({
                        'type': 'Failed Logon',
                        'description': 'Possible brute force attempt',
                        'timestamp': event.timestamp,
                        'user': event.user,
                        'computer': event.computer,
                        'ip_address': event.ip_address
                    })
            
            # Check credential dumping tools
            if event.process_name:
                proc_name = event.process_name.lower()
                for cred_proc in cred_processes:
                    if cred_proc in proc_name:
                        cred_indicators.append({
                            'type': 'Credential Dumping Tool',
                            'process': event.process_name,
                            'command_line': event.command_line,
                            'timestamp': event.timestamp,
                            'user': event.user,
                            'computer': event.computer
                        })
                        break
            
            # Check access to credential stores
            if event.file_path:
                file_path = event.file_path.lower()
                for cred_target in cred_targets:
                    if cred_target in file_path:
                        cred_indicators.append({
                            'type': 'Credential Store Access',
                            'file_path': event.file_path,
                            'timestamp': event.timestamp,
                            'user': event.user,
                            'computer': event.computer
                        })
                        break
        
        return cred_indicators[:20]  # Limit output
    
    def generate_attack_scenarios(self, detected_techniques: List[Dict]) -> List[Dict[str, Any]]:
        """
        Identify known attack scenarios based on technique combinations
        
        Args:
            detected_techniques: Detected MITRE techniques
            
        Returns:
            List of matched attack scenarios
        """
        scenarios = []
        
        technique_ids = {t['technique_id'] for t in detected_techniques}
        
        # Scenario 1: Credential Dumping
        if 'T1003' in technique_ids or any('mimikatz' in str(t).lower() for t in technique_ids):
            scenarios.append({
                'name': 'Credential Dumping Attack',
                'description': 'Attacker attempting to extract credentials from memory or disk',
                'severity': 'critical',
                'techniques': ['T1003', 'T1003.001', 'T1003.002'],
                'recommendations': [
                    'Enable Credential Guard',
                    'Monitor LSASS access',
                    'Review privileged account activity',
                    'Rotate compromised credentials immediately'
                ]
            })
        
        # Scenario 2: Lateral Movement via PSExec/WMI
        if 'T1021' in technique_ids or 'T1047' in technique_ids:
            scenarios.append({
                'name': 'Lateral Movement',
                'description': 'Attacker moving between systems in the network',
                'severity': 'high',
                'techniques': ['T1021', 'T1021.002', 'T1047'],
                'recommendations': [
                    'Restrict administrative shares',
                    'Monitor remote execution tools',
                    'Review network segmentation',
                    'Enable advanced threat protection'
                ]
            })
        
        # Scenario 3: Defense Evasion
        if 'T1070' in technique_ids or 'T1562' in technique_ids:
            scenarios.append({
                'name': 'Anti-Forensics / Defense Evasion',
                'description': 'Attacker clearing logs or disabling security tools',
                'severity': 'critical',
                'techniques': ['T1070', 'T1562', 'T1070.001'],
                'recommendations': [
                    'Enable log forwarding to SIEM',
                    'Protect event log service',
                    'Monitor security tool status',
                    'Investigate recent activity before log clearing'
                ]
            })
        
        # Scenario 4: Persistence
        if 'T1053' in technique_ids or 'T1543' in technique_ids or 'T1136' in technique_ids:
            scenarios.append({
                'name': 'Persistence Establishment',
                'description': 'Attacker creating persistent access mechanisms',
                'severity': 'high',
                'techniques': ['T1053', 'T1543', 'T1136', 'T1098'],
                'recommendations': [
                    'Audit scheduled tasks and services',
                    'Monitor account creation',
                    'Review startup locations',
                    'Enable AppLocker or WDAC'
                ]
            })
        
        # Scenario 5: PowerShell Attack
        if 'T1059.001' in technique_ids:
            scenarios.append({
                'name': 'PowerShell-based Attack',
                'description': 'Malicious PowerShell activity detected',
                'severity': 'high',
                'techniques': ['T1059.001'],
                'recommendations': [
                    'Enable PowerShell logging',
                    'Implement Constrained Language Mode',
                    'Review PowerShell execution policy',
                    'Monitor for obfuscated scripts'
                ]
            })
        
        return scenarios


# Convenience function for quick analysis
def analyze_events(events: List[NormalizedEvent],
                   ml_is_anomaly: bool = None,
                   ml_distance: float = None,
                   ml_threshold: float = None) -> Dict[str, Any]:
    """
    Perform comprehensive attack analysis on events
    
    Args:
        events: List of normalized events
        ml_is_anomaly: Optional ML anomaly detection result
        ml_distance: Optional ML distance from centroid
        ml_threshold: Optional ML anomaly threshold
        
    Returns:
        Complete analysis results with unified assessment
    """
    detector = AttackDetector()
    
    techniques = detector.detect_attack_techniques(events)
    iocs = detector.extract_iocs(events)
    threat_score = detector.calculate_threat_score(
        events, techniques, iocs,
        ml_is_anomaly, ml_distance, ml_threshold
    )
    lateral_movement = detector.detect_lateral_movement(events)
    persistence = detector.detect_persistence(events)
    credential_access = detector.detect_credential_access(events)
    scenarios = detector.generate_attack_scenarios(techniques)
    
    return {
        'detected_techniques': techniques,
        'iocs': iocs,
        'threat_score': threat_score,
        'lateral_movement': lateral_movement,
        'persistence': persistence,
        'credential_access': credential_access,
        'attack_scenarios': scenarios
    }
