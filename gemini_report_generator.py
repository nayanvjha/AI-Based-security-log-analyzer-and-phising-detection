"""
Gemini-Powered Forensic Report Generator
Generates comprehensive forensic auditing reports using Google's Gemini API
"""

from google import genai
from google.genai import types
from datetime import datetime
import json


class ForensicReportGenerator:
    """Generate high-quality forensic reports using Gemini AI"""
    
    def __init__(self, api_key):
        """Initialize the Gemini API client"""
        self.client = genai.Client(api_key=api_key)
        # Use gemini-3-flash-preview which works with this API key (confirmed via CLI testing)
        self.model_name = "gemini-3-flash-preview"
    
    def generate_report(self, analysis_data):
        """
        Generate a comprehensive forensic audit report
        
        Args:
            analysis_data (dict): Complete analysis results from threat detection
            
        Returns:
            dict: Structured report with sections
        """
        
        # Build comprehensive context for Gemini
        prompt = self._build_forensic_prompt(analysis_data)
        
        try:
            # Generate report using Gemini with thinking disabled for faster response
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    thinking_config=types.ThinkingConfig(thinking_budget=0)  # Disable thinking for speed
                )
            )
            report_text = response.text
            
            # Extract chart data from analysis
            chart_data = self._build_chart_data(analysis_data)
            
            # Structure the report
            report = {
                'generated_at': datetime.now().isoformat(),
                'case_id': f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
                'report_text': report_text,
                'chart_data': chart_data,  # NEW: Chart data for visualizations
                'metadata': {
                    'log_format': analysis_data.get('log_format', 'Unknown'),
                    'total_events': analysis_data.get('total_events', 0),
                    'threat_score': analysis_data.get('threat_score', {}).get('score', 0),
                    'ml_detection': analysis_data.get('is_anomaly', False),
                    'techniques_detected': len(analysis_data.get('detected_techniques', []))
                }
            }
            
            return report
            
        except Exception as e:
            raise Exception(f"Failed to generate report: {str(e)}")
    
    def _build_chart_data(self, data):
        """Extract chart data for visualizations"""
        techniques = data.get('detected_techniques', [])
        iocs = data.get('iocs', {})
        threat_score_data = data.get('threat_score', {})
        
        # Count severity levels
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for tech in techniques:
            severity = tech.get('severity', 'LOW').upper()
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        # Count MITRE tactics
        tactic_counts = {}
        for tech in techniques:
            tactic = tech.get('tactic', 'Unknown')
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
        
        # IOC breakdown
        ioc_breakdown = {category: len(items) for category, items in iocs.items() if items}
        
        return {
            'threat_score': threat_score_data.get('score', 0),
            'severity_distribution': severity_counts,
            'tactic_distribution': tactic_counts,
            'ioc_breakdown': ioc_breakdown,
            'total_techniques': len(techniques),
            'ml_anomaly': data.get('is_anomaly', False),
            'total_iocs': sum(len(v) for v in iocs.values() if v),
            'top_techniques': [
                {'id': t.get('technique_id'), 'name': t.get('technique_name'), 'count': t.get('event_count', 0)}
                for t in sorted(techniques, key=lambda x: x.get('event_count', 0), reverse=True)[:10]
            ]
        }
    
    def _build_forensic_prompt(self, data):
        techniques = data.get('detected_techniques', [])
        iocs = data.get('iocs', {})
        attack_scenarios = data.get('attack_scenarios', [])
        lateral_movement = data.get('lateral_movement', [])
        persistence = data.get('persistence', [])
        credential_access = data.get('credential_access', [])
        threat_score = data.get('threat_score', {})  # FIX: Added missing variable
        
        prompt = f"""You are a senior cybersecurity forensic analyst tasked with creating a comprehensive forensic audit report based on a security log analysis.

**INVESTIGATION CONTEXT:**
- Log Format: {data.get('log_format', 'Unknown')}
- Total Events Analyzed: {data.get('total_events', 0)}
- Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- Threat Score: {threat_score.get('score', 0)}/100 ({threat_score.get('severity_label', 'Unknown')})
- ML Anomaly Detection: {'ANOMALY DETECTED' if data.get('is_anomaly') else 'NORMAL BEHAVIOR'}
- Distance from Normal: {data.get('distance', 'N/A')}

**THREAT INTELLIGENCE:**

MITRE ATT&CK Techniques Detected ({len(techniques)}):
"""
        
        # Add detected techniques
        for tech in techniques[:10]:  # Limit to top 10
            prompt += f"\n- {tech['technique_id']}: {tech['technique_name']} (Severity: {tech['severity']}, Events: {tech['event_count']})"
        
        # Add IOCs
        prompt += "\n\n**INDICATORS OF COMPROMISE (IOCs):**\n"
        total_iocs = sum(len(v) for v in iocs.values())
        prompt += f"Total IOCs: {total_iocs}\n"
        
        for category, items in iocs.items():
            if items and len(items) > 0:
                prompt += f"\n{category.replace('_', ' ').title()}: {len(items)} detected"
                # Add first few examples
                for item in items[:3]:
                    prompt += f"\n  - {item}"
        
        # Add attack scenarios
        if attack_scenarios:
            prompt += "\n\n**ATTACK SCENARIOS:**\n"
            for scenario in attack_scenarios:
                prompt += f"\n- {scenario['name']} (Severity: {scenario['severity']})"
                prompt += f"\n  Description: {scenario['description']}"
        
        # Add lateral movement
        if lateral_movement:
            prompt += f"\n\n**LATERAL MOVEMENT DETECTED:** {len(lateral_movement)} indicators"
            for lm in lateral_movement[:3]:
                prompt += f"\n- Type: {lm.get('type')}, Process: {lm.get('process', 'N/A')}"
        
        # Add persistence mechanisms
        if persistence:
            prompt += f"\n\n**PERSISTENCE MECHANISMS:** {len(persistence)} indicators"
            for p in persistence[:3]:
                prompt += f"\n- Type: {p.get('type')}, Details: {p.get('details', 'N/A')}"
        
        # Add credential access
        if credential_access:
            prompt += f"\n\n**CREDENTIAL ACCESS ATTEMPTS:** {len(credential_access)} indicators"
            for ca in credential_access[:3]:
                prompt += f"\n- Type: {ca.get('type')}, Process: {ca.get('process', 'N/A')}"
        
        # Add unified assessment if available
        if threat_score.get('unified_assessment'):
            prompt += f"\n\n**PRELIMINARY ASSESSMENT:**\n{threat_score['unified_assessment']}"
        
        # Request structured report
        prompt += """

**TASK:**
Generate a professional, high-quality forensic audit report with TABLES and STRUCTURED FORMAT:

# FORENSIC INVESTIGATION REPORT

## EXECUTIVE SUMMARY
[2-3 paragraph executive summary with key findings and threat level]

## THREAT OVERVIEW TABLE
Create a table with:
| Metric | Value | Severity |
|--------|-------|----------|
| Overall Threat Score | X/100 | [CRITICAL/HIGH/MEDIUM/LOW] |
| ML Anomaly Detection | [Yes/No] | [Status] |
| MITRE Techniques | X detected | [Level] |
| IOCs Found | X total | [Assessment] |

## MITRE ATT&CK TECHNIQUES DETECTED
Create a detailed table:
| Technique ID | Technique Name | Severity | Event Count | Description |
|--------------|----------------|----------|-------------|-------------|
[List each detected technique with full details]

## INDICATORS OF COMPROMISE (IOCs)
Present IOCs in category tables:

### Suspicious IPs
| IP Address | Event Count | Risk Level | Notes |
|------------|-------------|------------|-------|
[List IPs if found]

### Suspicious Processes
| Process Name | Path | Risk Level | Indicators |
|--------------|------|------------|------------|
[List processes if found]

### File Modifications
| File Path | Action | Risk Level | Details |
|-----------|--------|------------|---------|
[List files if found]

## ATTACK CHAIN ANALYSIS
If attack scenarios detected, create timeline table:
| Time/Stage | Activity | Technique | Impact |
|------------|----------|-----------|--------|
[Detailed attack progression]

## RISK ASSESSMENT
- **Immediate Risks:** [Bullet list]
- **Long-term Risks:** [Bullet list]  
- **Business Impact:** [Assessment]
- **Data Compromise Risk:** [CRITICAL/HIGH/MEDIUM/LOW]

## RECOMMENDATIONS

### 🔴 IMMEDIATE ACTIONS (0-24 hours)
1. [Action item]
2. [Action item]
3. [Action item]

### 🟡 SHORT-TERM ACTIONS (1-7 days)
1. [Action item]
2. [Action item]
3. [Action item]

### 🟢 LONG-TERM ACTIONS (1-3 months)
1. [Action item]
2. [Action item]
3. [Action item]

## INCIDENT CLASSIFICATION
**Classification:** [False Positive / Reconnaissance / Initial Compromise / Active Attack / APT]
**Confidence Level:** [High/Medium/Low]

## CONCLUSION
[Final assessment and next steps]

---
**Report Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

IMPORTANT: Use markdown tables (| syntax) for all structured data. Use severity indicators (CRITICAL, HIGH, MEDIUM, LOW) and emojis (🔴🟡🟢) where appropriate."""

        return prompt


def generate_forensic_report(analysis_data, api_key):
    """
    Convenience function to generate a forensic report
    
    Args:
        analysis_data (dict): Analysis results
        api_key (str): Gemini API key
        
    Returns:
        dict: Generated report
    """
    generator = ForensicReportGenerator(api_key)
    return generator.generate_report(analysis_data)
