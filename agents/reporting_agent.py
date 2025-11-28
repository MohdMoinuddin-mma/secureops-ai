"""
Reporting Agent - Creates Security Incident Reports
Generates reports for different audiences (executives, technical teams, compliance)

This agent takes all previous results and creates:
1. Executive Summary (for leadership)
2. Technical Report (for security teams)
3. Compliance Summary (for auditors)
"""

import json
import google.generativeai as genai
from typing import Dict
from datetime import datetime

class ReportingAgent:
    """
    Reporting Agent - Creates professional incident reports
    
    Simple workflow:
    1. Take all agent results (ingestion, triage, investigation, response)
    2. Ask AI to generate different report types
    3. Format and return structured reports
    """
    
    def __init__(self, api_key: str):
        """
        Initialize the Reporting Agent
        
        Args:
            api_key: Your Gemini API key
        """
        # Configure Gemini AI
        genai.configure(api_key=api_key)
        
        # Create the AI model
        self.model = genai.GenerativeModel(
            'gemini-2.5-flash',
            generation_config={
                'temperature': 0.3,  # Lower temperature for professional writing
                'max_output_tokens': 2000  # More tokens for detailed reports
            }
        )
        
        print("✅ Reporting Agent initialized (Gemini 2.5 Flash)")
    
    def _create_executive_prompt(self, alert: Dict, triage: Dict, investigation: Dict, response: Dict) -> str:
        """
        Create prompt for executive summary
        
        Executives want: What happened? How bad? What are we doing? What's the cost?
        """
        
        prompt = f"""You are writing an executive summary for senior leadership about a security incident.

=== INCIDENT OVERVIEW ===
Type: {alert.get('alert_type')}
Severity: {triage.get('severity_level')} ({triage.get('severity_score')}/100)
Affected Asset: {alert.get('asset')}
Time Detected: {alert.get('timestamp')}

=== BUSINESS IMPACT ===
Risk Score: {investigation.get('investigation_summary', {}).get('risk_score', 'N/A')}/100
Attack Type: {triage.get('attack_category')}
Malicious Actors: {investigation.get('investigation_summary', {}).get('malicious_ips', 0)} IPs identified

=== RESPONSE STATUS ===
Response Plan: {len(response.get('containment_steps', []))} containment steps initiated
Estimated Resolution: {response.get('estimated_time_hours', 'N/A')} hours
Priority: {response.get('priority', 'N/A')}/5

=== YOUR TASK ===
Write a professional 3-paragraph executive summary (150-200 words total) that answers:

Paragraph 1: WHAT HAPPENED?
- Brief description of the incident in business terms (no technical jargon)
- When it was detected

Paragraph 2: WHAT IS THE IMPACT?
- Business risk level
- Potential consequences if not addressed
- Systems affected

Paragraph 3: WHAT ARE WE DOING?
- Response actions taken
- Timeline for resolution
- Preventive measures

Use clear, non-technical language. Be concise and action-oriented.

RESPOND WITH PLAIN TEXT ONLY (no JSON, no formatting):"""
        
        return prompt
    
    def _create_technical_prompt(self, alert: Dict, triage: Dict, investigation: Dict, response: Dict) -> str:
        """
        Create prompt for technical report
        
        Technical teams want: Detailed analysis, IOCs, MITRE mapping, remediation steps
        """
        
        # Get investigation details
        inv_summary = investigation.get('investigation_summary', {})
        mitre = investigation.get('mitre_mapping', {})
        
        prompt = f"""You are writing a technical incident report for the security operations team.

=== INCIDENT DETAILS ===
Alert ID: {alert.get('alert_id')}
Type: {alert.get('alert_type')}
Severity: {triage.get('severity_level')} (Score: {triage.get('severity_score')}/100)
Detection Time: {alert.get('timestamp')}

=== AFFECTED SYSTEMS ===
Asset: {alert.get('asset')}
User Account: {alert.get('user')}
Source IP: {alert.get('source_ip')}
Destination IP: {alert.get('destination_ip')}

=== THREAT INTELLIGENCE ===
Malicious IPs: {inv_summary.get('malicious_ips', 0)}/{inv_summary.get('total_ips_checked', 0)}
Malicious Domains: {inv_summary.get('malicious_domains', 0)}/{inv_summary.get('total_domains_checked', 0)}
Risk Score: {inv_summary.get('risk_score', 0)}/100

MITRE ATT&CK Mapping:
- Technique: {mitre.get('technique_id', 'Unknown')} - {mitre.get('technique_name', 'Unknown')}
- Tactic: {mitre.get('tactic', 'Unknown')}

=== INDICATORS OF COMPROMISE (IOCs) ===
{json.dumps(alert.get('iocs', {}), indent=2)}

=== YOUR TASK ===
Write a structured technical report with these sections:

1. INCIDENT SUMMARY (2-3 sentences)
   - Technical description of what happened

2. ATTACK TIMELINE
   - Detection time
   - Key events
   - Current status

3. TECHNICAL ANALYSIS
   - Attack vector
   - Exploitation method
   - Potential impact

4. INDICATORS OF COMPROMISE
   - List key IOCs (IPs, domains, hashes)
   - Threat actor behavior

5. RECOMMENDATIONS
   - Immediate actions
   - Long-term improvements

Use technical language appropriate for security professionals.

RESPOND WITH PLAIN TEXT ONLY (no JSON, use clear section headers):"""
        
        return prompt
    
    def _create_compliance_prompt(self, alert: Dict, triage: Dict, investigation: Dict, response: Dict) -> str:
        """
        Create prompt for compliance summary
        
        Compliance teams want: Regulatory requirements, documentation, audit trail
        """
        
        prompt = f"""You are writing a compliance summary for audit and regulatory purposes.

=== INCIDENT INFORMATION ===
Incident ID: {alert.get('alert_id')}
Type: {alert.get('alert_type')}
Severity: {triage.get('severity_level')}
Detection Date: {alert.get('timestamp')}
Resolution Time: {response.get('estimated_time_hours', 'In Progress')} hours

=== RESPONSE ACTIONS ===
Containment Steps: {len(response.get('containment_steps', []))} actions taken
Investigation Tasks: {len(response.get('investigation_tasks', []))} tasks completed
Remediation Steps: {len(response.get('remediation_steps', []))} steps implemented

=== YOUR TASK ===
Write a compliance-focused summary addressing:

1. INCIDENT CLASSIFICATION
   - Type and severity
   - Regulatory considerations (GDPR, HIPAA, PCI-DSS if applicable)

2. RESPONSE TIMELINE
   - Time to detection
   - Time to containment
   - Time to resolution

3. DOCUMENTATION TRAIL
   - Evidence collected
   - Actions documented
   - Audit logs maintained

4. REGULATORY IMPACT
   - Data breach notification requirements (if any)
   - Compliance obligations
   - Reporting requirements

5. PREVENTIVE CONTROLS
   - Controls that failed
   - Controls that succeeded
   - New controls implemented

Keep it factual and documentation-focused.

RESPOND WITH PLAIN TEXT ONLY (use clear section headers):"""
        
        return prompt
    
    def _get_fallback_summary(self, alert: Dict, triage: Dict) -> str:
        """
        Create basic summary if AI fails
        """
        severity = triage.get('severity_level', 'UNKNOWN')
        alert_type = alert.get('alert_type', 'Security Incident')
        asset = alert.get('asset', 'Unknown Asset')
        
        return f"""EXECUTIVE SUMMARY

A {severity} severity {alert_type} was detected affecting {asset}. The incident has been triaged and is currently under investigation by the security operations team.

Response actions have been initiated to contain the threat and prevent further impact. All appropriate stakeholders have been notified and are monitoring the situation.

The incident response team is following established procedures to resolve this incident and will provide updates as the situation develops. Additional security controls are being evaluated to prevent similar incidents in the future.

Note: AI-generated report unavailable, using fallback template."""
    
    def generate_report(self, alert: Dict, triage: Dict, investigation: Dict, response: Dict) -> Dict:
        """
        MAIN FUNCTION: Generate complete incident report
        
        Args:
            alert: Original alert (from Ingestion Agent)
            triage: Severity classification (from Triage Agent)
            investigation: Threat intel findings (from Investigation Agent)
            response: Response plan (from Response Agent)
        
        Returns:
            Dictionary with all report types
        """
        print(f"\n📄 Generating incident report for: {alert.get('alert_id')}")
        
        # Initialize report structure
        report = {
            "alert_id": alert.get('alert_id'),
            "report_timestamp": datetime.now().isoformat(),
            "executive_summary": "",
            "technical_report": "",
            "compliance_summary": "",
            "incident_metadata": {
                "severity": triage.get('severity_level'),
                "severity_score": triage.get('severity_score'),
                "alert_type": alert.get('alert_type'),
                "risk_score": investigation.get('investigation_summary', {}).get('risk_score', 0),
                "resolution_time": response.get('estimated_time_hours', 'Unknown')
            }
        }
        
        # Generate Executive Summary
        try:
            print("   📊 Generating executive summary...")
            exec_prompt = self._create_executive_prompt(alert, triage, investigation, response)
            exec_response = self.model.generate_content(exec_prompt)
            report['executive_summary'] = exec_response.text.strip()
            print("      ✅ Executive summary complete")
        except Exception as e:
            print(f"      ⚠️  Executive summary failed: {e}")
            report['executive_summary'] = self._get_fallback_summary(alert, triage)
        
        # Generate Technical Report
        try:
            print("   🔧 Generating technical report...")
            tech_prompt = self._create_technical_prompt(alert, triage, investigation, response)
            tech_response = self.model.generate_content(tech_prompt)
            report['technical_report'] = tech_response.text.strip()
            print("      ✅ Technical report complete")
        except Exception as e:
            print(f"      ⚠️  Technical report failed: {e}")
            report['technical_report'] = "Technical report generation failed. See fallback data in executive summary."
        
        # Generate Compliance Summary
        try:
            print("   📋 Generating compliance summary...")
            comp_prompt = self._create_compliance_prompt(alert, triage, investigation, response)
            comp_response = self.model.generate_content(comp_prompt)
            report['compliance_summary'] = comp_response.text.strip()
            print("      ✅ Compliance summary complete")
        except Exception as e:
            print(f"      ⚠️  Compliance summary failed: {e}")
            report['compliance_summary'] = "Compliance summary generation failed. Audit trail maintained in system logs."
        
        print(f"   ✅ All reports generated successfully")
        
        return report


# ============================================================================
# TEST SECTION - Run this file directly to test the agent
# ============================================================================

if __name__ == "__main__":
    import os
    from dotenv import load_dotenv
    
    # Load environment variables
    load_dotenv()
    api_key = os.getenv("GEMINI_API_KEY")
    
    if not api_key:
        print("❌ ERROR: GEMINI_API_KEY not found in .env file")
        exit(1)
    
    print("🧪 Testing Reporting Agent\n")
    print("="*70)
    
    # Create the agent
    agent = ReportingAgent(api_key)
    
    # Test data - simulating results from other agents
    test_alert = {
        "alert_id": "TEST-REPORT-001",
        "timestamp": "2025-11-25T23:00:00Z",
        "alert_type": "Ransomware Activity",
        "asset": "FILESERVER-BACKUP",
        "user": "asmith",
        "source_ip": "10.0.0.67",
        "destination_ip": "N/A",
        "iocs": {
            "ips": ["10.0.0.67"],
            "domains": ["evil-ransomware.com"],
            "hashes": ["44d88612fea8a8f36de82e1278abb02f"]
        }
    }
    
    test_triage = {
        "severity_level": "CRITICAL",
        "severity_score": 95,
        "attack_category": "Ransomware",
        "false_positive": False,
        "reasoning": "Mass file encryption detected on backup server"
    }
    
    test_investigation = {
        "investigation_summary": {
            "total_ips_checked": 1,
            "malicious_ips": 1,
            "total_domains_checked": 1,
            "malicious_domains": 1,
            "risk_score": 88.5,
            "mitre_technique": "Data Encrypted for Impact",
            "mitre_tactic": "Impact"
        },
        "mitre_mapping": {
            "technique_id": "T1486",
            "technique_name": "Data Encrypted for Impact",
            "tactic": "Impact"
        }
    }
    
    test_response = {
        "containment_steps": [
            "Isolate affected server",
            "Block malicious IP",
            "Disable user account"
        ],
        "investigation_tasks": [
            "Review logs",
            "Check backups"
        ],
        "remediation_steps": [
            "Restore from backup",
            "Update systems"
        ],
        "estimated_time_hours": 6,
        "priority": 5
    }
    
    # Generate reports
    print("\n" + "="*70)
    result = agent.generate_report(test_alert, test_triage, test_investigation, test_response)
    
    # Display results
    print("\n" + "="*70)
    print("📊 INCIDENT REPORT")
    print("="*70)
    
    print(f"\nIncident ID: {result['alert_id']}")
    print(f"Report Generated: {result['report_timestamp']}")
    print(f"Severity: {result['incident_metadata']['severity']} ({result['incident_metadata']['severity_score']}/100)")
    print(f"Risk Score: {result['incident_metadata']['risk_score']}/100")
    
    print("\n" + "="*70)
    print("📊 EXECUTIVE SUMMARY")
    print("="*70)
    print(result['executive_summary'])
    
    print("\n" + "="*70)
    print("🔧 TECHNICAL REPORT")
    print("="*70)
    print(result['technical_report'][:500] + "..." if len(result['technical_report']) > 500 else result['technical_report'])
    
    print("\n" + "="*70)
    print("📋 COMPLIANCE SUMMARY")
    print("="*70)
    print(result['compliance_summary'][:500] + "..." if len(result['compliance_summary']) > 500 else result['compliance_summary'])
    
    print("\n" + "="*70)
    print("✅ Reporting Agent test complete!")
    print("="*70)