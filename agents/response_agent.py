"""
Response Agent - Generates Security Response Plans
Creates step-by-step action plans for incident response

This agent takes triage and investigation results and generates:
1. Containment steps (stop the attack)
2. Remediation steps (fix the problem)
3. Recovery steps (get back to normal)
"""

import json
import google.generativeai as genai
from typing import Dict

class ResponseAgent:
    """
    Response Agent - Creates actionable incident response plans
    
    Simple workflow:
    1. Take alert details + investigation results
    2. Ask AI to generate response plan
    3. Parse and return structured plan
    """
    
    def __init__(self, api_key: str):
        """
        Initialize the Response Agent
        
        Args:
            api_key: Your Gemini API key
        """
        # Configure Gemini AI
        genai.configure(api_key=api_key)
        
        # Create the AI model
        self.model = genai.GenerativeModel(
            'gemini-2.5-flash',
            generation_config={
                'temperature': 0.4,  # Slightly higher for creative solutions
                'max_output_tokens': 1500  # More tokens for detailed plans
            }
        )
        
        print("✅ Response Agent initialized (Gemini 2.5 Flash)")
    
    def _create_prompt(self, alert: Dict, triage_result: Dict, investigation_result: Dict) -> str:
        """
        Create a clear prompt for the AI
        
        This combines all the information the AI needs to make a good response plan
        """
        
        # Get key information
        severity = triage_result.get('severity_level', 'UNKNOWN')
        severity_score = triage_result.get('severity_score', 0)
        attack_category = triage_result.get('attack_category', 'Unknown')
        risk_score = investigation_result.get('investigation_summary', {}).get('risk_score', 0)
        mitre_technique = investigation_result.get('mitre_mapping', {}).get('technique_name', 'Unknown')
        
        prompt = f"""You are a cybersecurity incident responder. Create a detailed response plan for this security incident.

=== INCIDENT DETAILS ===
Alert Type: {alert.get('alert_type')}
Severity: {severity} (Score: {severity_score}/100)
Risk Score: {risk_score}/100
Attack Category: {attack_category}
MITRE Technique: {mitre_technique}

Affected System:
- Asset: {alert.get('asset')}
- User: {alert.get('user')}
- Source IP: {alert.get('source_ip')}
- Destination IP: {alert.get('destination_ip')}

Investigation Summary:
- Malicious IPs Found: {investigation_result.get('investigation_summary', {}).get('malicious_ips', 0)}
- Malicious Domains Found: {investigation_result.get('investigation_summary', {}).get('malicious_domains', 0)}

=== YOUR TASK ===
Create a comprehensive incident response plan with these sections:

1. IMMEDIATE CONTAINMENT (Stop the attack NOW)
   - List 3-5 urgent actions to contain the threat
   - Focus on isolation, blocking, and preventing spread

2. INVESTIGATION TASKS (Gather more information)
   - List 3-5 investigation steps
   - What logs to check, what to look for

3. REMEDIATION STEPS (Fix the problem)
   - List 3-5 steps to remove the threat and fix vulnerabilities
   - Include system hardening

4. RECOVERY STEPS (Return to normal operations)
   - List 2-3 steps to safely restore services
   - Include monitoring recommendations

5. PREVENTION (Stop this from happening again)
   - List 2-3 preventive measures

Also provide:
- Estimated resolution time (in hours)
- Required resources (team members, tools)
- Priority level (1-5, where 5 is highest)

RESPOND IN VALID JSON FORMAT ONLY:
{{
  "containment_steps": ["step 1", "step 2", ...],
  "investigation_tasks": ["task 1", "task 2", ...],
  "remediation_steps": ["step 1", "step 2", ...],
  "recovery_steps": ["step 1", "step 2", ...],
  "prevention_steps": ["step 1", "step 2", ...],
  "estimated_time_hours": <number>,
  "priority": <1-5>,
  "required_resources": ["resource 1", "resource 2", ...],
  "summary": "<one sentence summary of the response plan>"
}}"""
        
        return prompt
    
    def _parse_response(self, response_text: str) -> Dict:
        """
        Extract JSON from AI response
        
        The AI sometimes adds extra text, so we need to find the JSON part
        """
        try:
            # Try to parse directly
            return json.loads(response_text)
        except json.JSONDecodeError:
            # Look for JSON in markdown code blocks
            if "```json" in response_text:
                json_text = response_text.split("```json")[1].split("```")[0].strip()
            elif "```" in response_text:
                json_text = response_text.split("```")[1].split("```")[0].strip()
            else:
                # Find JSON object manually
                start = response_text.find("{")
                end = response_text.rfind("}") + 1
                if start != -1 and end > start:
                    json_text = response_text[start:end]
                else:
                    # If we can't find JSON, return a basic plan
                    return self._get_fallback_plan(response_text)
            
            return json.loads(json_text)
    
    def _get_fallback_plan(self, alert_type: str = "Security Incident") -> Dict:
        """
        Create a basic response plan if AI fails
        
        This ensures the agent always returns something useful
        """
        return {
            "containment_steps": [
                "Isolate affected system from network",
                "Block suspicious IP addresses at firewall",
                "Disable compromised user accounts",
                "Capture system state for forensics"
            ],
            "investigation_tasks": [
                "Review security logs for the past 24 hours",
                "Check for lateral movement to other systems",
                "Identify entry point and attack timeline",
                "Document all findings"
            ],
            "remediation_steps": [
                "Remove malicious files and processes",
                "Update and patch affected systems",
                "Reset credentials for affected accounts",
                "Scan for additional indicators of compromise"
            ],
            "recovery_steps": [
                "Restore system from clean backup if needed",
                "Reconnect to network with enhanced monitoring",
                "Verify system integrity before full restoration"
            ],
            "prevention_steps": [
                "Implement additional security controls",
                "Update security policies and procedures",
                "Provide security awareness training"
            ],
            "estimated_time_hours": 4,
            "priority": 3,
            "required_resources": [
                "SOC Analyst",
                "System Administrator",
                "Security Tools (SIEM, EDR)"
            ],
            "summary": f"Standard incident response plan for {alert_type}",
            "note": "AI-generated plan unavailable, using fallback template"
        }
    
    def generate_response_plan(self, alert: Dict, triage_result: Dict, investigation_result: Dict) -> Dict:
        """
        MAIN FUNCTION: Generate complete response plan
        
        Args:
            alert: The original alert (from Ingestion Agent)
            triage_result: Severity classification (from Triage Agent)
            investigation_result: Threat intel findings (from Investigation Agent)
        
        Returns:
            Dictionary with complete response plan
        """
        print(f"\n📋 Generating response plan for: {alert.get('alert_id')}")
        
        try:
            # Step 1: Create the prompt
            prompt = self._create_prompt(alert, triage_result, investigation_result)
            
            # Step 2: Ask AI to generate plan
            print("   🤖 AI generating response plan...")
            response = self.model.generate_content(prompt)
            
            # Step 3: Parse the response
            response_plan = self._parse_response(response.text)
            
            # Step 4: Add metadata
            response_plan['alert_id'] = alert.get('alert_id')
            response_plan['alert_type'] = alert.get('alert_type')
            response_plan['severity'] = triage_result.get('severity_level')
            
            print(f"   ✅ Response plan generated")
            print(f"      • {len(response_plan.get('containment_steps', []))} containment steps")
            print(f"      • {len(response_plan.get('remediation_steps', []))} remediation steps")
            print(f"      • Estimated time: {response_plan.get('estimated_time_hours', 'N/A')} hours")
            
            return response_plan
            
        except Exception as e:
            print(f"   ⚠️  AI plan generation failed: {e}")
            print("   📋 Using fallback response plan")
            
            # Use fallback plan
            fallback = self._get_fallback_plan(alert.get('alert_type', 'Security Incident'))
            fallback['alert_id'] = alert.get('alert_id')
            fallback['alert_type'] = alert.get('alert_type')
            fallback['severity'] = triage_result.get('severity_level', 'UNKNOWN')
            fallback['error'] = str(e)
            
            return fallback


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
    
    print("🧪 Testing Response Agent\n")
    print("="*70)
    
    # Create the agent
    agent = ResponseAgent(api_key)
    
    # Test with sample data
    test_alert = {
        "alert_id": "TEST-RESPONSE-001",
        "alert_type": "Ransomware Activity",
        "asset": "FILESERVER-BACKUP",
        "user": "asmith",
        "source_ip": "10.0.0.67",
        "destination_ip": "N/A"
    }
    
    test_triage = {
        "severity_level": "CRITICAL",
        "severity_score": 95,
        "attack_category": "Ransomware",
        "false_positive": False
    }
    
    test_investigation = {
        "investigation_summary": {
            "malicious_ips": 1,
            "malicious_domains": 1,
            "risk_score": 85.5,
            "mitre_technique": "Data Encrypted for Impact",
            "mitre_tactic": "Impact"
        },
        "mitre_mapping": {
            "technique_name": "Data Encrypted for Impact",
            "technique_id": "T1486"
        }
    }
    
    # Generate response plan
    print("\n" + "="*70)
    result = agent.generate_response_plan(test_alert, test_triage, test_investigation)
    
    # Display results in a nice format
    print("\n" + "="*70)
    print("📊 RESPONSE PLAN RESULTS")
    print("="*70)
    
    print(f"\n🎯 Summary: {result.get('summary', 'N/A')}")
    print(f"⏱️  Estimated Time: {result.get('estimated_time_hours', 'N/A')} hours")
    print(f"⚡ Priority: {result.get('priority', 'N/A')}/5")
    
    print("\n🛡️  CONTAINMENT STEPS:")
    for i, step in enumerate(result.get('containment_steps', []), 1):
        print(f"   {i}. {step}")
    
    print("\n🔍 INVESTIGATION TASKS:")
    for i, task in enumerate(result.get('investigation_tasks', []), 1):
        print(f"   {i}. {task}")
    
    print("\n🔧 REMEDIATION STEPS:")
    for i, step in enumerate(result.get('remediation_steps', []), 1):
        print(f"   {i}. {step}")
    
    print("\n♻️  RECOVERY STEPS:")
    for i, step in enumerate(result.get('recovery_steps', []), 1):
        print(f"   {i}. {step}")
    
    print("\n🚫 PREVENTION MEASURES:")
    for i, step in enumerate(result.get('prevention_steps', []), 1):
        print(f"   {i}. {step}")
    
    print("\n👥 REQUIRED RESOURCES:")
    for resource in result.get('required_resources', []):
        print(f"   • {resource}")
    
    print("\n" + "="*70)
    print("✅ Response Agent test complete!")
    print("="*70)