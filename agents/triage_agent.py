"""
Triage Agent - Direct Gemini API Version
Uses Gemini directly for AI-powered alert classification
"""

import json
import google.generativeai as genai
from typing import Dict
import os

class TriageAgent:
    """
    Triage Agent using direct Gemini API
    Classifies alert severity with AI
    """
    
    def __init__(self, api_key: str):
        """Initialize with Gemini API"""
        
        # Configure Gemini
        genai.configure(api_key=api_key)
        
        # Create model
        self.model = genai.GenerativeModel(
            'gemini-2.5-flash',
            generation_config={
                'temperature': 0.3,
                'max_output_tokens': 1000
            }
        )
        
        print("✅ Triage Agent initialized (Gemini 2.5 Flash)")
    
    def _create_prompt(self, alert: Dict) -> str:
        """Create complete prompt with system instructions"""
        
        return f"""You are an expert cybersecurity analyst performing alert triage.

SEVERITY SCALE:
- CRITICAL (90-100): Active breach, ransomware, data exfiltration, root compromise
- HIGH (70-89): Successful brute force, malware execution, privilege escalation
- MEDIUM (40-69): Suspicious activity, phishing attempts, port scans
- LOW (0-39): False positives, routine events, informational alerts

ANALYZE THIS SECURITY ALERT:

Alert ID: {alert.get('alert_id')}
Type: {alert.get('alert_type')}
Source IP: {alert.get('source_ip')}
Destination IP: {alert.get('destination_ip')}
User: {alert.get('user')}
Asset: {alert.get('asset')}
Raw Log: {alert.get('raw_log')}
Description: {alert.get('description')}
IOCs: {json.dumps(alert.get('iocs', {}))}

RESPOND WITH VALID JSON ONLY (no markdown, no additional text):
{{
  "severity_score": <number 0-100>,
  "severity_level": "<CRITICAL|HIGH|MEDIUM|LOW>",
  "false_positive": <true|false>,
  "false_positive_confidence": <number 0-100>,
  "attack_category": "<category>",
  "reasoning": "<2-3 sentences explaining your analysis>",
  "recommended_action": "<specific immediate action to take>"
}}"""
    
    def _parse_response(self, response_text: str) -> Dict:
        """Extract JSON from response"""
        try:
            # Try direct parsing
            return json.loads(response_text)
        except json.JSONDecodeError:
            # Extract from markdown code blocks
            if "```json" in response_text:
                json_text = response_text.split("```json")[1].split("```")[0].strip()
            elif "```" in response_text:
                json_text = response_text.split("```")[1].split("```")[0].strip()
            else:
                # Find JSON object in text
                start = response_text.find("{")
                end = response_text.rfind("}") + 1
                if start != -1 and end > start:
                    json_text = response_text[start:end]
                else:
                    raise ValueError("No JSON found in response")
            
            return json.loads(json_text)
    
    def classify_alert(self, alert: Dict) -> Dict:
        """
        Main function: Classify alert using AI
        
        Input: Normalized alert from Ingestion Agent
        Output: Triage results with severity classification
        """
        print(f"\n🤖 AI analyzing alert: {alert.get('alert_id')}")
        
        try:
            # Create prompt
            prompt = self._create_prompt(alert)
            
            # Call Gemini API
            response = self.model.generate_content(prompt)
            
            # Parse response
            ai_analysis = self._parse_response(response.text)
            
            # Add metadata
            ai_analysis['alert_id'] = alert.get('alert_id')
            ai_analysis['original_alert'] = alert
            
            # Ensure severity level matches score
            score = ai_analysis.get('severity_score', 50)
            if score >= 90:
                ai_analysis['severity_level'] = 'CRITICAL'
            elif score >= 70:
                ai_analysis['severity_level'] = 'HIGH'
            elif score >= 40:
                ai_analysis['severity_level'] = 'MEDIUM'
            else:
                ai_analysis['severity_level'] = 'LOW'
            
            print(f"   ✅ Severity: {ai_analysis['severity_level']} (Score: {score})")
            print(f"   ✅ False Positive: {ai_analysis.get('false_positive', False)}")
            
            return ai_analysis
            
        except Exception as e:
            print(f"   ❌ AI analysis error: {e}")
            
            # Fallback to rule-based classification
            severity_map = {
                'Ransomware Activity': (95, 'CRITICAL'),
                'Data Exfiltration': (90, 'CRITICAL'),
                'Malware Detection': (85, 'HIGH'),
                'Brute Force Attack': (75, 'HIGH'),
                'Phishing Attempt': (60, 'MEDIUM'),
                'Port Scanning': (30, 'LOW')
            }
            
            alert_type = alert.get('alert_type', 'Unknown')
            score, level = severity_map.get(alert_type, (50, 'MEDIUM'))
            
            return {
                "alert_id": alert.get('alert_id'),
                "severity_score": score,
                "severity_level": level,
                "false_positive": False,
                "false_positive_confidence": 0,
                "attack_category": alert_type,
                "reasoning": f"AI analysis failed: {str(e)}. Using rule-based classification.",
                "recommended_action": "Manual review required - AI unavailable",
                "error": str(e),
                "original_alert": alert
            }


# Test
if __name__ == "__main__":
    from dotenv import load_dotenv
    
    load_dotenv()
    api_key = os.getenv("GEMINI_API_KEY")
    
    if not api_key:
        print("❌ GEMINI_API_KEY not found in .env file")
        exit(1)
    
    print("🧪 Testing Triage Agent\n")
    print("="*70)
    
    agent = TriageAgent(api_key)
    
    test_alert = {
        "alert_id": "TEST-002",
        "timestamp": "2025-11-25T19:30:00Z",
        "alert_type": "Ransomware Activity",
        "source_ip": "10.0.0.67",
        "destination_ip": "N/A",
        "user": "asmith",
        "asset": "FILESERVER-BACKUP",
        "raw_log": "Mass file encryption detected. 4,200 files renamed with .locked extension.",
        "description": "Ransomware encryption on backup server",
        "iocs": {"ips": ["10.0.0.67"], "domains": [], "hashes": ["44d88612fea8a8f36de82e1278abb02f"]}
    }
    
    result = agent.classify_alert(test_alert)
    
    print("\n" + "="*70)
    print("📊 TRIAGE RESULT:")
    print("="*70)
    print(f"Severity: {result['severity_level']} ({result['severity_score']}/100)")
    print(f"False Positive: {result['false_positive']}")
    print(f"Category: {result['attack_category']}")
    print(f"Reasoning: {result['reasoning']}")
    print(f"Action: {result['recommended_action']}")
    print("\n" + "="*70)
    print("✅ Triage Agent test complete!")