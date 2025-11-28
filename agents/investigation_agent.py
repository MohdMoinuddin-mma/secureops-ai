"""
Investigation Agent - Direct Gemini API Version
Performs threat intelligence lookups and MITRE ATT&CK mapping
"""

import json
import google.generativeai as genai
from typing import Dict
from concurrent.futures import ThreadPoolExecutor
import sys
import os

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.threat_intel import ThreatIntelligence
from utils.mitre_mapper import MitreMapper

class InvestigationAgent:
    """
    Investigation Agent using direct Gemini API
    Performs parallel threat intelligence checks
    """
    
    def __init__(self, api_key: str):
        """Initialize with APIs"""
        
        # Initialize threat intelligence
        self.threat_intel = ThreatIntelligence()
        
        # Initialize MITRE mapper
        self.mitre_mapper = MitreMapper()
        
        # Configure Gemini for AI synthesis
        genai.configure(api_key=api_key)
        self.model = genai.GenerativeModel(
            'gemini-2.5-flash',
            generation_config={
                'temperature': 0.3,
                'max_output_tokens': 500
            }
        )
        
        print("✅ Investigation Agent initialized (Gemini 2.5 Flash)")
    
    def investigate_alert(self, alert: Dict) -> Dict:
        """
        Main investigation function - runs all checks in parallel
        """
        print(f"\n🔍 Investigating alert: {alert.get('alert_id')}")
        
        # Extract IOCs
        iocs = alert.get('iocs', {})
        ips = iocs.get('ips', [])
        domains = iocs.get('domains', [])
        
        # Results storage
        investigation_results = {
            "alert_id": alert.get('alert_id'),
            "ip_intelligence": [],
            "domain_intelligence": [],
            "mitre_mapping": {},
            "context_analysis": "",
            "investigation_summary": {},
            "timestamp": alert.get('timestamp')
        }
        
        # Run parallel investigations
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = []
            
            # Submit IP checks (limit to 5)
            for ip in ips[:5]:
                future = executor.submit(self.threat_intel.check_ip_reputation, ip)
                futures.append(('ip', ip, future))
            
            # Submit domain checks (limit to 5)
            for domain in domains[:5]:
                future = executor.submit(self.threat_intel.check_domain_reputation, domain)
                futures.append(('domain', domain, future))
            
            # Collect results
            for check_type, identifier, future in futures:
                try:
                    result = future.result(timeout=15)
                    if check_type == 'ip':
                        investigation_results['ip_intelligence'].append(result)
                    else:
                        investigation_results['domain_intelligence'].append(result)
                except Exception as e:
                    print(f"   ⚠️  Error checking {check_type} {identifier}: {e}")
        
        # Map to MITRE ATT&CK
        alert_type = alert.get('alert_type', 'Unknown')
        investigation_results['mitre_mapping'] = self.mitre_mapper.map_alert_to_mitre(alert_type)
        
        # Generate summary
        investigation_results['investigation_summary'] = self._generate_summary(investigation_results)
        
        # AI context synthesis (optional)
        try:
            investigation_results['context_analysis'] = self._synthesize_context(alert, investigation_results)
        except Exception as e:
            print(f"   ⚠️  AI synthesis skipped: {e}")
            investigation_results['context_analysis'] = "AI analysis unavailable"
        
        print(f"   ✅ Investigation complete")
        return investigation_results
    
    def _generate_summary(self, results: Dict) -> Dict:
        """Generate summary statistics"""
        malicious_ips = sum(1 for ip in results['ip_intelligence'] if ip.get('is_malicious', False))
        malicious_domains = sum(1 for d in results['domain_intelligence'] if d.get('is_malicious', False))
        
        total_ips = len(results['ip_intelligence'])
        total_domains = len(results['domain_intelligence'])
        
        # Calculate risk score
        risk_score = 0
        if total_ips > 0:
            risk_score += (malicious_ips / total_ips) * 40
        if total_domains > 0:
            risk_score += (malicious_domains / total_domains) * 40
        
        mitre_confidence = results.get('mitre_mapping', {}).get('confidence', 0)
        risk_score += (mitre_confidence / 100) * 20
        
        return {
            "total_ips_checked": total_ips,
            "malicious_ips": malicious_ips,
            "total_domains_checked": total_domains,
            "malicious_domains": malicious_domains,
            "risk_score": round(risk_score, 2),
            "mitre_technique": results.get('mitre_mapping', {}).get('technique_name', 'Unknown'),
            "mitre_tactic": results.get('mitre_mapping', {}).get('tactic', 'Unknown')
        }
    
    def _synthesize_context(self, alert: Dict, investigation: Dict) -> str:
        """Use AI to synthesize investigation context"""
        print("   🤖 Synthesizing investigation context with AI...")
        
        prompt = f"""You are a cybersecurity investigator. Analyze this threat intelligence and provide a brief 2-3 sentence assessment.

Alert Type: {alert.get('alert_type')}
Source IP: {alert.get('source_ip')}
Asset: {alert.get('asset')}

Investigation Findings:
- Malicious IPs: {investigation['investigation_summary']['malicious_ips']}/{investigation['investigation_summary']['total_ips_checked']}
- Malicious Domains: {investigation['investigation_summary']['malicious_domains']}/{investigation['investigation_summary']['total_domains_checked']}
- MITRE Technique: {investigation['mitre_mapping'].get('technique_name', 'Unknown')}
- MITRE Tactic: {investigation['mitre_mapping'].get('tactic', 'Unknown')}

Provide a concise analysis focusing on threat actor behavior and key risk indicators."""
        
        try:
            response = self.model.generate_content(prompt)
            return response.text.strip()
        except Exception as e:
            return f"AI synthesis failed: {str(e)}"


# Test
if __name__ == "__main__":
    from dotenv import load_dotenv
    
    load_dotenv()
    api_key = os.getenv("GEMINI_API_KEY")
    
    if not api_key:
        print("❌ GEMINI_API_KEY not found in .env file")
        exit(1)
    
    print("🧪 Testing Investigation Agent\n")
    print("="*70)
    
    agent = InvestigationAgent(api_key)
    
    test_alert = {
        "alert_id": "TEST-INV-001",
        "timestamp": "2025-11-25T14:30:00Z",
        "alert_type": "Brute Force Attack",
        "source_ip": "185.220.101.45",
        "destination_ip": "10.0.0.50",
        "user": "admin",
        "asset": "SRV-WEB-01",
        "raw_log": "Multiple failed SSH login attempts",
        "description": "Brute force from external IP",
        "iocs": {
            "ips": ["185.220.101.45", "10.0.0.50"],
            "domains": ["google.com"],
            "hashes": []
        }
    }
    
    results = agent.investigate_alert(test_alert)
    
    print("\n" + "="*70)
    print("📊 INVESTIGATION RESULTS")
    print("="*70)
    
    summary = results['investigation_summary']
    print(f"\nRisk Score: {summary['risk_score']}/100")
    print(f"Malicious IPs: {summary['malicious_ips']}/{summary['total_ips_checked']}")
    print(f"MITRE: {summary['mitre_technique']} ({summary['mitre_tactic']})")
    
    print("\n🌐 IP Intelligence:")
    for ip in results['ip_intelligence']:
        status = "🚨 MALICIOUS" if ip['is_malicious'] else "✅ Clean"
        print(f"   {ip['ip']}: {status} (Score: {ip['abuse_confidence_score']}/100)")
    
    print(f"\n🤖 AI Context:\n   {results['context_analysis']}")
    
    print("\n" + "="*70)
    print("✅ Investigation Agent test complete!")