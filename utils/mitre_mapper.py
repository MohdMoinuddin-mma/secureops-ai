"""
MITRE ATT&CK Mapper
Maps security alerts to MITRE ATT&CK framework tactics and techniques
"""

from typing import Dict, List

class MitreMapper:
    """
    Maps alert types to MITRE ATT&CK techniques
    https://attack.mitre.org/
    """
    
    def __init__(self):
        """Initialize with attack technique mappings"""
        
        # Alert type -> MITRE technique mapping
        self.mappings = {
            "Brute Force Attack": {
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "tactic": "Credential Access",
                "description": "Adversaries may use brute force techniques to gain access to accounts"
            },
            "Malware Detection": {
                "technique_id": "T1204",
                "technique_name": "User Execution",
                "tactic": "Execution",
                "description": "Adversaries may rely on user interaction to execute malicious code"
            },
            "Phishing Attempt": {
                "technique_id": "T1566",
                "technique_name": "Phishing",
                "tactic": "Initial Access",
                "description": "Adversaries send phishing messages to gain access to victim systems"
            },
            "DDoS Attack": {
                "technique_id": "T1498",
                "technique_name": "Network Denial of Service",
                "tactic": "Impact",
                "description": "Adversaries conduct DoS attacks to degrade or block service availability"
            },
            "Unauthorized Access": {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "tactic": "Defense Evasion",
                "description": "Adversaries obtain and abuse credentials of existing accounts"
            },
            "Data Exfiltration": {
                "technique_id": "T1041",
                "technique_name": "Exfiltration Over C2 Channel",
                "tactic": "Exfiltration",
                "description": "Adversaries steal data by exfiltrating it over an existing C2 channel"
            },
            "SQL Injection Attempt": {
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "description": "Adversaries exploit software vulnerabilities in Internet-facing systems"
            },
            "Privilege Escalation": {
                "technique_id": "T1068",
                "technique_name": "Exploitation for Privilege Escalation",
                "tactic": "Privilege Escalation",
                "description": "Adversaries exploit software vulnerabilities to elevate privileges"
            },
            "Ransomware Activity": {
                "technique_id": "T1486",
                "technique_name": "Data Encrypted for Impact",
                "tactic": "Impact",
                "description": "Adversaries encrypt data to disrupt availability and demand ransom"
            },
            "Port Scanning": {
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery",
                "tactic": "Discovery",
                "description": "Adversaries attempt to enumerate network services to find potential targets"
            },
            "Lateral Movement": {
                "technique_id": "T1021",
                "technique_name": "Remote Services",
                "tactic": "Lateral Movement",
                "description": "Adversaries use valid accounts to log into a remote service"
            },
            "Command and Control": {
                "technique_id": "T1071",
                "technique_name": "Application Layer Protocol",
                "tactic": "Command and Control",
                "description": "Adversaries communicate using application layer protocols to avoid detection"
            },
            "Suspicious Process": {
                "technique_id": "T1055",
                "technique_name": "Process Injection",
                "tactic": "Defense Evasion",
                "description": "Adversaries inject code into processes to evade defenses"
            },
            "File Manipulation": {
                "technique_id": "T1565",
                "technique_name": "Data Manipulation",
                "tactic": "Impact",
                "description": "Adversaries manipulate data to impact business processes"
            },
            "Credential Dumping": {
                "technique_id": "T1003",
                "technique_name": "OS Credential Dumping",
                "tactic": "Credential Access",
                "description": "Adversaries attempt to dump credentials to gain account credentials"
            }
        }
        
        print("✅ MITRE ATT&CK Mapper initialized with {} techniques".format(len(self.mappings)))
    
    def map_alert_to_mitre(self, alert_type: str, confidence: float = 100.0) -> Dict:
        """
        Map an alert type to MITRE ATT&CK technique
        
        Args:
            alert_type: The type of security alert
            confidence: Mapping confidence score (0-100)
        
        Returns:
            Dictionary with MITRE technique details
        """
        print(f"   🗺️  Mapping '{alert_type}' to MITRE ATT&CK")
        
        # Direct mapping
        if alert_type in self.mappings:
            technique = self.mappings[alert_type].copy()
            technique['confidence'] = confidence
            print(f"      ✅ Mapped to {technique['technique_id']}: {technique['technique_name']}")
            return technique
        
        # Fuzzy matching (simple keyword search)
        for mapped_type, technique in self.mappings.items():
            if any(word.lower() in alert_type.lower() for word in mapped_type.split()):
                result = technique.copy()
                result['confidence'] = confidence * 0.7  # Lower confidence for fuzzy match
                print(f"      ✅ Fuzzy matched to {result['technique_id']}: {result['technique_name']}")
                return result
        
        # No mapping found
        print(f"      ⚠️  No MITRE mapping found for '{alert_type}'")
        return {
            "technique_id": "Unknown",
            "technique_name": "Unknown",
            "tactic": "Unknown",
            "description": f"No MITRE mapping available for alert type: {alert_type}",
            "confidence": 0.0
        }
    
    def get_all_techniques(self) -> List[Dict]:
        """Get list of all mapped techniques"""
        return list(self.mappings.values())
    
    def get_techniques_by_tactic(self, tactic: str) -> List[Dict]:
        """Get all techniques for a specific tactic"""
        return [t for t in self.mappings.values() if t['tactic'].lower() == tactic.lower()]


# Test
if __name__ == "__main__":
    print("🧪 Testing MITRE ATT&CK Mapper\n")
    
    mapper = MitreMapper()
    
    # Test direct mapping
    print("\n1️⃣ Testing direct mapping:")
    result1 = mapper.map_alert_to_mitre("Brute Force Attack")
    print(f"   Tactic: {result1['tactic']}")
    print(f"   Technique: {result1['technique_id']} - {result1['technique_name']}")
    
    # Test fuzzy mapping
    print("\n2️⃣ Testing fuzzy matching:")
    result2 = mapper.map_alert_to_mitre("Ransomware Detected")
    
    # Test unknown
    print("\n3️⃣ Testing unknown alert type:")
    result3 = mapper.map_alert_to_mitre("Weird Custom Alert")
    
    print("\n✅ MITRE Mapper test complete!")
    