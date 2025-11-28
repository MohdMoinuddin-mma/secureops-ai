"""
Ingestion Agent - Extracts IOCs and normalizes security alerts
This is the first agent in the pipeline
"""

import re
import json
from datetime import datetime
from typing import Dict, List

class IngestionAgent:
    """
    The Ingestion Agent is responsible for:
    1. Reading raw security alerts
    2. Extracting IOCs (Indicators of Compromise): IPs, domains, file hashes
    3. Normalizing data into a standard format
    
    NOTE: This agent does NOT use AI - it uses regex patterns for extraction
    """
    
    def __init__(self, api_key: str = None):
        """
        Initialize the agent
        
        Args:
            api_key: Not used by this agent, but accepted for consistency
        """
        print("✅ Ingestion Agent initialized")
    
    def extract_ips(self, text: str) -> List[str]:
        """
        Extract IP addresses from text using regex
        Example: "IP 192.168.1.1 connected" → ["192.168.1.1"]
        """
        # Regex pattern for IPv4 addresses
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, text)
        
        # Remove duplicates and filter out invalid IPs
        valid_ips = []
        for ip in set(ips):
            # Basic validation: each octet should be 0-255
            octets = ip.split('.')
            if all(0 <= int(octet) <= 255 for octet in octets):
                valid_ips.append(ip)
        
        return valid_ips
    
    def extract_domains(self, text: str) -> List[str]:
        """
        Extract domain names from text using regex
        Example: "Visited evil.com" → ["evil.com"]
        """
        # Regex pattern for domains
        domain_pattern = r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\b'
        domains = re.findall(domain_pattern, text.lower())
        
        # Filter out common non-domain patterns
        filtered_domains = []
        for domain in set(domains):
            # Must have at least one dot and valid TLD
            if '.' in domain and len(domain.split('.')[-1]) >= 2:
                filtered_domains.append(domain)
        
        return filtered_domains
    
    def extract_hashes(self, text: str) -> List[str]:
        """
        Extract file hashes (MD5, SHA1, SHA256) from text
        Example: "Hash: 44d88612fea8a8f36de82e1278abb02f" → ["44d88612fea8a8f36de82e1278abb02f"]
        """
        hashes = []
        
        # MD5 (32 hex characters)
        md5_pattern = r'\b[a-fA-F0-9]{32}\b'
        hashes.extend(re.findall(md5_pattern, text))
        
        # SHA1 (40 hex characters)
        sha1_pattern = r'\b[a-fA-F0-9]{40}\b'
        hashes.extend(re.findall(sha1_pattern, text))
        
        # SHA256 (64 hex characters)
        sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
        hashes.extend(re.findall(sha256_pattern, text))
        
        # Remove duplicates and return
        return list(set(hashes))
    
    def process_alert(self, alert: Dict) -> Dict:
        """
        Main function: Process a raw alert and extract all IOCs
        
        Input: Raw alert dictionary
        Output: Normalized alert with extracted IOCs
        """
        print(f"\n🔍 Processing alert: {alert.get('alert_id', 'UNKNOWN')}")
        
        # Combine all text fields to search for IOCs
        search_text = " ".join([
            str(alert.get('raw_log', '')),
            str(alert.get('description', '')),
            str(alert.get('source_ip', '')),
            str(alert.get('destination_ip', ''))
        ])
        
        # Extract IOCs using regex
        ips = self.extract_ips(search_text)
        domains = self.extract_domains(search_text)
        hashes = self.extract_hashes(search_text)
        
        # Create normalized alert structure
        normalized_alert = {
            "alert_id": alert.get("alert_id", f"AL-{datetime.now().strftime('%Y%m%d%H%M%S')}"),
            "timestamp": alert.get("timestamp", datetime.now().isoformat()),
            "alert_type": alert.get("alert_type", "Unknown"),
            "severity": alert.get("severity", "UNKNOWN"),
            "source_ip": alert.get("source_ip", ""),
            "destination_ip": alert.get("destination_ip", ""),
            "user": alert.get("user", ""),
            "asset": alert.get("asset", ""),
            "raw_log": alert.get("raw_log", ""),
            "description": alert.get("description", ""),
            "iocs": {
                "ips": ips,
                "domains": domains,
                "hashes": hashes
            },
            "processed_at": datetime.now().isoformat()
        }
        
        print(f"   ✅ Extracted {len(ips)} IPs, {len(domains)} domains, {len(hashes)} hashes")
        
        return normalized_alert


# Test function
if __name__ == "__main__":
    """
    This runs when you execute: python agents/ingestion_agent.py
    It tests the agent with sample alerts
    """
    
    print("🧪 Testing Ingestion Agent\n")
    print("="*70)
    
    # Create the agent
    agent = IngestionAgent()
    
    # Test alert 1: Malware with hash
    print("\n1️⃣ Test Alert: Malware Detection")
    test_alert_1 = {
        "alert_id": "TEST-001",
        "timestamp": "2025-11-25T14:30:00Z",
        "alert_type": "Malware Detection",
        "severity": "HIGH",
        "source_ip": "185.220.101.45",
        "destination_ip": "10.0.0.50",
        "user": "admin",
        "asset": "SRV-WEB-01",
        "raw_log": "Malware detected from 185.220.101.45. File hash: 44d88612fea8a8f36de82e1278abb02f contacted evil-domain.com",
        "description": "Trojan attempting to contact C2 server"
    }
    
    result_1 = agent.process_alert(test_alert_1)
    print("\n📊 Extraction Results:")
    print(f"   IPs: {result_1['iocs']['ips']}")
    print(f"   Domains: {result_1['iocs']['domains']}")
    print(f"   Hashes: {result_1['iocs']['hashes']}")
    
    # Test alert 2: Brute force attack
    print("\n" + "="*70)
    print("\n2️⃣ Test Alert: Brute Force Attack")
    test_alert_2 = {
        "alert_id": "TEST-002",
        "timestamp": "2025-11-25T15:45:00Z",
        "alert_type": "Brute Force Attack",
        "severity": "MEDIUM",
        "source_ip": "203.0.113.42",
        "destination_ip": "192.168.1.100",
        "user": "root",
        "asset": "SSH-SERVER",
        "raw_log": "Multiple failed login attempts from 203.0.113.42 targeting 192.168.1.100",
        "description": "SSH brute force attempt detected"
    }
    
    result_2 = agent.process_alert(test_alert_2)
    print("\n📊 Extraction Results:")
    print(f"   IPs: {result_2['iocs']['ips']}")
    print(f"   Domains: {result_2['iocs']['domains']}")
    print(f"   Hashes: {result_2['iocs']['hashes']}")
    
    # Display full normalized structure
    print("\n" + "="*70)
    print("\n📄 Full Normalized Alert Structure:")
    print("="*70)
    print(json.dumps(result_1, indent=2))
    
    print("\n" + "="*70)
    print("✅ Ingestion Agent test complete!")
    print("="*70)