"""
Threat Intelligence API Wrapper
Integrates with AbuseIPDB and VirusTotal for threat lookups
"""

import os
import requests
import time
from typing import Dict, Optional
from dotenv import load_dotenv

load_dotenv()

class ThreatIntelligence:
    """
    Wrapper for threat intelligence APIs
    """
    
    def __init__(self):
        """Initialize API clients"""
        self.abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")
        self.virustotal_key = os.getenv("VIRUSTOTAL_API_KEY")
        
        # API endpoints
        self.abuseipdb_url = "https://api.abuseipdb.com/api/v2/check"
        self.virustotal_ip_url = "https://www.virustotal.com/api/v3/ip_addresses/{}"
        self.virustotal_domain_url = "https://www.virustotal.com/api/v3/domains/{}"
        
        # Cache to avoid duplicate API calls
        self.cache = {}
        
        print("✅ Threat Intelligence initialized")
    
    def check_ip_reputation(self, ip_address: str) -> Dict:
        """
        Check IP reputation using AbuseIPDB
        
        Returns:
        {
            "ip": "1.2.3.4",
            "is_malicious": True/False,
            "abuse_confidence_score": 0-100,
            "total_reports": 47,
            "country": "US",
            "usage_type": "Data Center/Hosting/Transit",
            "last_reported": "2025-11-20"
        }
        """
        # Check cache
        cache_key = f"ip_{ip_address}"
        if cache_key in self.cache:
            print(f"   📦 Using cached result for IP: {ip_address}")
            return self.cache[cache_key]
        
        if not self.abuseipdb_key:
            return self._get_fallback_ip_result(ip_address, "No API key")
        
        try:
            print(f"   🔍 Checking IP reputation: {ip_address}")
            
            headers = {
                'Key': self.abuseipdb_key,
                'Accept': 'application/json'
            }
            
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': ''
            }
            
            response = requests.get(
                self.abuseipdb_url,
                headers=headers,
                params=params,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json().get('data', {})
                
                result = {
                    "ip": ip_address,
                    "is_malicious": data.get('abuseConfidenceScore', 0) > 50,
                    "abuse_confidence_score": data.get('abuseConfidenceScore', 0),
                    "total_reports": data.get('totalReports', 0),
                    "country": data.get('countryCode', 'Unknown'),
                    "usage_type": data.get('usageType', 'Unknown'),
                    "last_reported": data.get('lastReportedAt', 'Never'),
                    "is_whitelisted": data.get('isWhitelisted', False)
                }
                
                # Cache result
                self.cache[cache_key] = result
                
                print(f"      ✅ Score: {result['abuse_confidence_score']}/100 | Reports: {result['total_reports']}")
                return result
            
            elif response.status_code == 429:
                print(f"      ⚠️  Rate limit reached for AbuseIPDB")
                return self._get_fallback_ip_result(ip_address, "Rate limit")
            
            else:
                print(f"      ❌ AbuseIPDB error: {response.status_code}")
                return self._get_fallback_ip_result(ip_address, f"API error: {response.status_code}")
        
        except Exception as e:
            print(f"      ❌ Exception checking IP: {e}")
            return self._get_fallback_ip_result(ip_address, str(e))
    
    def check_domain_reputation(self, domain: str) -> Dict:
        """
        Check domain reputation using VirusTotal
        
        Returns:
        {
            "domain": "evil.com",
            "is_malicious": True/False,
            "malicious_votes": 15,
            "reputation_score": -50,
            "categories": ["malware", "phishing"],
            "last_analysis_date": "2025-11-20"
        }
        """
        # Check cache
        cache_key = f"domain_{domain}"
        if cache_key in self.cache:
            print(f"   📦 Using cached result for domain: {domain}")
            return self.cache[cache_key]
        
        if not self.virustotal_key:
            return self._get_fallback_domain_result(domain, "No API key")
        
        try:
            print(f"   🔍 Checking domain reputation: {domain}")
            
            headers = {
                'x-apikey': self.virustotal_key
            }
            
            url = self.virustotal_domain_url.format(domain)
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json().get('data', {})
                attributes = data.get('attributes', {})
                stats = attributes.get('last_analysis_stats', {})
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                result = {
                    "domain": domain,
                    "is_malicious": malicious > 0,
                    "malicious_votes": malicious,
                    "suspicious_votes": suspicious,
                    "reputation_score": attributes.get('reputation', 0),
                    "categories": attributes.get('categories', {}).values() if attributes.get('categories') else [],
                    "last_analysis_date": attributes.get('last_analysis_date', 'Unknown')
                }
                
                # Cache result
                self.cache[cache_key] = result
                
                print(f"      ✅ Malicious votes: {malicious} | Reputation: {result['reputation_score']}")
                return result
            
            elif response.status_code == 429:
                print(f"      ⚠️  Rate limit reached for VirusTotal")
                return self._get_fallback_domain_result(domain, "Rate limit")
            
            elif response.status_code == 404:
                # Domain not in VirusTotal database
                result = {
                    "domain": domain,
                    "is_malicious": False,
                    "malicious_votes": 0,
                    "suspicious_votes": 0,
                    "reputation_score": 0,
                    "categories": [],
                    "last_analysis_date": "Not found in database"
                }
                self.cache[cache_key] = result
                return result
            
            else:
                print(f"      ❌ VirusTotal error: {response.status_code}")
                return self._get_fallback_domain_result(domain, f"API error: {response.status_code}")
        
        except Exception as e:
            print(f"      ❌ Exception checking domain: {e}")
            return self._get_fallback_domain_result(domain, str(e))
    
    def _get_fallback_ip_result(self, ip: str, error: str) -> Dict:
        """Fallback result when API fails"""
        return {
            "ip": ip,
            "is_malicious": False,
            "abuse_confidence_score": 0,
            "total_reports": 0,
            "country": "Unknown",
            "usage_type": "Unknown",
            "last_reported": "Never",
            "error": error,
            "is_whitelisted": False
        }
    
    def _get_fallback_domain_result(self, domain: str, error: str) -> Dict:
        """Fallback result when API fails"""
        return {
            "domain": domain,
            "is_malicious": False,
            "malicious_votes": 0,
            "suspicious_votes": 0,
            "reputation_score": 0,
            "categories": [],
            "last_analysis_date": "Unknown",
            "error": error
        }


# Test
if __name__ == "__main__":
    print("🧪 Testing Threat Intelligence APIs\n")
    
    intel = ThreatIntelligence()
    
    # Test malicious IP (known bad IP)
    print("\n1️⃣ Testing with known malicious IP:")
    result1 = intel.check_ip_reputation("185.220.101.45")
    print(f"   Result: {'🚨 MALICIOUS' if result1['is_malicious'] else '✅ Clean'}")
    
    # Test domain
    print("\n2️⃣ Testing domain lookup:")
    result2 = intel.check_domain_reputation("google.com")
    print(f"   Result: {'🚨 MALICIOUS' if result2['is_malicious'] else '✅ Clean'}")
    
    print("\n✅ Threat Intelligence test complete!")