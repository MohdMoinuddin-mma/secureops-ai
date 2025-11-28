"""
Memory Agent - Stores and Retrieves Historical Incidents
Enables the system to learn from past incidents

This agent:
1. Stores complete incident details in JSON file
2. Finds similar past incidents
3. Provides "lessons learned" from history
4. Helps improve future responses
"""

import json
import os
from typing import Dict, List
from datetime import datetime

class MemoryAgent:
    """
    Memory Agent - The system's long-term memory
    
    Simple workflow:
    1. Store incident data in JSON file
    2. When needed, search for similar incidents
    3. Return relevant past cases for learning
    
    No AI needed - just smart file operations!
    """
    
    def __init__(self, storage_file: str = "data/historical_incidents.json"):
        """
        Initialize the Memory Agent
        
        Args:
            storage_file: Path to JSON file where incidents are stored
        """
        self.storage_file = storage_file
        
        # Create data directory if it doesn't exist
        os.makedirs(os.path.dirname(storage_file), exist_ok=True)
        
        # Load existing incidents or create new file
        self.incidents = self._load_incidents()
        
        print(f"✅ Memory Agent initialized")
        print(f"   📁 Storage: {storage_file}")
        print(f"   📊 Loaded {len(self.incidents)} historical incidents")
    
    def _load_incidents(self) -> List[Dict]:
        """
        Load incidents from JSON file
        
        Returns empty list if file doesn't exist yet
        """
        if os.path.exists(self.storage_file):
            try:
                with open(self.storage_file, 'r') as f:
                    return json.load(f)
            except json.JSONDecodeError:
                print(f"   ⚠️  Could not read {self.storage_file}, starting fresh")
                return []
        return []
    
    def _save_incidents(self):
        """
        Save all incidents to JSON file
        
        This writes the complete list to disk
        """
        try:
            with open(self.storage_file, 'w') as f:
                json.dump(self.incidents, f, indent=2, default=str)
            return True
        except Exception as e:
            print(f"   ❌ Error saving incidents: {e}")
            return False
    
    def store_incident(self, 
                      alert: Dict, 
                      triage: Dict, 
                      investigation: Dict, 
                      response: Dict, 
                      report: Dict) -> bool:
        """
        MAIN FUNCTION: Store a complete incident in memory
        
        Args:
            alert: Original alert data
            triage: Triage results
            investigation: Investigation findings
            response: Response plan
            report: Generated reports
        
        Returns:
            True if stored successfully, False otherwise
        """
        print(f"\n💾 Storing incident in memory: {alert.get('alert_id')}")
        
        # Create incident record
        incident_record = {
            # Metadata
            "stored_at": datetime.now().isoformat(),
            "incident_id": alert.get('alert_id'),
            
            # Key incident details
            "alert_type": alert.get('alert_type'),
            "severity": triage.get('severity_level'),
            "severity_score": triage.get('severity_score'),
            "risk_score": investigation.get('investigation_summary', {}).get('risk_score', 0),
            
            # Attack information
            "attack_category": triage.get('attack_category'),
            "mitre_technique": investigation.get('mitre_mapping', {}).get('technique_name'),
            "mitre_tactic": investigation.get('mitre_mapping', {}).get('tactic'),
            
            # Affected assets
            "asset": alert.get('asset'),
            "user": alert.get('user'),
            "source_ip": alert.get('source_ip'),
            
            # Indicators of Compromise
            "iocs": alert.get('iocs', {}),
            
            # Threat intelligence
            "malicious_ips": investigation.get('investigation_summary', {}).get('malicious_ips', 0),
            "malicious_domains": investigation.get('investigation_summary', {}).get('malicious_domains', 0),
            
            # Response information
            "response_time_hours": response.get('estimated_time_hours'),
            "response_priority": response.get('priority'),
            "containment_actions": len(response.get('containment_steps', [])),
            
            # Outcome
            "false_positive": triage.get('false_positive', False),
            "resolution_status": "Resolved" if response else "In Progress",
            
            # Full details (for deep analysis)
            "full_alert": alert,
            "full_triage": triage,
            "full_investigation": investigation.get('investigation_summary', {}),
            "full_response_summary": {
                "containment": response.get('containment_steps', []),
                "remediation": response.get('remediation_steps', [])
            }
        }
        
        # Add to memory
        self.incidents.append(incident_record)
        
        # Save to disk
        if self._save_incidents():
            print(f"   ✅ Incident stored successfully")
            print(f"   📊 Total incidents in memory: {len(self.incidents)}")
            return True
        else:
            print(f"   ❌ Failed to save incident")
            return False
    
    def find_similar_incidents(self, 
                              alert_type: str = None, 
                              severity: str = None,
                              mitre_technique: str = None,
                              asset: str = None,
                              limit: int = 5) -> List[Dict]:
        """
        Find similar past incidents
        
        Args:
            alert_type: Filter by alert type (e.g., "Ransomware Activity")
            severity: Filter by severity (e.g., "CRITICAL")
            mitre_technique: Filter by MITRE technique
            asset: Filter by affected asset
            limit: Maximum number of results to return
        
        Returns:
            List of similar incidents (most recent first)
        """
        print(f"\n🔍 Searching for similar incidents...")
        
        # Start with all incidents
        matching_incidents = self.incidents.copy()
        
        # Apply filters
        if alert_type:
            matching_incidents = [
                i for i in matching_incidents 
                if i.get('alert_type', '').lower() == alert_type.lower()
            ]
            print(f"   • Filtered by alert type: {alert_type}")
        
        if severity:
            matching_incidents = [
                i for i in matching_incidents 
                if i.get('severity', '').lower() == severity.lower()
            ]
            print(f"   • Filtered by severity: {severity}")
        
        if mitre_technique:
            matching_incidents = [
                i for i in matching_incidents 
                if i.get('mitre_technique', '').lower() == mitre_technique.lower()
            ]
            print(f"   • Filtered by MITRE technique: {mitre_technique}")
        
        if asset:
            matching_incidents = [
                i for i in matching_incidents 
                if i.get('asset', '').lower() == asset.lower()
            ]
            print(f"   • Filtered by asset: {asset}")
        
        # Sort by most recent first
        matching_incidents.sort(
            key=lambda x: x.get('stored_at', ''), 
            reverse=True
        )
        
        # Limit results
        results = matching_incidents[:limit]
        
        print(f"   ✅ Found {len(results)} similar incidents")
        
        return results
    
    def get_statistics(self) -> Dict:
        """
        Get memory statistics
        
        Returns useful stats about stored incidents
        """
        if not self.incidents:
            return {
                "total_incidents": 0,
                "message": "No incidents stored yet"
            }
        
        # Count by severity
        severity_counts = {}
        for incident in self.incidents:
            severity = incident.get('severity', 'UNKNOWN')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Count by alert type
        alert_type_counts = {}
        for incident in self.incidents:
            alert_type = incident.get('alert_type', 'Unknown')
            alert_type_counts[alert_type] = alert_type_counts.get(alert_type, 0) + 1
        
        # Average scores
        severity_scores = [i.get('severity_score', 0) for i in self.incidents]
        risk_scores = [i.get('risk_score', 0) for i in self.incidents]
        
        avg_severity = sum(severity_scores) / len(severity_scores) if severity_scores else 0
        avg_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 0
        
        # False positive rate
        false_positives = sum(1 for i in self.incidents if i.get('false_positive', False))
        fp_rate = (false_positives / len(self.incidents)) * 100 if self.incidents else 0
        
        return {
            "total_incidents": len(self.incidents),
            "by_severity": severity_counts,
            "by_alert_type": alert_type_counts,
            "average_severity_score": round(avg_severity, 2),
            "average_risk_score": round(avg_risk, 2),
            "false_positive_rate": round(fp_rate, 2)
        }
    
    def get_lessons_learned(self, alert_type: str = None) -> List[str]:
        """
        Get lessons learned from past incidents
        
        Args:
            alert_type: Optionally filter by alert type
        
        Returns:
            List of key insights from historical data
        """
        print(f"\n📚 Extracting lessons learned...")
        
        lessons = []
        
        # Filter incidents if needed
        incidents = self.incidents
        if alert_type:
            incidents = [i for i in incidents if i.get('alert_type') == alert_type]
        
        if not incidents:
            return ["No historical data available for analysis"]
        
        # Analyze patterns
        stats = self.get_statistics()
        
        # Lesson 1: Most common threats
        if stats.get('by_alert_type'):
            most_common = max(stats['by_alert_type'], key=stats['by_alert_type'].get)
            count = stats['by_alert_type'][most_common]
            lessons.append(
                f"Most common threat: {most_common} ({count} incidents). "
                f"Prioritize defenses against this attack type."
            )
        
        # Lesson 2: Severity trends
        critical_count = stats.get('by_severity', {}).get('CRITICAL', 0)
        if critical_count > 0:
            lessons.append(
                f"Critical incidents: {critical_count} cases detected. "
                f"Average severity score: {stats['average_severity_score']}/100."
            )
        
        # Lesson 3: False positive rate
        if stats['false_positive_rate'] > 10:
            lessons.append(
                f"High false positive rate ({stats['false_positive_rate']}%). "
                f"Consider tuning detection rules to reduce alert fatigue."
            )
        elif stats['false_positive_rate'] < 5:
            lessons.append(
                f"Low false positive rate ({stats['false_positive_rate']}%). "
                f"Detection rules are well-tuned."
            )
        
        # Lesson 4: Risk score insights
        if stats['average_risk_score'] > 70:
            lessons.append(
                f"High average risk score ({stats['average_risk_score']}/100). "
                f"Review security controls and incident response procedures."
            )
        
        print(f"   ✅ Generated {len(lessons)} lessons learned")
        
        return lessons


# ============================================================================
# TEST SECTION - Run this file directly to test the agent
# ============================================================================

if __name__ == "__main__":
    print("🧪 Testing Memory Agent\n")
    print("="*70)
    
    # Create the agent
    agent = MemoryAgent(storage_file="data/test_historical_incidents.json")
    
    # Test data - simulating completed incident
    test_alert = {
        "alert_id": "TEST-MEMORY-001",
        "timestamp": "2025-11-25T23:00:00Z",
        "alert_type": "Ransomware Activity",
        "asset": "FILESERVER-01",
        "user": "jdoe",
        "source_ip": "192.168.1.100",
        "iocs": {
            "ips": ["192.168.1.100"],
            "domains": ["evil.com"],
            "hashes": ["abc123"]
        }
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
            "risk_score": 88,
            "mitre_technique": "Data Encrypted for Impact",
            "mitre_tactic": "Impact"
        },
        "mitre_mapping": {
            "technique_name": "Data Encrypted for Impact",
            "tactic": "Impact"
        }
    }
    
    test_response = {
        "containment_steps": ["Isolate system", "Block IP"],
        "remediation_steps": ["Restore backup", "Update AV"],
        "estimated_time_hours": 6,
        "priority": 5
    }
    
    test_report = {
        "executive_summary": "Critical ransomware incident resolved."
    }
    
    # Test 1: Store incident
    print("\n" + "="*70)
    print("TEST 1: Storing Incident")
    print("="*70)
    success = agent.store_incident(
        test_alert, test_triage, test_investigation, test_response, test_report
    )
    
    # Test 2: Find similar incidents
    print("\n" + "="*70)
    print("TEST 2: Finding Similar Incidents")
    print("="*70)
    similar = agent.find_similar_incidents(
        alert_type="Ransomware Activity",
        severity="CRITICAL",
        limit=3
    )
    print(f"\n📊 Similar Incidents Found: {len(similar)}")
    for i, incident in enumerate(similar, 1):
        print(f"   {i}. {incident['incident_id']} - {incident['alert_type']} ({incident['severity']})")
    
    # Test 3: Get statistics
    print("\n" + "="*70)
    print("TEST 3: Memory Statistics")
    print("="*70)
    stats = agent.get_statistics()
    print(f"\n📊 Statistics:")
    print(f"   Total Incidents: {stats['total_incidents']}")
    print(f"   Average Severity Score: {stats['average_severity_score']}/100")
    print(f"   Average Risk Score: {stats['average_risk_score']}/100")
    print(f"   False Positive Rate: {stats['false_positive_rate']}%")
    print(f"\n   By Severity:")
    for severity, count in stats.get('by_severity', {}).items():
        print(f"      • {severity}: {count}")
    print(f"\n   By Alert Type:")
    for alert_type, count in stats.get('by_alert_type', {}).items():
        print(f"      • {alert_type}: {count}")
    
    # Test 4: Get lessons learned
    print("\n" + "="*70)
    print("TEST 4: Lessons Learned")
    print("="*70)
    lessons = agent.get_lessons_learned()
    print(f"\n📚 Lessons Learned ({len(lessons)} insights):")
    for i, lesson in enumerate(lessons, 1):
        print(f"   {i}. {lesson}")
    
    print("\n" + "="*70)
    print("✅ Memory Agent test complete!")
    print("="*70)
    print(f"\n💡 Check the file: data/test_historical_incidents.json")
    print("   You can see all stored incidents there!")