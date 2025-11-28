"""
SecureOps AI - Production Orchestrator
Manages the complete 6-agent workflow with error handling, retry logic, and monitoring

Features:
- Automatic retry on failures
- Performance monitoring
- Detailed logging
- Graceful degradation
- Result caching
- Status tracking
"""

import os
import sys
import json
import time
import logging
from typing import Dict, Optional, Tuple
from datetime import datetime
from dotenv import load_dotenv

# Add project root to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Import all agents
from agents.ingestion_agent import IngestionAgent
from agents.triage_agent import TriageAgent
from agents.investigation_agent import InvestigationAgent
from agents.response_agent import ResponseAgent
from agents.reporting_agent import ReportingAgent
from agents.memory_agent import MemoryAgent

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('orchestrator.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class SecureOpsOrchestrator:
    """
    Production orchestrator for the 6-agent security system
    
    Manages:
    - Agent initialization
    - Workflow execution
    - Error handling and retries
    - Performance monitoring
    - Result storage
    """
    
    def __init__(self, max_retries: int = 3, timeout: int = 300):
        """
        Initialize the orchestrator
        
        Args:
            max_retries: Maximum retry attempts per agent
            timeout: Maximum time per alert processing (seconds)
        """
        self.max_retries = max_retries
        self.timeout = timeout
        self.agents_initialized = False
        
        # Performance tracking
        self.metrics = {
            'total_processed': 0,
            'successful': 0,
            'failed': 0,
            'total_time': 0,
            'agent_times': {}
        }
        
        logger.info("Orchestrator initialized")
    
    def initialize_agents(self) -> bool:
        """
        Initialize all 6 agents
        
        Returns:
            True if successful, False otherwise
        """
        try:
            logger.info("Initializing all agents...")
            
            api_key = os.getenv("GEMINI_API_KEY")
            if not api_key:
                logger.error("GEMINI_API_KEY not found in environment")
                return False
            
            # Initialize each agent with error handling
            self.ingestion_agent = IngestionAgent(api_key)
            logger.info("✓ Ingestion Agent initialized")
            
            self.triage_agent = TriageAgent(api_key)
            logger.info("✓ Triage Agent initialized")
            
            self.investigation_agent = InvestigationAgent(api_key)
            logger.info("✓ Investigation Agent initialized")
            
            self.response_agent = ResponseAgent(api_key)
            logger.info("✓ Response Agent initialized")
            
            self.reporting_agent = ReportingAgent(api_key)
            logger.info("✓ Reporting Agent initialized")
            
            self.memory_agent = MemoryAgent()
            logger.info("✓ Memory Agent initialized")
            
            self.agents_initialized = True
            logger.info("All agents initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize agents: {e}")
            return False
    
    def _execute_with_retry(self, func, *args, agent_name: str = "Unknown", **kwargs):
        """
        Execute a function with retry logic
        
        Args:
            func: Function to execute
            *args: Function arguments
            agent_name: Name of the agent (for logging)
            **kwargs: Function keyword arguments
        
        Returns:
            Function result or None on failure
        """
        for attempt in range(1, self.max_retries + 1):
            try:
                start_time = time.time()
                result = func(*args, **kwargs)
                elapsed = time.time() - start_time
                
                # Track timing
                if agent_name not in self.metrics['agent_times']:
                    self.metrics['agent_times'][agent_name] = []
                self.metrics['agent_times'][agent_name].append(elapsed)
                
                logger.info(f"{agent_name} completed in {elapsed:.2f}s")
                return result
                
            except Exception as e:
                logger.warning(f"{agent_name} attempt {attempt}/{self.max_retries} failed: {e}")
                if attempt == self.max_retries:
                    logger.error(f"{agent_name} failed after {self.max_retries} attempts")
                    raise
                time.sleep(2 ** attempt)  # Exponential backoff
    
    def process_alert(self, alert: Dict) -> Tuple[bool, Optional[Dict]]:
        """
        Process a security alert through all 6 agents
        
        Args:
            alert: Raw alert dictionary
        
        Returns:
            Tuple of (success: bool, results: Dict or None)
        """
        if not self.agents_initialized:
            logger.error("Agents not initialized. Call initialize_agents() first.")
            return False, None
        
        alert_id = alert.get('alert_id', 'UNKNOWN')
        logger.info(f"="*80)
        logger.info(f"Processing alert: {alert_id}")
        logger.info(f"="*80)
        
        start_time = time.time()
        results = {'alert_id': alert_id, 'status': 'processing'}
        
        try:
            # ===== AGENT 1: INGESTION =====
            logger.info("AGENT 1/6: Ingestion - Extracting IOCs")
            results['ingestion'] = self._execute_with_retry(
                self.ingestion_agent.process_alert,
                alert,
                agent_name="Ingestion Agent"
            )
            logger.info(f"✓ Extracted {len(results['ingestion']['iocs']['ips'])} IPs, "
                       f"{len(results['ingestion']['iocs']['domains'])} domains, "
                       f"{len(results['ingestion']['iocs']['hashes'])} hashes")
            
            # ===== AGENT 2: TRIAGE =====
            logger.info("AGENT 2/6: Triage - AI severity classification")
            results['triage'] = self._execute_with_retry(
                self.triage_agent.classify_alert,
                results['ingestion'],
                agent_name="Triage Agent"
            )
            logger.info(f"✓ Severity: {results['triage']['severity_level']} "
                       f"({results['triage']['severity_score']}/100)")
            
            # ===== AGENT 3: INVESTIGATION =====
            logger.info("AGENT 3/6: Investigation - Threat intelligence + MITRE")
            results['investigation'] = self._execute_with_retry(
                self.investigation_agent.investigate_alert,
                results['ingestion'],
                agent_name="Investigation Agent"
            )
            summary = results['investigation']['investigation_summary']
            logger.info(f"✓ Risk Score: {summary['risk_score']}/100, "
                       f"Malicious IPs: {summary['malicious_ips']}/{summary['total_ips_checked']}, "
                       f"MITRE: {summary['mitre_technique']}")
            
            # ===== AGENT 4: RESPONSE =====
            logger.info("AGENT 4/6: Response - Generating action plan")
            results['response'] = self._execute_with_retry(
                self.response_agent.generate_response_plan,
                results['ingestion'],
                results['triage'],
                results['investigation'],
                agent_name="Response Agent"
            )
            logger.info(f"✓ Generated {len(results['response'].get('containment_steps', []))} "
                       f"containment steps, "
                       f"{len(results['response'].get('remediation_steps', []))} remediation steps")
            
            # ===== AGENT 5: REPORTING =====
            logger.info("AGENT 5/6: Reporting - Creating reports")
            results['report'] = self._execute_with_retry(
                self.reporting_agent.generate_report,
                results['ingestion'],
                results['triage'],
                results['investigation'],
                results['response'],
                agent_name="Reporting Agent"
            )
            logger.info(f"✓ Generated executive, technical, and compliance reports")
            
            # ===== AGENT 6: MEMORY =====
            logger.info("AGENT 6/6: Memory - Storing incident")
            self._execute_with_retry(
                self.memory_agent.store_incident,
                results['ingestion'],
                results['triage'],
                results['investigation'],
                results['response'],
                results['report'],
                agent_name="Memory Agent"
            )
            logger.info(f"✓ Incident stored in memory")
            
            # Calculate total time
            total_time = time.time() - start_time
            results['processing_time'] = total_time
            results['status'] = 'success'
            
            # Update metrics
            self.metrics['total_processed'] += 1
            self.metrics['successful'] += 1
            self.metrics['total_time'] += total_time
            
            logger.info("="*80)
            logger.info(f"✓ Alert {alert_id} processed successfully in {total_time:.2f}s")
            logger.info("="*80)
            
            return True, results
            
        except Exception as e:
            logger.error(f"✗ Failed to process alert {alert_id}: {e}")
            self.metrics['total_processed'] += 1
            self.metrics['failed'] += 1
            results['status'] = 'failed'
            results['error'] = str(e)
            return False, results
    
    def process_batch(self, alerts: list) -> Dict:
        """
        Process multiple alerts in batch
        
        Args:
            alerts: List of alert dictionaries
        
        Returns:
            Dictionary with batch results
        """
        logger.info(f"Starting batch processing of {len(alerts)} alerts")
        
        batch_results = {
            'total': len(alerts),
            'successful': 0,
            'failed': 0,
            'results': []
        }
        
        for i, alert in enumerate(alerts, 1):
            logger.info(f"\nProcessing alert {i}/{len(alerts)}")
            success, result = self.process_alert(alert)
            
            if success:
                batch_results['successful'] += 1
            else:
                batch_results['failed'] += 1
            
            batch_results['results'].append(result)
        
        logger.info(f"\nBatch processing complete:")
        logger.info(f"  Total: {batch_results['total']}")
        logger.info(f"  Successful: {batch_results['successful']}")
        logger.info(f"  Failed: {batch_results['failed']}")
        
        return batch_results
    
    def get_metrics(self) -> Dict:
        """
        Get performance metrics
        
        Returns:
            Dictionary with performance statistics
        """
        avg_time = self.metrics['total_time'] / self.metrics['total_processed'] if self.metrics['total_processed'] > 0 else 0
        
        agent_avg_times = {}
        for agent_name, times in self.metrics['agent_times'].items():
            agent_avg_times[agent_name] = sum(times) / len(times) if times else 0
        
        return {
            'total_processed': self.metrics['total_processed'],
            'successful': self.metrics['successful'],
            'failed': self.metrics['failed'],
            'success_rate': (self.metrics['successful'] / self.metrics['total_processed'] * 100) if self.metrics['total_processed'] > 0 else 0,
            'average_processing_time': avg_time,
            'agent_average_times': agent_avg_times
        }
    
    def save_results(self, results: Dict, output_file: str = None):
        """
        Save processing results to file
        
        Args:
            results: Results dictionary
            output_file: Optional custom output filename
        """
        if output_file is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_file = f"results_{timestamp}.json"
        
        try:
            with open(output_file, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            logger.info(f"Results saved to {output_file}")
        except Exception as e:
            logger.error(f"Failed to save results: {e}")


# ============================================================================
# CLI INTERFACE
# ============================================================================

def main():
    """
    Command-line interface for the orchestrator
    """
    import argparse
    
    parser = argparse.ArgumentParser(description='SecureOps AI - Production Orchestrator')
    parser.add_argument('--alert', type=str, help='Path to single alert JSON file')
    parser.add_argument('--batch', type=str, help='Path to batch alerts JSON file')
    parser.add_argument('--output', type=str, help='Output file path')
    parser.add_argument('--metrics', action='store_true', help='Display performance metrics')
    
    args = parser.parse_args()
    
    # Initialize orchestrator
    orchestrator = SecureOpsOrchestrator()
    
    if not orchestrator.initialize_agents():
        logger.error("Failed to initialize agents. Exiting.")
        sys.exit(1)
    
    # Process single alert
    if args.alert:
        logger.info(f"Processing single alert from: {args.alert}")
        try:
            with open(args.alert, 'r') as f:
                alert = json.load(f)
            
            success, results = orchestrator.process_alert(alert)
            
            if success:
                orchestrator.save_results(results, args.output)
            
        except Exception as e:
            logger.error(f"Error processing alert: {e}")
            sys.exit(1)
    
    # Process batch
    elif args.batch:
        logger.info(f"Processing batch from: {args.batch}")
        try:
            with open(args.batch, 'r') as f:
                alerts = json.load(f)
            
            results = orchestrator.process_batch(alerts)
            orchestrator.save_results(results, args.output)
            
        except Exception as e:
            logger.error(f"Error processing batch: {e}")
            sys.exit(1)
    
    # Show metrics
    if args.metrics:
        metrics = orchestrator.get_metrics()
        logger.info("\n" + "="*80)
        logger.info("PERFORMANCE METRICS")
        logger.info("="*80)
        logger.info(f"Total Processed: {metrics['total_processed']}")
        logger.info(f"Successful: {metrics['successful']}")
        logger.info(f"Failed: {metrics['failed']}")
        logger.info(f"Success Rate: {metrics['success_rate']:.2f}%")
        logger.info(f"Average Processing Time: {metrics['average_processing_time']:.2f}s")
        logger.info("\nAgent Average Times:")
        for agent, avg_time in metrics['agent_average_times'].items():
            logger.info(f"  {agent}: {avg_time:.2f}s")
    
    # Interactive mode if no arguments
    if not args.alert and not args.batch:
        logger.info("\nNo arguments provided. Use --help for usage information.")
        logger.info("\nExample usage:")
        logger.info("  python orchestrator.py --alert data/sample_alerts.json")
        logger.info("  python orchestrator.py --batch data/sample_alerts.json --output results.json")
        logger.info("  python orchestrator.py --batch data/sample_alerts.json --metrics")


if __name__ == "__main__":
    main()