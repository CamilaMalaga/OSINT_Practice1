#!/usr/bin/env python3
"""
OSINT Automation System for Shadow IT Discovery
Uses AI-powered analysis across multiple intelligence sources
"""

import os
import asyncio
import json
from datetime import datetime
from typing import Dict, List, Any
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from tenacity import retry, stop_after_attempt, wait_exponential

# Import custom modules
from osint_tools.shodan_search import ShodanScanner
from osint_tools.hunter_search import HunterScanner
from osint_tools.virustotal_search import VirusTotalScanner
from osint_tools.github_search import GitHubScanner
from osint_tools.ai_analyzer import AIAnalyzer
from utils.logger import setup_logger
from utils.alert_system import AlertSystem

# Load environment variables
load_dotenv()

console = Console()

class OSINTAutomator:
    """Main orchestrator for OSINT data collection and AI analysis"""
    
    def __init__(self):
        self.target_domain = os.getenv('TARGET_DOMAIN', 'clearstreet.io')
        self.output_dir = os.getenv('OUTPUT_DIR', './reports')
        self.logger = setup_logger()
        self.alert_system = AlertSystem()
        
        # Initialize OSINT tools
        self.shodan = ShodanScanner()
        self.hunter = HunterScanner()
        self.virustotal = VirusTotalScanner()
        self.github = GitHubScanner()
        self.ai_analyzer = AIAnalyzer()
        
        # Create output directory
        os.makedirs(self.output_dir, exist_ok=True)
        
    async def collect_all_data(self) -> Dict[str, Any]:
        """Collect data from all OSINT sources concurrently"""
        
        console.print(f"\n[bold cyan]🚀 Starting OSINT Collection for: {self.target_domain}[/bold cyan]\n")
        
        all_data = {
            'domain': self.target_domain,
            'timestamp': datetime.now().isoformat(),
            'sources': {}
        }
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=False,
        ) as progress:
            
            # Create tasks for each OSINT source
            tasks = {
                'shodan': self.shodan.scan_domain(self.target_domain),
                'hunter': self.hunter.get_emails(self.target_domain),
                'virustotal': self.virustotal.get_subdomains(self.target_domain),
                'github': self.github.search_exposed_secrets(self.target_domain),
                'censys': self.shodan.scan_ips(self.target_domain),  # Using Shodan for IP scan
            }
            
            # Run all tasks concurrently
            for source_name, task in tasks.items():
                task_id = progress.add_task(f"[yellow]Collecting from {source_name}...", total=None)
                try:
                    result = await task
                    all_data['sources'][source_name] = result
                    progress.update(task_id, completed=True, visible=False)
                except Exception as e:
                    self.logger.error(f"Error collecting from {source_name}: {e}")
                    all_data['sources'][source_name] = {'error': str(e)}
                    progress.update(task_id, completed=True, visible=False)
        
        return all_data
    
    async def analyze_data_with_ai(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Use AI to analyze collected data for Shadow IT and exposures"""
        
        console.print("\n[bold magenta]🤖 Starting AI-Powered Analysis[/bold magenta]\n")
        
        analysis_results = {
            'shadow_it_candidates': [],
            'exposed_secrets': [],
            'vulnerable_services': [],
            'ai_insights': {}
        }
        
        # Analyze each source's data
        for source, source_data in data['sources'].items():
            if 'error' in source_data:
                continue
                
            # Convert source data to text for AI analysis
            text_to_analyze = json.dumps(source_data, indent=2)
            
            # Use AI to extract entities and patterns
            ai_result = await self.ai_analyzer.analyze_text(
                text_to_analyze, 
                context=f"OSINT data from {source} for {self.target_domain}"
            )
            
            analysis_results['ai_insights'][source] = ai_result
            
            # Identify Shadow IT candidates (staging, dev, test servers)
            shadow_patterns = ['staging', 'dev', 'test', 'sandbox', 'demo', 'qa', 'internal', 'backup']
            for item in self._extract_hostnames(source_data):
                if any(pattern in item.lower() for pattern in shadow_patterns):
                    analysis_results['shadow_it_candidates'].append({
                        'host': item,
                        'source': source,
                        'confidence': 'High' if 'staging' in item.lower() else 'Medium'
                    })
            
            # Identify exposed secrets
            secret_patterns = ['api_key', 'secret', 'token', 'password', 'client_secret', 'private_key']
            for secret in self._extract_secrets(source_data):
                if any(pattern in secret['type'].lower() for pattern in secret_patterns):
                    analysis_results['exposed_secrets'].append(secret)
        
        return analysis_results
    
    def _extract_hostnames(self, data: Any) -> List[str]:
        """Recursively extract hostnames/domains from nested data structures"""
        hostnames = []
        
        if isinstance(data, dict):
            for key, value in data.items():
                if key in ['hostname', 'domain', 'host', 'subdomain', 'ip']:
                    if isinstance(value, str):
                        hostnames.append(value)
                elif isinstance(value, (dict, list)):
                    hostnames.extend(self._extract_hostnames(value))
        elif isinstance(data, list):
            for item in data:
                hostnames.extend(self._extract_hostnames(item))
        elif isinstance(data, str) and '.' in data and len(data) > 5:
            # Naive hostname detection
            if data.count('.') >= 1 and not data.startswith('http'):
                hostnames.append(data)
        
        return list(set(hostnames))
    
    def _extract_secrets(self, data: Any) -> List[Dict]:
        """Extract potential secrets from data"""
        secrets = []
        
        def search(obj, path=""):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    new_path = f"{path}.{key}" if path else key
                    if any(secret_word in key.lower() for secret_word in ['key', 'secret', 'token', 'password']):
                        if isinstance(value, str) and len(value) > 8:
                            secrets.append({
                                'type': key,
                                'value': value[:20] + "..." if len(value) > 20 else value,
                                'path': new_path,
                                'severity': 'CRITICAL'
                            })
                    else:
                        search(value, new_path)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    search(item, f"{path}[{i}]")
        
        search(data)
        return secrets
    
    def generate_report(self, raw_data: Dict, analysis: Dict) -> str:
        """Generate a comprehensive HTML report"""
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = os.path.join(self.output_dir, f"osint_report_{timestamp}.html")
        
        # HTML Template
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>OSINT Report - {self.target_domain}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
                .container {{ max-width: 1200px; margin: auto; background: white; padding: 20px; border-radius: 10px; }}
                .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 5px; }}
                .critical {{ color: #dc3545; font-weight: bold; }}
                .warning {{ color: #ffc107; }}
                .info {{ color: #17a2b8; }}
                .section {{ margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }}
                .section h3 {{ margin-top: 0; color: #333; }}
                table {{ width: 100%; border-collapse: collapse; }}
                th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
                th {{ background: #f8f9fa; }}
                tr:hover {{ background: #f5f5f5; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🔍 OSINT Security Report</h1>
                    <p>Target: {self.target_domain}</p>
                    <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
                </div>
                
                <div class="section">
                    <h3>🚨 Shadow IT Candidates</h3>
                    <table>
                        <tr><th>Host/Server</th><th>Source</th><th>Confidence</th></tr>
                        {''.join([f"<tr><td>{c['host']}</td><td>{c['source']}</td><td class='{'critical' if c['confidence']=='High' else 'warning'}'>{c['confidence']}</td></tr>" for c in analysis.get('shadow_it_candidates', [])])}
                    </table>
                </div>
                
                <div class="section">
                    <h3>🔑 Exposed Secrets & Credentials</h3>
                    <table>
                        <tr><th>Type</th><th>Value</th><th>Location</th><th>Severity</th></tr>
                        {''.join([f"<tr><td>{s['type']}</td><td><code>{s['value']}</code></td><td>{s['path']}</td><td class='critical'>{s['severity']}</td></tr>" for s in analysis.get('exposed_secrets', [])])}
                    </table>
                </div>
                
                <div class="section">
                    <h3>🌐 Discovered Assets</h3>
                    <table>
                        <tr><th>Source</th><th>Findings Summary</th></tr>
                        {''.join([f"<tr><td>{source}</td><td><pre>{str(data)[:200]}...</pre></td></tr>" for source, data in raw_data.get('sources', {}).items() if 'error' not in str(data)])}
                    </table>
                </div>
                
                <div class="section">
                    <h3>🤖 AI Insights Summary</h3>
                    {''.join([f"<h4>{source}</h4><pre>{insight}</pre>" for source, insight in analysis.get('ai_insights', {}).items()])}
                </div>
            </div>
        </body>
        </html>
        """
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        console.print(f"\n[green]✅ Report generated: {report_file}[/green]")
        return report_file
    
    async def run(self):
        """Main execution flow"""
        try:
            # Collect data from all sources
            raw_data = await self.collect_all_data()
            
            # Save raw data
            raw_file = os.path.join(self.output_dir, f"raw_data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
            with open(raw_file, 'w') as f:
                json.dump(raw_data, f, indent=2)
            
            # Analyze with AI
            analysis = await self.analyze_data_with_ai(raw_data)
            
            # Generate report
            report_file = self.generate_report(raw_data, analysis)
            
            # Send alerts for critical findings
            if analysis['exposed_secrets']:
                await self.alert_system.send_alert(
                    title=f"CRITICAL: Secrets Exposed for {self.target_domain}",
                    message=f"Found {len(analysis['exposed_secrets'])} potential exposed secrets",
                    severity="critical",
                    data=analysis['exposed_secrets']
                )
            
            if analysis['shadow_it_candidates']:
                await self.alert_system.send_alert(
                    title=f"Warning: Shadow IT Detected for {self.target_domain}",
                    message=f"Found {len(analysis['shadow_it_candidates'])} potential shadow IT assets",
                    severity="warning",
                    data=analysis['shadow_it_candidates']
                )
            
            # Print summary
            console.print("\n[bold green]🎯 OSINT Analysis Complete![/bold green]")
            console.print(f"📊 Shadow IT Candidates: {len(analysis['shadow_it_candidates'])}")
            console.print(f"🔑 Exposed Secrets Found: {len(analysis['exposed_secrets'])}")
            console.print(f"📄 Full Report: {report_file}")
            
        except Exception as e:
            self.logger.error(f"Fatal error in OSINT automation: {e}", exc_info=True)
            console.print(f"[red]❌ Fatal Error: {e}[/red]")

async def main():
    automator = OSINTAutomator()
    await automator.run()

if __name__ == "__main__":
    asyncio.run(main())