#!/usr/bin/env python3
"""
OSINT Automation System for Shadow IT Discovery
Uses AI-powered analysis across multiple intelligence sources
"""

import os
import asyncio
import json
from datetime import datetime
from typing import Dict, Any, List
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
        
        # Initialize OSINT tools (they handle missing API keys gracefully)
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
        
        # Create tasks for each OSINT source
        tasks = {
            'shodan': self._safe_collect(self.shodan.scan_domain, self.target_domain),
            'shodan_ips': self._safe_collect(self.shodan.scan_ips, self.target_domain),
            'hunter': self._safe_collect(self.hunter.get_emails, self.target_domain),
            'virustotal': self._safe_collect(self.virustotal.get_subdomains, self.target_domain),
            'github': self._safe_collect(self.github.search_exposed_secrets, self.target_domain),
        }
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=False,
        ) as progress:
            
            for source_name, task in tasks.items():
                task_id = progress.add_task(f"[yellow]🔍 Collecting from {source_name}...", total=None)
                try:
                    result = await task
                    all_data['sources'][source_name] = result
                    
                    # Show quick summary
                    if 'error' not in result:
                        if source_name == 'hunter' and result.get('total_emails_found', 0) > 0:
                            console.print(f"[green]  ✓ Found {result['total_emails_found']} emails[/green]")
                        elif source_name == 'virustotal' and result.get('total_subdomains', 0) > 0:
                            console.print(f"[green]  ✓ Found {result['total_subdomains']} subdomains[/green]")
                        elif source_name == 'shodan' and result.get('total_results', 0) > 0:
                            console.print(f"[green]  ✓ Found {result['total_results']} Shodan results[/green]")
                        elif source_name == 'github' and result.get('total_findings', 0) > 0:
                            console.print(f"[red]  ⚠️ Found {result['total_findings']} potential secrets on GitHub[/red]")
                        else:
                            console.print(f"[yellow]  ⚠️ {result.get('message', 'No data found')}[/yellow]")
                    else:
                        console.print(f"[dim]  ⚠️ {source_name}: {result.get('error', 'No API key or error')}[/dim]")
                    
                    progress.update(task_id, completed=True, visible=False)
                except Exception as e:
                    self.logger.error(f"Error collecting from {source_name}: {e}")
                    all_data['sources'][source_name] = {'error': str(e)}
                    console.print(f"[red]  ✗ {source_name} failed: {str(e)[:50]}[/red]")
                    progress.update(task_id, completed=True, visible=False)
        
        return all_data
    
    async def _safe_collect(self, func, *args, **kwargs):
        """Safely call async functions with timeout"""
        try:
            # Add timeout of 30 seconds per source
            return await asyncio.wait_for(func(*args, **kwargs), timeout=30.0)
        except asyncio.TimeoutError:
            return {'error': 'Timeout - API took too long to respond'}
        except Exception as e:
            return {'error': str(e)}
    
    async def analyze_data_with_ai(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Use AI to analyze collected data for Shadow IT and exposures"""
        
        console.print("\n[bold magenta]🤖 Starting AI-Powered Analysis[/bold magenta]\n")
        
        analysis_results = {
            'shadow_it_candidates': [],
            'exposed_secrets': [],
            'vulnerable_services': [],
            'ai_insights': {}
        }
        
        # Combine all text data for AI analysis
        all_text_data = []
        
        for source, source_data in data['sources'].items():
            if 'error' in source_data:
                continue
            
            # Extract meaningful text from each source
            if source == 'hunter' and source_data.get('emails'):
                for email in source_data['emails'][:5]:
                    all_text_data.append(f"Email: {email['email']} - Position: {email['position']}")
            
            elif source == 'virustotal' and source_data.get('subdomains'):
                for sub in source_data['subdomains'][:10]:
                    all_text_data.append(f"Subdomain: {sub['domain']}")
            
            elif source == 'shodan' and source_data.get('hosts'):
                for host in source_data['hosts'][:10]:
                    all_text_data.append(f"Host: {host['ip']} - {host['hostnames']} - Ports: {host['ports']}")
            
            elif source == 'github' and source_data.get('findings'):
                for finding in source_data['findings'][:5]:
                    all_text_data.append(f"GitHub: {finding['repository']} - {finding['file_path']}")
            
            elif source == 'shodan_ips' and source_data.get('ips'):
                all_text_data.append(f"IPs found: {list(source_data['ips'].keys())[:5]}")
        
        # Analyze with AI if we have data
        if all_text_data:
            combined_text = "\n".join(all_text_data)
            ai_result = await self.ai_analyzer.analyze_text(
                combined_text, 
                context=f"OSINT data for {data['domain']}"
            )
            analysis_results['ai_insights']['combined'] = ai_result
            
            # Extract Shadow IT candidates from AI results
            if ai_result.get('entity_summary', {}).get('hosts_domains'):
                for host in ai_result['entity_summary']['hosts_domains']:
                    shadow_patterns = ['staging', 'dev', 'test', 'sandbox', 'demo', 'qa', 'internal', 'backup']
                    if any(pattern in host.lower() for pattern in shadow_patterns):
                        analysis_results['shadow_it_candidates'].append({
                            'host': host,
                            'source': 'AI Analysis',
                            'confidence': 'High' if 'staging' in host.lower() or 'dev' in host.lower() else 'Medium'
                        })
            
            # Extract secrets from AI results
            if ai_result.get('entity_summary', {}).get('api_keys'):
                for secret in ai_result['entity_summary']['api_keys']:
                    analysis_results['exposed_secrets'].append({
                        'type': 'API Key',
                        'value': secret[:20] + "...",
                        'path': 'Found in OSINT data',
                        'severity': 'CRITICAL'
                    })
        
        # Also check raw data for Shadow IT
        for source, source_data in data['sources'].items():
            if 'error' in source_data:
                continue
            
            # Extract hostnames from each source
            hostnames = self._extract_hostnames(source_data)
            shadow_patterns = ['staging', 'dev', 'test', 'sandbox', 'demo', 'qa', 'internal', 'backup', 'stage']
            
            for host in hostnames:
                if any(pattern in host.lower() for pattern in shadow_patterns):
                    # Avoid duplicates
                    if not any(existing['host'] == host for existing in analysis_results['shadow_it_candidates']):
                        analysis_results['shadow_it_candidates'].append({
                            'host': host,
                            'source': source,
                            'confidence': 'High' if any(p in host.lower() for p in ['staging', 'dev']) else 'Medium'
                        })
        
        return analysis_results
    
    def _extract_hostnames(self, data: Any, depth: int = 0) -> List[str]:
        """Recursively extract hostnames/domains from nested data structures"""
        if depth > 3:  # Prevent infinite recursion
            return []
            
        hostnames = []
        
        if isinstance(data, dict):
            for key, value in data.items():
                if key in ['hostname', 'domain', 'host', 'subdomain', 'ip', 'hostnames', 'url']:
                    if isinstance(value, str):
                        # Clean and add hostname
                        clean_value = value.replace('https://', '').replace('http://', '').split('/')[0].split(':')[0]
                        if '.' in clean_value and len(clean_value) > 5:
                            hostnames.append(clean_value)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, str):
                                clean_item = item.replace('https://', '').replace('http://', '').split('/')[0].split(':')[0]
                                if '.' in clean_item and len(clean_item) > 5:
                                    hostnames.append(clean_item)
                elif isinstance(value, (dict, list)):
                    hostnames.extend(self._extract_hostnames(value, depth + 1))
        elif isinstance(data, list):
            for item in data:
                hostnames.extend(self._extract_hostnames(item, depth + 1))
        
        return list(set(hostnames))[:20]  # Limit to 20 unique hostnames
    
    def _extract_secrets(self, data: Any) -> List[Dict]:
        """Extract potential secrets from data"""
        secrets = []
        
        def search(obj, path=""):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    new_path = f"{path}.{key}" if path else key
                    if any(secret_word in key.lower() for secret_word in ['key', 'secret', 'token', 'password', 'api_key']):
                        if isinstance(value, str) and len(value) > 8 and len(value) < 100:
                            # Only add if it looks like a real secret (not just a word)
                            if not value.lower() in ['none', 'null', 'true', 'false', 'yes', 'no']:
                                secrets.append({
                                    'type': key,
                                    'value': value[:20] + "..." if len(value) > 20 else value,
                                    'path': new_path,
                                    'severity': 'CRITICAL'
                                })
                    elif isinstance(value, (dict, list)):
                        search(value, new_path)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    search(item, f"{path}[{i}]")
        
        search(data)
        return secrets[:10]  # Limit to 10 secrets
    
    def generate_report(self, raw_data: Dict, analysis: Dict) -> str:
        """Generate a comprehensive HTML report"""
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = os.path.join(self.output_dir, f"osint_report_{timestamp}.html")
        
        # Count total findings
        total_emails = raw_data.get('sources', {}).get('hunter', {}).get('total_emails_found', 0)
        total_subdomains = raw_data.get('sources', {}).get('virustotal', {}).get('total_subdomains', 0)
        total_shodan = raw_data.get('sources', {}).get('shodan', {}).get('total_results', 0)
        total_github = raw_data.get('sources', {}).get('github', {}).get('total_findings', 0)
        
        # HTML Template
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>OSINT Report - {self.target_domain}</title>
    <meta charset="UTF-8">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); min-height: 100vh; }}
        .container {{ max-width: 1400px; margin: auto; background: white; padding: 30px; border-radius: 15px; box-shadow: 0 20px 60px rgba(0,0,0,0.3); }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: #f8f9fa; padding: 20px; border-radius: 10px; text-align: center; border-left: 4px solid #667eea; }}
        .stat-number {{ font-size: 2em; font-weight: bold; color: #667eea; }}
        .stat-label {{ color: #666; margin-top: 5px; }}
        .critical {{ color: #dc3545; font-weight: bold; }}
        .warning {{ color: #ffc107; }}
        .info {{ color: #17a2b8; }}
        .section {{ margin: 25px 0; padding: 20px; border: 1px solid #e0e0e0; border-radius: 10px; background: white; }}
        .section h3 {{ margin-bottom: 15px; color: #333; border-left: 4px solid #667eea; padding-left: 15px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #e0e0e0; }}
        th {{ background: #f8f9fa; color: #333; font-weight: 600; }}
        tr:hover {{ background: #f5f5f5; }}
        code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 3px; font-family: 'Courier New', monospace; font-size: 0.9em; }}
        .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 0.8em; font-weight: bold; }}
        .badge-critical {{ background: #dc3545; color: white; }}
        .badge-warning {{ background: #ffc107; color: #333; }}
        .badge-info {{ background: #17a2b8; color: white; }}
        pre {{ background: #f4f4f4; padding: 15px; border-radius: 5px; overflow-x: auto; font-size: 0.85em; }}
        .footer {{ text-align: center; margin-top: 30px; padding-top: 20px; border-top: 1px solid #e0e0e0; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 OSINT Security Report</h1>
            <p>Target Domain: <strong>{self.target_domain}</strong></p>
            <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        </div>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-number">{total_emails}</div>
                <div class="stat-label">📧 Emails Found</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{total_subdomains}</div>
                <div class="stat-label">🌐 Subdomains</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{total_shodan}</div>
                <div class="stat-label">🖥️ Shodan Results</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{total_github}</div>
                <div class="stat-label">📝 GitHub Findings</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{len(analysis.get('shadow_it_candidates', []))}</div>
                <div class="stat-label">⚠️ Shadow IT Candidates</div>
            </div>
        </div>
        
        <div class="section">
            <h3>🚨 Shadow IT Candidates</h3>
            {self._generate_shadow_it_table(analysis.get('shadow_it_candidates', []))}
        </div>
        
        <div class="section">
            <h3>🔑 Exposed Secrets & Credentials</h3>
            {self._generate_secrets_table(analysis.get('exposed_secrets', []))}
        </div>
        
        <div class="section">
            <h3>📧 Email Addresses Found</h3>
            {self._generate_emails_table(raw_data.get('sources', {}).get('hunter', {}))}
        </div>
        
        <div class="section">
            <h3>🌐 Subdomains Discovered</h3>
            {self._generate_subdomains_table(raw_data.get('sources', {}).get('virustotal', {}))}
        </div>
        
        <div class="section">
            <h3>🖥️ Shodan Intelligence</h3>
            {self._generate_shodan_table(raw_data.get('sources', {}).get('shodan', {}))}
        </div>
        
        <div class="section">
            <h3>📝 GitHub Exposures</h3>
            {self._generate_github_table(raw_data.get('sources', {}).get('github', {}))}
        </div>
        
        <div class="section">
            <h3>🤖 AI Insights</h3>
            {self._generate_ai_insights(analysis.get('ai_insights', {}))}
        </div>
        
        <div class="section">
            <h3>📋 Raw OSINT Data</h3>
            <details>
                <summary>Click to expand raw JSON data</summary>
                <pre>{json.dumps(raw_data, indent=2)[:5000]}...</pre>
            </details>
        </div>
        
        <div class="footer">
            <p>Generated by OSINT Shadow IT Discovery Tool | For authorized security assessment only</p>
            <p>⚠️ Verify all findings manually before taking action</p>
        </div>
    </div>
</body>
</html>
        """
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        console.print(f"\n[green]✅ Report generated: {report_file}[/green]")
        return report_file
    
    def _generate_shadow_it_table(self, candidates):
        if not candidates:
            return "<p>No Shadow IT candidates found.</p>"
        
        rows = ""
        for c in candidates:
            badge_class = "badge-critical" if c['confidence'] == 'High' else "badge-warning"
            rows += f"<tr><td><code>{c['host']}</code></td><td>{c['source']}</td><td><span class='badge {badge_class}'>{c['confidence']}</span></td></tr>"
        
        return f"<table><thead><tr><th>Host/Server</th><th>Source</th><th>Confidence</th></tr></thead><tbody>{rows}</tbody></table>"
    
    def _generate_secrets_table(self, secrets):
        if not secrets:
            return "<p>No exposed secrets found.</p>"
        
        rows = ""
        for s in secrets:
            rows += f"<tr><td><code>{s['type']}</code></td><td><code>{s['value']}</code></td><td>{s['path']}</td><td><span class='badge badge-critical'>CRITICAL</span></td></tr>"
        
        return f"<table><thead><tr><th>Type</th><th>Value</th><th>Location</th><th>Severity</th></tr></thead><tbody>{rows}</tbody></table>"
    
    def _generate_emails_table(self, data):
        if 'error' in data:
            return f"<p>⚠️ Could not fetch emails: {data['error']}</p>"
        
        emails = data.get('emails', [])
        if not emails:
            return "<p>No emails found.</p>"
        
        rows = ""
        for email in emails[:20]:
            rows += f"<tr><td><code>{email['email']}</code></td><td>{email.get('position', 'N/A')}</td><td>{email.get('confidence', 0)}%</td></tr>"
        
        return f"<table><thead><tr><th>Email</th><th>Position</th><th>Confidence</th></tr></thead><tbody>{rows}</tbody></table>"
    
    def _generate_subdomains_table(self, data):
        if 'error' in data:
            return f"<p>⚠️ Could not fetch subdomains: {data['error']}</p>"
        
        subdomains = data.get('subdomains', [])
        if not subdomains:
            return "<p>No subdomains found.</p>"
        
        rows = ""
        for sub in subdomains[:20]:
            rows += f"<tr><td><code>{sub['domain']}</code></td><td>{sub.get('reputation', 'N/A')}</td></tr>"
        
        return f"<table><thead><tr><th>Subdomain</th><th>Reputation</th></tr></thead><tbody>{rows}</tbody></table>"
    
    def _generate_shodan_table(self, data):
        if 'error' in data:
            return f"<p>⚠️ Could not fetch Shodan data: {data['error']}</p>"
        
        hosts = data.get('hosts', [])
        if not hosts:
            return "<p>No Shodan results found.</p>"
        
        rows = ""
        for host in hosts[:10]:
            hostnames = ', '.join(host.get('hostnames', [])[:2])
            rows += f"<tr><td><code>{host['ip']}</code></td><td>{hostnames or 'N/A'}</td><td>{', '.join(map(str, host.get('ports', [])[:5]))}</td><td>{host.get('org', 'Unknown')}</td></tr>"
        
        return f"<table><thead><tr><th>IP Address</th><th>Hostnames</th><th>Open Ports</th><th>Organization</th></tr></thead><tbody>{rows}</tbody></table>"
    
    def _generate_github_table(self, data):
        if 'error' in data:
            return f"<p>⚠️ Could not fetch GitHub data: {data['error']}</p>"
        
        findings = data.get('findings', [])
        if not findings:
            return "<p>No GitHub exposures found.</p>"
        
        rows = ""
        for finding in findings[:10]:
            rows += f"<tr><td><code>{finding['repository']}</code></td><td>{finding['file_path']}</td><td><a href='{finding['url']}' target='_blank'>View</a></td></tr>"
        
        return f"<table><thead><tr><th>Repository</th><th>File Path</th><th>Link</th></tr></thead><tbody>{rows}</tbody></table>"
    
    def _generate_ai_insights(self, insights):
        if not insights:
            return "<p>No AI insights generated.</p>"
        
        html = ""
        for source, insight in insights.items():
            if isinstance(insight, dict) and insight.get('insights'):
                html += f"<h4>{source}</h4><ul>"
                for insight_text in insight['insights'][:5]:
                    html += f"<li>{insight_text}</li>"
                html += "</ul>"
        
        return html or "<p>No significant AI insights found.</p>"
    
    async def run(self):
        """Main execution flow"""
        try:
            console.print("[bold cyan]╔══════════════════════════════════════════════════════════════╗[/bold cyan]")
            console.print("[bold cyan]║     OSINT Shadow IT Discovery Tool - Starting Scan          ║[/bold cyan]")
            console.print("[bold cyan]╚══════════════════════════════════════════════════════════════╝[/bold cyan]\n")
            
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
            console.print("\n[bold green]╔══════════════════════════════════════════════════════════════╗[/bold green]")
            console.print("[bold green]║                   🎯 OSINT Analysis Complete!                ║[/bold green]")
            console.print("[bold green]╚══════════════════════════════════════════════════════════════╝[/bold green]")
            
            console.print(f"\n[cyan]📊 Summary of Findings:[/cyan]")
            console.print(f"  • Shadow IT Candidates: [yellow]{len(analysis['shadow_it_candidates'])}[/yellow]")
            console.print(f"  • Exposed Secrets Found: [red]{len(analysis['exposed_secrets'])}[/red]")
            console.print(f"  • Emails Discovered: [blue]{raw_data.get('sources', {}).get('hunter', {}).get('total_emails_found', 0)}[/blue]")
            console.print(f"  • Subdomains Found: [blue]{raw_data.get('sources', {}).get('virustotal', {}).get('total_subdomains', 0)}[/blue]")
            console.print(f"  • Shodan Results: [blue]{raw_data.get('sources', {}).get('shodan', {}).get('total_results', 0)}[/blue]")
            console.print(f"  • GitHub Findings: [yellow]{raw_data.get('sources', {}).get('github', {}).get('total_findings', 0)}[/yellow]")
            
            console.print(f"\n[green]📄 Full Report: {report_file}[/green]")
            console.print(f"[dim]📁 Raw Data: {raw_file}[/dim]\n")
            
        except Exception as e:
            self.logger.error(f"Fatal error in OSINT automation: {e}", exc_info=True)
            console.print(f"[red]❌ Fatal Error: {e}[/red]")

async def main():
    automator = OSINTAutomator()
    await automator.run()

if __name__ == "__main__":
    asyncio.run(main())