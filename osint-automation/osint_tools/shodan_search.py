import os
import shodan
import aiohttp
from typing import Dict, Any, List
from tenacity import retry, stop_after_attempt, wait_exponential


class ShodanScanner:
    def __init__(self):
        self.api_key = os.getenv('SHODAN_API_KEY')
        self.api = None
        if self.api_key:
            self.api = shodan.Shodan(self.api_key)
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def scan_domain(self, domain: str) -> Dict[str, Any]:
        """Search Shodan for domain-related findings"""
        if not self.api_key:
            return {'error': 'Shodan API key not configured - get one at shodan.io', 'total_results': 0, 'hosts': []}
        
        if not self.api:
            return {'error': 'Shodan API not initialized', 'total_results': 0, 'hosts': []}
            
        try:
            # Search for domain in SSL certificates and HTTP titles
            query = f'hostname:{domain} OR ssl.cert.subject.CN:{domain} OR http.title:{domain}'
            
            # Async wrapper for Shodan API
            results = await self._async_search(query)
            
            return {
                'total_results': results.get('total', 0),
                'hosts': [
                    {
                        'ip': host['ip_str'],
                        'hostnames': host.get('hostnames', []),
                        'ports': host.get('ports', []),
                        'org': host.get('org', 'Unknown'),
                        'vulns': host.get('vulns', []),
                        'http_title': host.get('http', {}).get('title', '')
                    }
                    for host in results.get('matches', [])[:50]  # Limit to 50 results
                ]
            }
        except Exception as e:
            return {'error': str(e)}
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def scan_ips(self, domain: str) -> Dict[str, Any]:
        """Resolve domain and scan associated IPs"""
        if not self.api:
            return {'error': 'Shodan API key not configured'}
        
        try:
            # Simple DNS resolution through Shodan
            query = f'hostname:{domain}'
            results = await self._async_search(query)
            
            unique_ips = {}
            for host in results.get('matches', []):
                ip = host['ip_str']
                if ip not in unique_ips:
                    unique_ips[ip] = {
                        'ports': host.get('ports', []),
                        'services': [port for port in host.get('ports', [])[:10]]
                    }
            
            return {
                'unique_ips_found': len(unique_ips),
                'ips': unique_ips,
                'open_ports_summary': self._summarize_ports(unique_ips)
            }
        except Exception as e:
            return {'error': str(e)}
    
    async def _async_search(self, query: str) -> Dict:
        """Async wrapper for Shodan search"""
        # Note: shodan library is synchronous, so this is a workaround
        import asyncio
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.api.search, query)
    
    def _summarize_ports(self, ips: Dict) -> List[int]:
        """Summarize common open ports across IPs"""
        all_ports = []
        for ip_info in ips.values():
            all_ports.extend(ip_info['ports'])
        from collections import Counter
        return Counter(all_ports).most_common(10)