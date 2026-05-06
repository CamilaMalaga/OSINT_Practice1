import os
import aiohttp
from typing import Dict, Any, List
from tenacity import retry, stop_after_attempt, wait_exponential

class VirusTotalScanner:
    def __init__(self):
        self.api_key = os.getenv('VIRUSTOTAL_API_KEY')
        self.base_url = "https://www.virustotal.com/api/v3"
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def get_subdomains(self, domain: str) -> Dict[str, Any]:
        """Get subdomains from VirusTotal"""
        if not self.api_key:
            return {'error': 'VirusTotal API key not configured - get one at virustotal.com', 'total_subdomains': 0, 'subdomains': []}
        
        headers = {
            'x-apikey': self.api_key
        }
        
        async with aiohttp.ClientSession(headers=headers) as session:
            try:
                # Search for domain relationships
                url = f"{self.base_url}/domains/{domain}/subdomains"
                
                async with session.get(url) as response:
                    if response.status == 200:
                        data = await response.json()
                        subdomains = data.get('data', [])
                        
                        return {
                            'total_subdomains': len(subdomains),
                            'subdomains': [
                                {
                                    'domain': sub.get('id'),
                                    'last_dns_records_count': sub.get('attributes', {}).get('last_dns_records', ''),
                                    'reputation': sub.get('attributes', {}).get('reputation', 0)
                                }
                                for sub in subdomains[:100]
                            ]
                        }
                    else:
                        return {'error': f"HTTP {response.status}"}
            except Exception as e:
                return {'error': str(e)}
    
    async def get_url_reports(self, urls: List[str]) -> Dict[str, Any]:
        """Scan URLs for malicious content"""
        results = {}
        for url in urls[:10]:  # Limit scanning
            try:
                encoded_url = url.replace("/", "%2F")
                api_url = f"{self.base_url}/urls/{encoded_url}"
                async with aiohttp.ClientSession(headers={'x-apikey': self.api_key}) as session:
                    async with session.get(api_url) as response:
                        if response.status == 200:
                            data = await response.json()
                            results[url] = {
                                'malicious': data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {}).get('malicious', 0),
                                'suspicious': data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {}).get('suspicious', 0)
                            }
            except:
                continue
        return results