import os
import aiohttp
from typing import Dict, Any, List
from tenacity import retry, stop_after_attempt, wait_exponential

class GitHubScanner:
    def __init__(self):
        self.token = os.getenv('GITHUB_TOKEN')
        self.headers = {'Authorization': f'token {self.token}'} if self.token else {}
        self.base_url = "https://api.github.com"
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def search_exposed_secrets(self, domain: str) -> Dict[str, Any]:
        """Search GitHub for exposed secrets related to domain"""
        if not self.token:
            return {'error': 'GitHub token not configured - rate limits will be low'}
        
        async with aiohttp.ClientSession(headers=self.headers) as session:
            try:
                # Search patterns for exposed secrets
                queries = [
                    f'"{domain}" filename:.env',
                    f'"{domain}" "api_key"',
                    f'"{domain}" "client_secret"',
                    f'"{domain}" "secret"',
                    f'"{domain}" "private_key"',
                    f'"{domain}" "token"',
                    f'"{domain}" "password"'
                ]
                
                all_results = []
                for query in queries:
                    url = f"{self.base_url}/search/code"
                    params = {
                        'q': query,
                        'per_page': 20
                    }
                    
                    async with session.get(url, params=params) as response:
                        if response.status == 200:
                            data = await response.json()
                            items = data.get('items', [])
                            for item in items:
                                all_results.append({
                                    'repository': item.get('repository', {}).get('full_name'),
                                    'url': item.get('html_url'),
                                    'file_path': item.get('path'),
                                    'repo_url': item.get('repository', {}).get('html_url')
                                })
                
                return {
                    'total_findings': len(all_results),
                    'findings': all_results[:50],
                    'severity': 'CRITICAL' if len(all_results) > 0 else 'LOW'
                }
            except Exception as e:
                return {'error': str(e)}