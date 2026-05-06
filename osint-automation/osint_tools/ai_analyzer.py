import os
import aiohttp
import json
from typing import Dict, Any, List
from tenacity import retry, stop_after_attempt, wait_exponential

class AIAnalyzer:
    def __init__(self):
        self.api_token = os.getenv('HF_API_TOKEN')
        self.model = os.getenv('HF_MODEL', 'dslim/bert-base-NER')
        self.api_url = f"https://api-inference.huggingface.co/models/{self.model}"
        self.headers = {"Authorization": f"Bearer {self.api_token}"}
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def analyze_text(self, text: str, context: str = "") -> Dict[str, Any]:
        """Analyze text using Hugging Face NER model"""
        if not self.api_token:
            return {'error': 'Hugging Face API token not configured'}
        
        # Truncate text to 1000 chars for API
        truncated_text = text[:1000]
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.post(
                    self.api_url, 
                    headers=self.headers, 
                    json={"inputs": truncated_text}
                ) as response:
                    if response.status == 200:
                        entities = await response.json()
                        
                        # Process and categorize entities
                        categorized = self._categorize_entities(entities)
                        
                        # Generate insights
                        insights = self._generate_insights(categorized, context)
                        
                        return {
                            'entities_found': len(entities),
                            'entity_summary': categorized,
                            'insights': insights,
                            'raw_entities': entities[:50]  # Limit for display
                        }
                    else:
                        error_text = await response.text()
                        return {'error': f"HTTP {response.status}: {error_text}"}
            except Exception as e:
                return {'error': str(e)}
    
    def _categorize_entities(self, entities: List[Dict]) -> Dict[str, List[str]]:
        """Categorize NER entities into meaningful groups"""
        categorized = {
            'organizations': [],
            'hosts_domains': [],
            'emails': [],
            'ips': [],
            'api_keys': [],
            'file_paths': []
        }
        
        import re
        
        for entity in entities:
            word = entity.get('word', '')
            entity_type = entity.get('entity_group', '')
            
            if entity_type in ['ORG', 'ORGANIZATION']:
                categorized['organizations'].append(word)
            elif entity_type in ['LOC', 'LOCATION']:
                if '.' in word and len(word) > 5:  # Looks like domain
                    categorized['hosts_domains'].append(word)
            elif '@' in word:
                categorized['emails'].append(word)
            elif re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', word):
                categorized['ips'].append(word)
            elif re.match(r'^[A-Za-z0-9_\-]{20,}$', word):
                categorized['api_keys'].append(word)
            elif '/' in word and ('.' in word or word.startswith('/')):
                categorized['file_paths'].append(word)
        
        # Remove duplicates
        for key in categorized:
            categorized[key] = list(set(categorized[key]))
        
        return categorized
    
    def _generate_insights(self, categorized: Dict, context: str) -> List[str]:
        """Generate human-readable insights from entities"""
        insights = []
        
        if categorized['hosts_domains']:
            insights.append(f"Found potential infrastructure: {', '.join(categorized['hosts_domains'][:5])}")
        
        if categorized['api_keys']:
            insights.append(f"⚠️ CRITICAL: Found {len(categorized['api_keys'])} potential API keys/secrets that may be exposed")
        
        if categorized['emails']:
            insights.append(f"Found {len(categorized['emails'])} email addresses that could be targets for phishing")
        
        if categorized['ips']:
            insights.append(f"Identified {len(categorized['ips'])} IP addresses that should be in your asset inventory")
        
        if categorized['file_paths']:
            insights.append(f"Found {len(categorized['file_paths'])} file paths that might indicate exposed directory structures")
        
        # Context-specific insights
        if 'shodan' in context.lower() and categorized['hosts_domains']:
            insights.append("These hosts appear in Shodan, indicating they are publicly accessible - review if they should be")
        
        if 'github' in context.lower():
            insights.append("Data from GitHub may contain hardcoded credentials or internal documentation")
        
        return insights