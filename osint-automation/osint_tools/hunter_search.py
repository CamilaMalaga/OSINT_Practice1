"""
Hunter.io integration for email discovery (using direct API calls)
"""

import os
import aiohttp
from typing import Dict, Any, List
from tenacity import retry, stop_after_attempt, wait_exponential
from utils.logger import setup_logger

class HunterScanner:
    """Search for email addresses associated with a domain using Hunter.io API"""
    
    def __init__(self):
        self.api_key = os.getenv('HUNTER_API_KEY')
        self.base_url = "https://api.hunter.io/v2"
        self.logger = setup_logger(__name__)
    
    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def get_emails(self, domain: str) -> Dict[str, Any]:
        """
        Get email addresses associated with domain
        
        Args:
            domain: Domain to search (e.g., 'clearstreet.io')
        
        Returns:
            Dictionary with email findings
        """
        if not self.api_key:
            self.logger.warning("Hunter.io API key not configured - skipping email discovery")
            return {'error': 'Hunter.io API key not configured', 'emails': [], 'suggested_patterns': self._generate_email_patterns(domain)}
        
        async with aiohttp.ClientSession() as session:
            try:
                # Search for emails
                url = f"{self.base_url}/domain-search"
                params = {
                    'domain': domain,
                    'api_key': self.api_key
                }
                
                self.logger.debug(f"Querying Hunter.io for domain: {domain}")
                
                async with session.get(url, params=params) as response:
                    if response.status == 200:
                        data = await response.json()
                        emails = data.get('data', {}).get('emails', [])
                        
                        self.logger.info(f"Found {len(emails)} emails from Hunter.io")
                        
                        return {
                            'total_emails_found': len(emails),
                            'emails': [
                                {
                                    'email': email.get('value'),
                                    'type': email.get('type', 'Unknown'),
                                    'first_name': email.get('first_name', ''),
                                    'last_name': email.get('last_name', ''),
                                    'position': email.get('position', ''),
                                    'confidence': email.get('confidence', 0),
                                    'sources': email.get('sources', [])
                                }
                                for email in emails[:100]  # Limit results
                            ],
                            'domain_info': {
                                'organization': data.get('data', {}).get('organization', ''),
                                'industry': data.get('data', {}).get('industry', ''),
                                'pattern': data.get('data', {}).get('pattern', ''),
                                'accepts_domains': data.get('data', {}).get('accepts_domains', [])
                            },
                            'suggested_patterns': self._generate_email_patterns(domain, data.get('data', {}).get('pattern'))
                        }
                    elif response.status == 401:
                        return {'error': 'Invalid Hunter.io API key'}
                    elif response.status == 429:
                        return {'error': 'Hunter.io rate limit exceeded - try again later'}
                    else:
                        self.logger.warning(f"Hunter.io returned status {response.status}")
                        return {
                            'error': f"HTTP {response.status}",
                            'suggested_patterns': self._generate_email_patterns(domain)
                        }
                        
            except aiohttp.ClientError as e:
                self.logger.error(f"Network error with Hunter.io: {e}")
                return {'error': f"Network error: {str(e)}", 'suggested_patterns': self._generate_email_patterns(domain)}
            except Exception as e:
                self.logger.error(f"Unexpected error with Hunter.io: {e}")
                return {'error': str(e), 'suggested_patterns': self._generate_email_patterns(domain)}
    
    def _generate_email_patterns(self, domain: str, detected_pattern: str = None) -> Dict[str, Any]:
        """
        Generate common email patterns when API is not available
        
        Args:
            domain: Target domain
            detected_pattern: Pattern detected by Hunter.io (if any)
        
        Returns:
            Dictionary of common email patterns
        """
        common_patterns = {
            'first.last': f"first.last@{domain}",
            'firstlast': f"firstlast@{domain}",
            'first.l': f"first.l@{domain}",
            'f.last': f"f.last@{domain}",
            'first': f"first@{domain}",
            'last': f"last@{domain}"
        }
        
        return {
            'detected_pattern': detected_pattern,
            'common_patterns': common_patterns,
            'note': 'These are common patterns - actual emails may vary'
        }
    
    async def verify_email(self, email: str) -> Dict[str, Any]:
        """Verify if an email address exists"""
        if not self.api_key:
            return {'error': 'Hunter.io API key not configured'}
        
        async with aiohttp.ClientSession() as session:
            try:
                url = f"{self.base_url}/email-verifier"
                params = {
                    'email': email,
                    'api_key': self.api_key
                }
                
                async with session.get(url, params=params) as response:
                    if response.status == 200:
                        data = await response.json()
                        return {
                            'email': email,
                            'status': data.get('data', {}).get('status'),
                            'score': data.get('data', {}).get('score'),
                            'accepts_mail': data.get('data', {}).get('accepts_mail'),
                            'disposable': data.get('data', {}).get('disposable'),
                            'webmail': data.get('data', {}).get('webmail')
                        }
                    else:
                        return {'error': f"HTTP {response.status}", 'email': email}
            except Exception as e:
                return {'error': str(e), 'email': email}