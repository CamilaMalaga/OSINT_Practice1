"""
Alert system for sending notifications about critical findings
"""

import os
import json
import asyncio
import aiohttp
from typing import Dict, Any, List, Optional
from datetime import datetime
from utils.logger import setup_logger

class AlertSystem:
    """Handles sending alerts to various channels (Slack, Teams, Telegram, Email)"""
    
    def __init__(self):
        self.logger = setup_logger(__name__)
        
        # Load configurations
        self.slack_webhook = os.getenv('SLACK_WEBHOOK_URL')
        self.teams_webhook = os.getenv('TEAMS_WEBHOOK_URL')
        self.telegram_bot_token = os.getenv('TELEGRAM_BOT_TOKEN')
        self.telegram_chat_id = os.getenv('TELEGRAM_CHAT_ID')
        
        # Email config
        self.smtp_server = os.getenv('SMTP_SERVER')
        self.smtp_port = int(os.getenv('SMTP_PORT', 587))
        self.smtp_user = os.getenv('SMTP_USERNAME')
        self.smtp_password = os.getenv('SMTP_PASSWORD')
        self.alert_email = os.getenv('ALERT_EMAIL')
        
    async def send_alert(self, title: str, message: str, severity: str = "info", data: Any = None):
        """
        Send alert to all configured channels
        
        Args:
            title: Alert title
            message: Alert message body
            severity: critical, warning, info
            data: Additional data to include
        """
        severity_colors = {
            "critical": "danger",
            "warning": "warning", 
            "info": "good"
        }
        
        alert_payload = {
            "title": title,
            "message": message,
            "severity": severity,
            "timestamp": datetime.now().isoformat(),
            "data": data
        }
        
        # Send to all configured channels concurrently
        tasks = []
        
        if self.slack_webhook:
            tasks.append(self._send_slack(alert_payload, severity_colors.get(severity, "good")))
        
        if self.teams_webhook:
            tasks.append(self._send_teams(alert_payload))
        
        if self.telegram_bot_token and self.telegram_chat_id:
            tasks.append(self._send_telegram(alert_payload))
        
        if self.alert_email and self.smtp_server:
            tasks.append(self._send_email(alert_payload))
        
        # Also log to console
        log_method = getattr(self.logger, severity if severity in ['critical', 'warning'] else 'info')
        log_method(f"ALERT: {title} - {message}")
        
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
    
    async def _send_slack(self, payload: Dict, color: str):
        """Send alert to Slack webhook"""
        try:
            slack_message = {
                "attachments": [
                    {
                        "color": color,
                        "title": payload['title'],
                        "text": payload['message'],
                        "fields": [
                            {
                                "title": "Severity",
                                "value": payload['severity'].upper(),
                                "short": True
                            },
                            {
                                "title": "Timestamp",
                                "value": payload['timestamp'],
                                "short": True
                            }
                        ],
                        "footer": "OSINT Security Monitor",
                        "ts": int(datetime.now().timestamp())
                    }
                ]
            }
            
            # Add data if present
            if payload['data']:
                slack_message["attachments"][0]["fields"].append({
                    "title": "Details",
                    "value": f"```{json.dumps(payload['data'], indent=2)[:500]}```",
                    "short": False
                })
            
            async with aiohttp.ClientSession() as session:
                async with session.post(self.slack_webhook, json=slack_message) as response:
                    if response.status != 200:
                        self.logger.warning(f"Slack alert failed: {response.status}")
        except Exception as e:
            self.logger.error(f"Error sending Slack alert: {e}")
    
    async def _send_teams(self, payload: Dict):
        """Send alert to Microsoft Teams webhook"""
        try:
            teams_message = {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "summary": payload['title'],
                "themeColor": {
                    "critical": "FF0000",
                    "warning": "FFA500",
                    "info": "00FF00"
                }.get(payload['severity'], "0072C6"),
                "title": payload['title'],
                "text": payload['message'],
                "sections": [
                    {
                        "facts": [
                            {
                                "name": "Severity",
                                "value": payload['severity'].upper()
                            },
                            {
                                "name": "Timestamp",
                                "value": payload['timestamp']
                            }
                        ]
                    }
                ]
            }
            
            if payload['data']:
                teams_message["sections"][0]["facts"].append({
                    "name": "Data",
                    "value": str(payload['data'])[:300]
                })
            
            async with aiohttp.ClientSession() as session:
                async with session.post(self.teams_webhook, json=teams_message) as response:
                    if response.status != 200:
                        self.logger.warning(f"Teams alert failed: {response.status}")
        except Exception as e:
            self.logger.error(f"Error sending Teams alert: {e}")
    
    async def _send_telegram(self, payload: Dict):
        """Send alert to Telegram bot"""
        try:
            message_text = f"""
🔔 *{payload['title']}*
📊 *Severity:* `{payload['severity'].upper()}`
🕐 *Time:* {payload['timestamp']}

📝 *Message:* 
{payload['message']}

"""
            if payload['data']:
                # Format data nicely
                if isinstance(payload['data'], list):
                    data_text = "\n".join([f"• {item}" for item in payload['data'][:5]])
                    message_text += f"\n📋 *Findings:*\n{data_text}"
                    if len(payload['data']) > 5:
                        message_text += f"\n*... and {len(payload['data']) - 5} more*"
                else:
                    message_text += f"\n📋 *Details:*\n```{json.dumps(payload['data'], indent=2)[:300]}```"
            
            url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
            params = {
                "chat_id": self.telegram_chat_id,
                "text": message_text,
                "parse_mode": "Markdown"
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=params) as response:
                    if response.status != 200:
                        self.logger.warning(f"Telegram alert failed: {response.status}")
        except Exception as e:
            self.logger.error(f"Error sending Telegram alert: {e}")
    
    async def _send_email(self, payload: Dict):
        """Send alert via email (asynchronous wrapper)"""
        try:
            import smtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart
            
            # Run in thread pool since smtplib is blocking
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, self._send_email_sync, payload)
        except Exception as e:
            self.logger.error(f"Error sending email alert: {e}")
    
    def _send_email_sync(self, payload: Dict):
        """Synchronous email sending (called from thread pool)"""
        try:
            import smtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart
            
            msg = MIMEMultipart()
            msg['From'] = self.smtp_user
            msg['To'] = self.alert_email
            msg['Subject'] = f"[{payload['severity'].upper()}] {payload['title']}"
            
            body = f"""
OSINT Security Alert
{'=' * 50}

Title: {payload['title']}
Severity: {payload['severity'].upper()}
Time: {payload['timestamp']}

Message:
{payload['message']}

"""
            if payload['data']:
                body += f"\nDetails:\n{json.dumps(payload['data'], indent=2)[:1000]}"
            
            msg.attach(MIMEText(body, 'plain'))
            
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_user, self.smtp_password)
                server.send_message(msg)
        except Exception as e:
            self.logger.error(f"Failed to send email: {e}")

class AlertSeverity:
    """Alert severity levels"""
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"