import json
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone

logger = logging.getLogger("SSHDetector")

class SlackNotifier:
    def __init__(self, webhook_url):
        self.webhook_url = webhook_url

    def get_geoip_info(self, ip):
        """Fetches GeoIP info for a given IP address. Fails gracefully on error/timeout."""
        if ip in ("127.0.0.1", "localhost") or ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16."):
            return {"country": "Private Network", "city": "N/A", "isp": "Local LAN"}
            
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,isp,org,as"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SSH-Detector/1.0"})
            with urllib.request.urlopen(req, timeout=3.0) as response:
                data = json.loads(response.read().decode())
                if data.get("status") == "success":
                    return data
        except Exception as e:
            logger.warning(f"Failed to fetch GeoIP for {ip}: {e}")
        return {}

    def send_block_notification(self, ip, failed_count, username, block_duration_seconds, expiry_time_str):
        """Sends a formatted slack alert notification when an IP is blocked."""
        if not self.webhook_url:
            logger.info("Slack webhook URL not configured. Skipping notification.")
            return

        geoip = self.get_geoip_info(ip)
        country = geoip.get("country", "Unknown")
        city = geoip.get("city", "Unknown")
        isp = geoip.get("isp", "Unknown")
        
        duration_desc = f"{block_duration_seconds // 3600} hours" if block_duration_seconds > 0 else "Permanent"
        expiry_desc = expiry_time_str if expiry_time_str else "N/A"

        # Build Slack Block Kit payload
        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": "🚨 SSH Brute Force Attempt Blocked",
                        "emoji": True
                    }
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Malicious IP address has been automatically blocked on the firewall.*"
                    }
                },
                {
                    "type": "divider"
                },
                {
                    "type": "section",
                    "fields": [
                        {
                            "type": "mrkdwn",
                            "text": f"*IP Address:*\n`{ip}`"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Failed Attempts:*\n`{failed_count}` attempts"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Target User:*\n`{username}`"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Block Duration:*\n{duration_desc}"
                        }
                    ]
                },
                {
                    "type": "section",
                    "fields": [
                        {
                            "type": "mrkdwn",
                            "text": f"*Location:*\n📍 {city}, {country}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*ISP / Provider:*\n🏢 {isp}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Blocked At:*\n🕒 {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Expires At:*\n⏳ {expiry_desc}"
                        }
                    ]
                },
                {
                    "type": "divider"
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": "🛡️ *Antigravity SSH Detection System* • Dynamic Firewall Rule Created"
                        }
                    ]
                }
            ]
        }

        try:
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'}
            )
            with urllib.request.urlopen(req, timeout=5.0) as response:
                if response.status == 200:
                    logger.info(f"Slack notification sent successfully for blocked IP {ip}")
                else:
                    logger.error(f"Failed to send Slack notification, status code: {response.status}")
        except Exception as e:
            logger.error(f"Error sending Slack notification: {e}")

    def send_unblock_notification(self, ip):
        """Sends a notification when an IP is unblocked (optional feature to inform admins)"""
        if not self.webhook_url:
            return

        payload = {
            "text": f"🔓 *SSH Block Expired*: IP address `{ip}` has been removed from the firewall blocklist."
        }
        try:
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'}
            )
            with urllib.request.urlopen(req, timeout=5.0) as response:
                pass
        except Exception as e:
            logger.error(f"Error sending Slack unblock notification: {e}")
