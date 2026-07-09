import os
import re
import time
import json
import logging
import signal
import threading
from datetime import datetime, timedelta, timezone

from src.config import Config
from src.database import Database
from src.notifier import SlackNotifier
from src.utils import IPTablesManager

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("SSHDetector")

# Regular expressions for SSH log parsing
# Example: Jul 10 00:30:15 server sshd[12345]: Failed password for root from 192.168.1.50 port 54321 ssh2
# Example: Jul 10 00:30:15 server sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 58912 ssh2
FAILED_PASSWORD_RE = re.compile(
    r"sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+) ssh2"
)

# Example: Jul 10 00:31:02 server sshd[12346]: Invalid user admin from 192.168.1.100 port 58912
INVALID_USER_RE = re.compile(
    r"sshd\[\d+\]: Invalid user (\S+) from (\S+) port (\d+)"
)

# Example: Jul 10 00:30:15 server sshd[12345]: Accepted password for root from 192.168.1.50 port 54321 ssh2
# Example: Jul 10 00:30:15 server sshd[12345]: Accepted publickey for root from 192.168.1.50 port 54321 ssh2
ACCEPTED_RE = re.compile(
    r"sshd\[\d+\]: Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)"
)


class SSHDetector:
    def __init__(self, config_path=None):
        self.config = Config(config_path)
        logger.info(f"Loaded Configuration:\n{self.config}")
        
        self.db = Database(self.config.db_path)
        self.notifier = SlackNotifier(self.config.slack_webhook_url)
        self.iptables = IPTablesManager(self.config.iptables_chain, self.config.iptables_enabled)
        
        self.running = False
        self.unblock_thread = None
        
        # Setup signal handling
        signal.signal(signal.SIGINT, self.handle_shutdown)
        signal.signal(signal.SIGTERM, self.handle_shutdown)

    def handle_shutdown(self, signum, frame):
        logger.info(f"Received signal {signum}. Shutting down gracefully...")
        self.running = False

    def tail_file(self, filepath):
        """Generator that yields new lines from a file, handling rotation and deletion."""
        logger.info(f"Starting to tail file: {filepath}")
        
        while self.running:
            if not os.path.exists(filepath):
                logger.warning(f"Log file {filepath} does not exist. Waiting...")
                time.sleep(2)
                continue
                
            try:
                with open(filepath, "r") as f:
                    # Seek to the end of the file on first open
                    f.seek(0, os.SEEK_END)
                    inode = os.fstat(f.fileno()).st_ino
                    
                    while self.running:
                        line = f.readline()
                        if not line:
                            # Verify if file was rotated (either path doesn't point to same inode, or file size shrunk)
                            try:
                                if os.path.exists(filepath):
                                    curr_stat = os.stat(filepath)
                                    if curr_stat.st_ino != inode or curr_stat.st_size < f.tell():
                                        logger.info(f"Log file rotated or truncated. Reopening {filepath}...")
                                        break
                            except Exception as stat_err:
                                logger.warning(f"Error checking log file status: {stat_err}")
                                
                            time.sleep(0.1)
                            continue
                            
                        yield line
            except Exception as e:
                logger.error(f"Error reading log file {filepath}: {e}")
                time.sleep(2)

    def process_line(self, line):
        """Parses a log line and takes detection/logging action"""
        # 1. Check for Failed Password
        match = FAILED_PASSWORD_RE.search(line)
        if match:
            username, ip, port = match.groups()
            self.handle_auth_event(ip, username, int(port), "FAILED_PASSWORD", line)
            return

        # 2. Check for Invalid User
        match = INVALID_USER_RE.search(line)
        if match:
            username, ip, port = match.groups()
            # If invalid user, they will also prompt a "Failed password for invalid user" line,
            # but we log this event separately.
            self.handle_auth_event(ip, username, int(port), "INVALID_USER", line)
            return

        # 3. Check for Successful Login (100% logging)
        match = ACCEPTED_RE.search(line)
        if match:
            username, ip, port = match.groups()
            self.handle_auth_event(ip, username, int(port), "SUCCESS", line)
            return

    def handle_auth_event(self, ip, username, port, status, raw_message):
        """Logs event to database and checks if IP needs to be blocked"""
        # Log all attempts to database
        self.db.log_auth_attempt(ip, username, port, status, raw_message)
        logger.info(f"Auth Event: IP={ip}, User={username}, Status={status}")

        if status in ("FAILED_PASSWORD", "INVALID_USER"):
            # Check if this IP has exceeded limit
            fail_count = self.db.get_recent_failures_count(ip, self.config.fail_window)
            logger.info(f"IP {ip} has {fail_count} failed attempts in the last {self.config.fail_window}s")

            if fail_count >= self.config.fail_limit:
                self.block_offender(ip, fail_count, username)

    def block_offender(self, ip, fail_count, username):
        """Executes iptables block, registers in DB, and sends Slack alert"""
        # Ensure we don't block localhost or local networks if they hit it (just a safety precaution)
        if ip in ("127.0.0.1", "localhost") or ip.startswith("10.0.") or ip.startswith("192.168."):
            logger.info(f"Skipping block for whitelisted/local IP: {ip}")
            return

        # Double check active blocks in DB to prevent multiple notifications/actions
        active_blocks = [b['ip_address'] for b in self.db.get_active_blocks()]
        if ip in active_blocks:
            return

        logger.warning(f"THRESHOLD EXCEEDED: IP {ip} failed auth {fail_count} times. Initiating block...")

        # 1. Apply iptables rule
        blocked = self.iptables.block_ip(ip)
        
        if blocked:
            # Calculate expiry
            expiry_time_str = None
            if self.config.ban_duration > 0:
                expiry_time = datetime.now(timezone.utc) + timedelta(seconds=self.config.ban_duration)
                expiry_time_str = expiry_time.strftime('%Y-%m-%d %H:%M:%S')

            # Fetch GeoIP info for database log
            geoip_info = self.notifier.get_geoip_info(ip)
            geoip_json = json.dumps(geoip_info) if geoip_info else "{}"

            # 2. Log block in DB
            self.db.add_block(ip, self.config.ban_duration, fail_count, geoip_json)

            # 3. Notify Slack
            self.notifier.send_block_notification(
                ip=ip,
                failed_count=fail_count,
                username=username,
                block_duration_seconds=self.config.ban_duration,
                expiry_time_str=expiry_time_str
            )

    def run_unblock_cleanup_loop(self):
        """Periodic background task that unblocks expired IPs"""
        logger.info("Unblock cleanup background service started.")
        while self.running:
            try:
                expired_ips = self.db.get_expired_blocks()
                for ip in expired_ips:
                    logger.info(f"Block expired for IP: {ip}. Unblocking...")
                    # Remove from firewall
                    if self.iptables.unblock_ip(ip):
                        # Mark as unblocked in DB
                        self.db.set_ip_unblocked(ip)
                        # Notify Slack
                        self.notifier.send_unblock_notification(ip)
            except Exception as e:
                logger.error(f"Error in unblock cleanup loop: {e}")
                
            # Sleep in small increments to respond quickly to shutdown signals
            for _ in range(60):
                if not self.running:
                    break
                time.sleep(1)

    def start(self):
        self.running = True
        
        # 1. Startup Reconciliation: Ensure iptables matches DB active blocks
        active_ips = [b['ip_address'] for b in self.db.get_active_blocks()]
        self.iptables.sync_blocked_ips(active_ips)

        # 2. Start periodic unblocker background thread
        self.unblock_thread = threading.Thread(target=self.run_unblock_cleanup_loop, daemon=True)
        self.unblock_thread.start()

        # 3. Main tail-and-parse loop
        try:
            for line in self.tail_file(self.config.log_file_path):
                self.process_line(line)
        except KeyboardInterrupt:
            pass
        finally:
            self.running = False
            logger.info("Detector stopped.")


if __name__ == "__main__":
    import sys
    
    config_file = "/app/config.json" if os.path.exists("/app/config.json") else "config.json"
    detector = SSHDetector(config_file)
    detector.start()
