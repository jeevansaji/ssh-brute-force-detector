import sqlite3
import os
import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("SSHDetector")

class Database:
    def __init__(self, db_path):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        # We handle connection per call to be thread-safe
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        # Ensure directory exists
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)

        with self._get_connection() as conn:
            # Table for logging 100% of SSH auth attempts
            conn.execute("""
                CREATE TABLE IF NOT EXISTS auth_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT,
                    username TEXT,
                    port INTEGER,
                    status TEXT,
                    raw_message TEXT
                )
            """)
            # Index for performance when counting failures
            conn.execute("CREATE INDEX IF NOT EXISTS idx_auth_logs_ip_time ON auth_logs(ip_address, timestamp)")

            # Table for tracking blocked IPs
            conn.execute("""
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip_address TEXT PRIMARY KEY,
                    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    unblocked_at DATETIME,
                    expiry_time DATETIME,
                    failed_attempts_count INTEGER,
                    geolocation_info TEXT,
                    status TEXT DEFAULT 'ACTIVE'
                )
            """)
            # Index for expiry checking
            conn.execute("CREATE INDEX IF NOT EXISTS idx_blocked_ips_status_expiry ON blocked_ips(status, expiry_time)")
            
            conn.commit()
        logger.info(f"Database initialized at {self.db_path}")

    def log_auth_attempt(self, ip, username, port, status, raw_message):
        """Logs an authentication attempt (success/failure)"""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO auth_logs (ip_address, username, port, status, raw_message) VALUES (?, ?, ?, ?, ?)",
                    (ip, username, port, status, raw_message)
                )
                conn.commit()
        except Exception as e:
            logger.error(f"Error logging auth attempt: {e}")

    def get_recent_failures_count(self, ip, window_seconds):
        """Counts failed attempts for an IP within the last window_seconds"""
        try:
            time_threshold = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).strftime('%Y-%m-%d %H:%M:%S')
            with self._get_connection() as conn:
                cursor = conn.cursor()
                # Consider both FAILED_PASSWORD and INVALID_USER as auth failures
                cursor.execute(
                    "SELECT COUNT(*) FROM auth_logs WHERE ip_address = ? AND status IN ('FAILED_PASSWORD', 'INVALID_USER') AND timestamp >= ?",
                    (ip, time_threshold)
                )
                count = cursor.fetchone()[0]
                return count
        except Exception as e:
            logger.error(f"Error checking recent failures for {ip}: {e}")
            return 0

    def add_block(self, ip, duration_seconds, failed_count, geo_info_str):
        """Adds a block record for an IP"""
        try:
            blocked_at = datetime.now(timezone.utc)
            expiry_time = None
            if duration_seconds > 0:
                expiry_time = (blocked_at + timedelta(seconds=duration_seconds)).strftime('%Y-%m-%d %H:%M:%S')
            
            blocked_at_str = blocked_at.strftime('%Y-%m-%d %H:%M:%S')

            with self._get_connection() as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO blocked_ips 
                       (ip_address, blocked_at, unblocked_at, expiry_time, failed_attempts_count, geolocation_info, status) 
                       VALUES (?, ?, NULL, ?, ?, ?, 'ACTIVE')""",
                    (ip, blocked_at_str, expiry_time, failed_count, geo_info_str)
                )
                conn.commit()
            logger.info(f"Block recorded in database for {ip} (expiry: {expiry_time or 'Permanent'})")
        except Exception as e:
            logger.error(f"Error adding block for {ip}: {e}")

    def set_ip_unblocked(self, ip):
        """Marks an IP as unblocked in the database"""
        try:
            unblocked_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            with self._get_connection() as conn:
                conn.execute(
                    "UPDATE blocked_ips SET status = 'UNBLOCKED', unblocked_at = ? WHERE ip_address = ? AND status = 'ACTIVE'",
                    (unblocked_at, ip)
                )
                conn.commit()
            logger.info(f"Block marked as UNBLOCKED in database for {ip}")
        except Exception as e:
            logger.error(f"Error marking block as unblocked for {ip}: {e}")

    def get_active_blocks(self):
        """Returns all currently active blocked IPs"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT ip_address, expiry_time FROM blocked_ips WHERE status = 'ACTIVE'")
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Error getting active blocks: {e}")
            return []

    def get_expired_blocks(self):
        """Returns active blocks that have exceeded their expiry time"""
        try:
            now_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT ip_address FROM blocked_ips WHERE status = 'ACTIVE' AND expiry_time IS NOT NULL AND expiry_time <= ?",
                    (now_str,)
                )
                return [row[0] for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Error getting expired blocks: {e}")
            return []
