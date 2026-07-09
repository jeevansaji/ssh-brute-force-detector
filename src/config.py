import os
import json
import logging

logger = logging.getLogger("SSHDetector")

# Default configurations
DEFAULT_CONFIG = {
    "LOG_FILE_PATH": "/var/log/auth.log",
    "FAIL_LIMIT": 3,
    "FAIL_WINDOW": 300,      # 5 minutes in seconds
    "BAN_DURATION": 86400,    # 24 hours in seconds (0 for permanent)
    "SLACK_WEBHOOK_URL": "",
    "DB_PATH": "/app/data/auth_monitor.db",
    "IPTABLES_ENABLED": True,
    "IPTABLES_CHAIN": "SSH_BLOCKLIST"
}

class Config:
    def __init__(self, config_path=None):
        self.settings = DEFAULT_CONFIG.copy()
        
        # Load from JSON file if it exists
        if config_path and os.path.exists(config_path):
            try:
                with open(config_path, "r") as f:
                    file_settings = json.load(f)
                    self.settings.update(file_settings)
                logger.info(f"Loaded config from {config_path}")
            except Exception as e:
                logger.error(f"Error reading config file {config_path}: {e}")

        # Override with environment variables if present
        for key in self.settings.keys():
            env_val = os.getenv(key)
            if env_val is not None:
                # Convert type based on default config type
                default_val = DEFAULT_CONFIG[key]
                if isinstance(default_val, bool):
                    self.settings[key] = env_val.lower() in ("true", "1", "yes")
                elif isinstance(default_val, int):
                    try:
                        self.settings[key] = int(env_val)
                    except ValueError:
                        pass
                else:
                    self.settings[key] = env_val

    @property
    def log_file_path(self):
        return self.settings["LOG_FILE_PATH"]

    @property
    def fail_limit(self):
        return self.settings["FAIL_LIMIT"]

    @property
    def fail_window(self):
        return self.settings["FAIL_WINDOW"]

    @property
    def ban_duration(self):
        return self.settings["BAN_DURATION"]

    @property
    def slack_webhook_url(self):
        return self.settings["SLACK_WEBHOOK_URL"]

    @property
    def db_path(self):
        return self.settings["DB_PATH"]

    @property
    def iptables_enabled(self):
        return self.settings["IPTABLES_ENABLED"]

    @property
    def iptables_chain(self):
        return self.settings["IPTABLES_CHAIN"]

    def __str__(self):
        # Return string representation masking sensitive details
        masked = self.settings.copy()
        if masked["SLACK_WEBHOOK_URL"]:
            url = masked["SLACK_WEBHOOK_URL"]
            masked["SLACK_WEBHOOK_URL"] = url[:20] + "..." if len(url) > 20 else "***"
        return json.dumps(masked, indent=2)
