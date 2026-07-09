# SSH Brute Force Detection & Prevention System

A Dockerized security monitoring system written in Python that tails system authentication logs, detects brute-force SSH attacks, automatically blocks malicious IP addresses using `iptables` rules, and alerts system administrators via Slack with rich geolocation data.

## Features

- 🛡️ **Automated Firewall Rules**: Dynamically creates a custom `iptables` chain (`SSH_BLOCKLIST`) and blocks attacking IPs after a configurable threshold (default: 3 failed attempts in 5 minutes).
- 🕒 **Temporary or Permanent Bans**: Automatically manages bans, unblocking IPs after their ban duration expires (default: 24 hours).
- 💬 **Rich Slack Alerts**: Sends real-time notifications to Slack containing the attacker's IP, target username, block duration, and enriched GeoIP data (City, Country, ISP) using a public GeoIP API.
- 🗄️ **Persistent Event Logging**: Stores 100% of SSH authentication attempts (success, failure, invalid users) and block actions in a lightweight SQLite database (`auth_monitor.db`).
- 🔄 **Self-Healing State Sync**: On container startup or reboot, the system automatically cross-references active blocks in the SQLite database with host `iptables` rules and synchronizes them to ensure continuous protection.
- ⚙️ **Process Management**: Managed via `supervisord` inside the container for process monitoring, automatic recovery, and clean logging.
- 🧪 **Built-in Mock Tester**: Includes a log simulation script allowing you to test the entire pipeline (including Slack notifications and block logs) without attacking your own server.

---

## Screenshots

| Terminal Execution Logs | Slack Security Alert Notification |
|-------------------------|-----------------------------------|
| ![Terminal Logs](assets/terminal_logs.png) | ![Slack Webhook Alert](assets/slack_alert.png) |

---

## System Architecture

```mermaid
graph TD
    HostLogs[Host /var/log/auth.log] -->|Mounted Volume| Container[Docker Container]
    Container -->|Supervisord| DetectorService[Python Detector Daemon]
    Container -->|Supervisord| MockLogService[Mock Log Generator (Optional/Dev)]
    
    DetectorService -->|Tails & Parses| AuthEvents{Failed Logins?}
    AuthEvents -->|Yes, 3 failed in 5 min| BlockAction[Block Action]
    
    BlockAction -->|Write Log| DB[(SQLite Database)]
    BlockAction -->|Execute shell| IPTables[iptables -A SSH_BLOCKLIST]
    BlockAction -->|Send JSON| Slack[Slack Webhook API]
    
    IPTables -->|Blocks Traffic| HostFirewall[Host Firewall]
```

---

## Configuration Options

You can configure the system by modifying the environment variables in `docker-compose.yml`:

| Environment Variable | Default Value | Description |
|----------------------|---------------|-------------|
| `LOG_FILE_PATH` | `/var/log/auth.log` | Path to monitor. `/var/log/auth.log` (Ubuntu/Debian) or `/var/log/secure` (CentOS/RHEL). |
| `FAIL_LIMIT` | `3` | Number of failed logins before an IP is blocked. |
| `FAIL_WINDOW` | `300` | Window (seconds) to count failed attempts (e.g., 300 = 5 minutes). |
| `BAN_DURATION` | `86400` | Expiration (seconds) of firewall block (e.g., 86400 = 24 hours). Set to `0` for permanent bans. |
| `IPTABLES_ENABLED` | `true` | Set to `false` for "dry-run" mode (prints firewall commands to log but doesn't modify rules). |
| `IPTABLES_CHAIN` | `SSH_BLOCKLIST` | Name of the custom iptables chain to hook into the firewall. |
| `SLACK_WEBHOOK_URL` | *(empty)* | Slack Incoming Webhook URL for channel notifications. |
| `ENABLE_MOCK_LOGS` | `false` | Enable the mock authentication log generator (strictly for local testing). |

---

## Getting Started

### Prerequisites

- Linux host running an SSH daemon
- Docker and Docker Compose
- Root or `sudo` privileges on the host (required for container `NET_ADMIN` capability to edit iptables)

### Production Deployment

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/yourusername/ssh-brute-force-detector.git
   cd ssh-brute-force-detector
   ```

2. **Configure your Settings**:
   Open `docker-compose.yml` and paste your Slack Webhook URL under `SLACK_WEBHOOK_URL`.

3. **Verify Auth Log Path**:
   Ensure the volume mount `/var/log` maps to where your host writes SSH logs. Ubuntu/Debian writes to `/var/log/auth.log`, while CentOS/RHEL writes to `/var/log/secure`.

4. **Start the Container**:
   ```bash
   sudo docker-compose up -d --build
   ```

5. **Verify Logs**:
   ```bash
   sudo docker-compose logs -f
   ```

---

## Testing / Verification Mode (No SSH Attack Required)

To verify the system works without lockouts or modifying your production firewall, follow these steps:

1. **Prepare docker-compose.yml for Mocking**:
   Configure the environment variables to use mock logs and dry-run mode:
   ```yaml
   environment:
     - LOG_FILE_PATH=/app/logs/auth.log
     - IPTABLES_ENABLED=false
     - ENABLE_MOCK_LOGS=true
     - SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
   ```

2. **Start the Environment**:
   ```bash
   sudo docker-compose up -d --build
   ```

3. **Watch the logs**:
   ```bash
   sudo docker-compose logs -f
   ```
   You will see:
   - The mock generator appending successful and failed logins.
   - The detector tailing the log, parsing events, and checking failure thresholds.
   - An alert triggered for IP `203.0.113.45` after 3 failed password attempts.
   - The dry-run log indicating it would block the IP, and a Slack alert sent successfully.

4. **Inspect the SQLite Database**:
   Log into the container or read the local SQLite database file to see recorded attempts:
   ```bash
   sqlite3 data/auth_monitor.db "SELECT * FROM auth_logs;"
   sqlite3 data/auth_monitor.db "SELECT * FROM blocked_ips;"
   ```

---

## Firewall Management & Cleanup

Because the detector creates and manages rules inside a dedicated `SSH_BLOCKLIST` chain, managing rules is simple:

### View current blocked IPs in firewall
```bash
sudo iptables -L SSH_BLOCKLIST -n -v
```

### Manually unblock an IP
```bash
sudo iptables -D SSH_BLOCKLIST -s <IP> -j DROP
```

### Flush all blocks (Warning: bypasses database state, though database unblocker will re-sync or clean up)
```bash
sudo iptables -F SSH_BLOCKLIST
```

---

## Development & Local Testing

The project is structured with pure Python 3 modules using only standard library imports to keep the container extremely lightweight:

```
ssh-brute-force-detector/
├── docker-compose.yml
├── Dockerfile
├── README.md
├── supervisord.conf
├── config.json.example
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── config.py         # Config loader (JSON & Env)
│   ├── database.py       # SQLite data layer
│   ├── detector.py       # Log tailing & parsing loop
│   ├── notifier.py       # Slack integration & GeoIP
│   └── utils.py          # iptables command executor
└── scripts/
    └── mock_log_generator.py
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.
