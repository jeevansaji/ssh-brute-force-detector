# Technical Documentation: SSH Brute Force Detection & Prevention System

This document provides a comprehensive technical overview of the system architecture, database schemas, code modules, firewall integrations, and production deployment parameters.

---

## Table of Contents
1. [System Architecture & Lifecycle](#1-system-architecture--lifecycle)
2. [Regex Log Parsing Specifications](#2-regex-log-parsing-specifications)
3. [Database Schema Reference](#3-database-schema-reference)
4. [Module Architecture & API Reference](#4-module-architecture--api-reference)
5. [Firewall & Network Configuration (`iptables`)](#5-firewall--network-configuration-iptables)
6. [Troubleshooting & Diagnostics Guide](#6-troubleshooting--diagnostics-guide)

---

## 1. System Architecture & Lifecycle

The system operates as an event-driven daemon that continuously reads system auth logs, logs state changes, alters firewalls, and dispatches external notifications. 

### IP Ban & Lifecycle Flowchart
```mermaid
stateDiagram-v2
    [*] --> MonitorLogs : Start Daemon
    MonitorLogs --> ParseLine : New Auth Attempt
    ParseLine --> LogAttemptDB : Log success/failure
    
    state ParseLine {
        [*] --> CheckRegex
        CheckRegex --> Success : Accepted
        CheckRegex --> Failure : Failed/Invalid User
    }
    
    Failure --> CheckThreshold : Query DB failures (Last 5m)
    CheckThreshold --> WhitelistCheck : Fail count >= 3?
    WhitelistCheck --> BlockIP : Not Local/Private?
    BlockIP --> DB_BanRecord : Register ban status
    BlockIP --> CreateIptablesRule : Add DROP to SSH_BLOCKLIST
    BlockIP --> SendSlackAlert : Dispatch Rich Notification
    
    CreateIptablesRule --> ActiveBlock
    ActiveBlock --> CleanupThread : Periodically query expiry
    CleanupThread --> UnblockIP : Expiry time reached?
    UnblockIP --> RemoveIptablesRule : Delete DROP rule
    UnblockIP --> DB_UnbanRecord : Mark status='UNBLOCKED'
    RemoveIptablesRule --> [*]
```

### Key Phases:
1. **Startup Synchronization**: On launch, the system queries the SQLite database for active bans and reconciles them with the `iptables` chain. Any missing rule is injected; any stray rule in the firewall not present in the DB active list is pruned.
2. **Real-time Tail Loop**: Monitors `/var/log/auth.log` (or mock logs). Utilizes file stats (inode and size checks) to automatically recover from log rotations (e.g. via `logrotate`) without requiring process restarts.
3. **Detection Threshold Check**: On auth failure, queries SQLite database for failure events from the same IP within the last `FAIL_WINDOW` (default 5 mins). If it equals or exceeds `FAIL_LIMIT` (default 3), the IP is flagged for banning.
4. **Firewall Blocking**: Calls the subprocess wrapper to inject the blocking rule into the custom chain.
5. **Enrichment & Notification**: In parallel to blocking, the system queries `ip-api.com` to resolve IP geolocation details. A Slack notification payload using Block Kit elements is sent to the configured webhook.
6. **Automatic Unbanning**: A background thread runs every 60 seconds. It checks for active bans in the DB whose `expiry_time` has elapsed, removes the firewall rule, updates the DB state, and dispatches an unblock notification to Slack.

---

## 2. Regex Log Parsing Specifications

To ensure high reliability and zero false positives, the parsing engine matches syslog outputs specifically emitted by the `sshd` daemon.

### Regex 1: Failed Password Attempt
* **Pattern**: `sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+) ssh2`
* **Groups**:
  1. `Username` (e.g. `root`, `admin`)
  2. `IP Address` (e.g. `203.0.113.45`)
  3. `Port` (e.g. `50321`)
* **Example Log**: 
  `Jul 10 00:30:15 server sshd[12345]: Failed password for invalid user admin from 203.0.113.45 port 50321 ssh2`

### Regex 2: Invalid User Attempt (No password submitted)
* **Pattern**: `sshd\[\d+\]: Invalid user (\S+) from (\S+) port (\d+)`
* **Groups**:
  1. `Username`
  2. `IP Address`
  3. `Port`
* **Example Log**:
  `Jul 10 00:31:02 server sshd[12346]: Invalid user operator from 203.0.113.45 port 44284`

### Regex 3: Successful SSH Login
* **Pattern**: `sshd\[\d+\]: Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)`
* **Groups**:
  1. `Username`
  2. `IP Address`
  3. `Port`
* **Example Log**:
  `Jul 10 00:36:45 server sshd[12345]: Accepted publickey for root from 198.51.100.12 port 35704 ssh2`

---

## 3. Database Schema Reference

The system utilizes an SQLite database (`auth_monitor.db`) for tracking all state changes, attempts, and firewall logs.

### Table: `auth_logs`
Logs 100% of parsed authentication attempts. Used for auditing and failure threshold calculations.

| Column | Data Type | Key/Index | Description |
|--------|-----------|-----------|-------------|
| `id` | `INTEGER` | `PRIMARY KEY` | Auto-incrementing identifier. |
| `timestamp` | `DATETIME` | Index (Combined) | Event execution time (UTC). Defaults to `CURRENT_TIMESTAMP`. |
| `ip_address` | `TEXT` | Index (Combined) | Originating IPv4 or IPv6 address. |
| `username` | `TEXT` | None | Username attempted during authentication. |
| `port` | `INTEGER` | None | Client source port. |
| `status` | `TEXT` | None | Outcome: `SUCCESS`, `FAILED_PASSWORD`, or `INVALID_USER`. |
| `raw_message` | `TEXT` | None | Raw syslog string for debugging audit trails. |

* **Index**: `idx_auth_logs_ip_time` on `(ip_address, timestamp)` for rapid execution threshold queries.

### Table: `blocked_ips`
Maintains the state of all current and historical IP blocks.

| Column | Data Type | Key/Index | Description |
|--------|-----------|-----------|-------------|
| `ip_address` | `TEXT` | `PRIMARY KEY` | The blocked IP address. |
| `blocked_at` | `DATETIME` | None | Time stamp when block was initiated. |
| `unblocked_at` | `DATETIME` | None | Timestamp when IP was unblocked. `NULL` if still active. |
| `expiry_time` | `DATETIME` | Index (Combined) | Expiration time of ban. `NULL` for permanent bans. |
| `failed_attempts_count` | `INTEGER` | None | Number of failed attempts that triggered the ban. |
| `geolocation_info` | `TEXT` | None | JSON serialized string containing GeoIP data (City, Country, ISP). |
| `status` | `TEXT` | Index (Combined) | Current status of rule: `ACTIVE` or `UNBLOCKED`. |

* **Index**: `idx_blocked_ips_status_expiry` on `(status, expiry_time)` for efficient background cleanup scanning.

---

## 4. Module Architecture & API Reference

### `src/config.py`
Exposes the `Config` object, loading from defaults, custom files, and environment variable overrides.

* **Class `Config(config_path=None)`**:
  - `log_file_path`: Returns path to tail.
  - `fail_limit`: Configured threshold count (default `3`).
  - `fail_window`: Threshold window in seconds (default `300` / 5m).
  - `ban_duration`: Duration of firewall rule in seconds (default `86400` / 24h).
  - `slack_webhook_url`: Location to POST alerts.
  - `db_path`: Database SQLite file path.
  - `iptables_enabled`: Boolean flag.
  - `iptables_chain`: Custom iptables chain to hook rules into.

### `src/database.py`
Controls connection handles and executes database SQL statements.

* **Class `Database(db_path)`**:
  - `log_auth_attempt(ip, username, port, status, raw_message)`: Inserts a record into `auth_logs`.
  - `get_recent_failures_count(ip, window_seconds)`: Counts failed events for an IP since `now() - window_seconds`.
  - `add_block(ip, duration_seconds, failed_count, geo_info_str)`: Inserts/replaces active block data in `blocked_ips` with custom expiry timestamp.
  - `set_ip_unblocked(ip)`: Updates status of blocked IP to `UNBLOCKED` and sets `unblocked_at`.
  - `get_active_blocks()`: Queries database for IPs with status `ACTIVE`.
  - `get_expired_blocks()`: Returns list of IPs with `ACTIVE` status where `expiry_time <= CURRENT_TIMESTAMP`.

### `src/notifier.py`
Asynchronously enriches IP logs with GeoIP parameters and dispatches alert messages to Slack channels.

* **Class `SlackNotifier(webhook_url)`**:
  - `get_geoip_info(ip)`: Connects to `http://ip-api.com/json/{ip}` using standard python `urllib`. If the target is private, loops back, or errors out, returns a clean fallback dictionary.
  - `send_block_notification(ip, failed_count, username, block_duration_seconds, expiry_time_str)`: Dispatches Slack Block Kit JSON containing structured layout cards with emojis.
  - `send_unblock_notification(ip)`: Sends standard message notifying team of expiry and unblock actions.

### `src/utils.py`
Forks subprocess shells to run `iptables` rule configurations on the host's networking namespaces.

* **Class `IPTablesManager(chain_name, enabled)`**:
  - `block_ip(ip)`: Appends rule `iptables -A <chain> -s <ip> -j DROP` (prevents duplication by running `-C` first).
  - `unblock_ip(ip)`: Deletes rule `iptables -D <chain> -s <ip> -j DROP`.
  - `sync_blocked_ips(active_ips)`: Pulls rules listed in `iptables -S <chain>`, logs missing rules, and deletes outdated ones.

### `src/detector.py`
Central loop thread. Orchestrates log streams, regex parsing, queue thresholds, and cleanup loops.

* **Class `SSHDetector(config_path=None)`**:
  - `tail_file(filepath)`: Generates string lines. Retries if log file is missing and handles log rotations by checking file inodes.
  - `process_line(line)`: Directs strings into matching regular expressions and invokes `handle_auth_event()`.
  - `handle_auth_event(...)`: Tracks failure windows and calls `block_offender()` when threshold triggers.
  - `block_offender(...)`: Hooks database records, iptables blockers, and slack alert dispatches.
  - `run_unblock_cleanup_loop()`: Executes every 60 seconds as a background thread to remove expired bans.

---

## 5. Firewall & Network Configuration (`iptables`)

To prevent blocking standard server configurations, the application implements firewall controls through a custom `iptables` chain:

```text
Host Traffic Inbound
       │
       ▼
   ┌───────────┐
   │ INPUT     │
   │ Chain     │
   └─────┬─────┘
         │ (Rule #1 Jump to Chain)
         ▼
   ┌────────────────┐
   │ SSH_BLOCKLIST  │ ──► Matches Blacklisted IP? ──► [DROP]
   │ Chain          │
   └─────┬──────────┘
         │ (No Match: Returns to INPUT)
         ▼
   ┌────────────────┐
   │ Standard Rules │ ──► Allowed? ──► [ACCEPT]
   │ (e.g. port 22) │
   └────────────────┘
```

### Commands Executed Programmatically:
1. **Chain Creation**:
   `iptables -N SSH_BLOCKLIST`
2. **Jump Rule Hook**:
   `iptables -I INPUT 1 -j SSH_BLOCKLIST` (Forces checks at position 1)
3. **Block Rule Addition**:
   `iptables -A SSH_BLOCKLIST -s <IP> -j DROP`
4. **Block Rule Removal**:
   `iptables -D SSH_BLOCKLIST -s <IP> -j DROP`

---

## 6. Troubleshooting & Diagnostics Guide

### Problem: SQLite Database is Locked (`database is locked`)
* **Cause**: Multi-threaded access collision. The tailing process is writing to `auth_logs` while the unblocking thread is querying `blocked_ips`.
* **Resolution**: The system handles connections per-call with context managers. However, if this occurs, adjust database timeout thresholds or confirm that the database is stored on a local volume (avoid network file system mounts like NFS).

### Problem: `iptables: Permission denied` inside Docker
* **Cause**: Container running without capabilities to modify host network frames.
* **Resolution**: Ensure the container has `cap_add: [NET_ADMIN]` configured in `docker-compose.yml`. If running on a highly hardened system (like SELinux/AppArmor enabled kernels), you may need to append `privileged: true` as a last resort fallback.

### Problem: Slack Notifications Timeout / GeoIP Errors
* **Cause**: Container has no outbound DNS resolution or internet routing.
* **Resolution**: Verify that the container's network stack can resolve hosts. Since it uses `network_mode: host` to manage `iptables`, it inherits the host's DNS settings directly. Ensure firewall policies allow the host to execute outward HTTP calls.
