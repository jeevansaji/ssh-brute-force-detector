import os
import time
import random
import sys
from datetime import datetime

# Determine where to write the mock logs
LOG_PATH = os.getenv("LOG_FILE_PATH", "/app/logs/auth.log")

# Sample IP addresses and usernames to simulate
MOCK_IPS = [
    "192.168.1.10", "192.168.1.11",  # Local safe
    "198.51.100.12", "203.0.113.45", "185.220.101.5",  # Remote external
    "45.55.12.98", "8.8.8.8"
]

MOCK_USERS = [
    "root", "admin", "ubuntu", "user", "guest", "test", "postgres", "mysql"
]

def ensure_directory_exists(filepath):
    directory = os.path.dirname(filepath)
    if directory and not os.path.exists(directory):
        os.makedirs(directory, exist_ok=True)

def get_timestamp_string():
    # Format matches system syslog format: "Jul 10 00:30:15"
    return datetime.now().strftime("%b %d %H:%M:%S")

def write_log(msg):
    ensure_directory_exists(LOG_PATH)
    timestamp = get_timestamp_string()
    hostname = "auth-mock-server"
    full_line = f"{timestamp} {hostname} {msg}\n"
    with open(LOG_PATH, "a") as f:
        f.write(full_line)
    print(f"[MOCK WRITER] Appended: {full_line.strip()}", flush=True)

def simulate_success(ip, user):
    port = random.randint(30000, 60000)
    write_log(f"sshd[12345]: Accepted publickey for {user} from {ip} port {port} ssh2")

def simulate_failed_password(ip, user):
    port = random.randint(30000, 60000)
    write_log(f"sshd[12346]: Failed password for {user} from {ip} port {port} ssh2")

def simulate_invalid_user(ip, user):
    port = random.randint(30000, 60000)
    write_log(f"sshd[12347]: Invalid user {user} from {ip} port {port}")
    # Often followed by failed password for invalid user
    write_log(f"sshd[12347]: Failed password for invalid user {user} from {ip} port {port} ssh2")

def run_simulation():
    if os.getenv("ENABLE_MOCK_LOGS", "false").lower() != "true":
        print("Mock log generator is disabled. Set ENABLE_MOCK_LOGS=true to enable it.", flush=True)
        sys.exit(0)
        
    print(f"Starting SSH Auth Log Simulation writing to: {LOG_PATH}", flush=True)
    
    # 1. Warm-up: Write some successful and occasional failed logins
    print("Simulating normal SSH traffic...", flush=True)
    for _ in range(3):
        simulate_success(random.choice(MOCK_IPS), random.choice(MOCK_USERS))
        time.sleep(2)

    # 2. Trigger Brute Force Attack from IP 203.0.113.45 (user: admin)
    attacker_ip = "203.0.113.45"
    print(f"Simulating brute force attack from {attacker_ip}...", flush=True)
    
    # 1st Failure
    simulate_failed_password(attacker_ip, "admin")
    time.sleep(2)
    
    # 2nd Failure
    simulate_invalid_user(attacker_ip, "operator")
    time.sleep(2)
    
    # 3rd Failure (Should trigger ban)
    simulate_failed_password(attacker_ip, "admin")
    time.sleep(5)
    
    # Write another attempt from the banned IP to show it's blocked 
    # (The script logs it, but in reality, the firewall would drop it before logging,
    # however we log it here to verify that the detector does not ban again / handles it)
    simulate_failed_password(attacker_ip, "root")
    time.sleep(2)
    
    # 3. Simulate another attack from IP 185.220.101.5 (user: postgres)
    attacker_ip_2 = "185.220.101.5"
    print(f"Simulating second brute force attack from {attacker_ip_2}...", flush=True)
    simulate_failed_password(attacker_ip_2, "postgres")
    time.sleep(1)
    simulate_failed_password(attacker_ip_2, "postgres")
    time.sleep(1)
    simulate_failed_password(attacker_ip_2, "postgres")
    time.sleep(5)

    # 4. Stay active, trickle logs slowly so the container doesn't exit if supervised
    print("Simulation scenario finished. Entering trickle mode...", flush=True)
    while True:
        action = random.choice(["success", "fail_password", "invalid_user"])
        ip = random.choice(MOCK_IPS)
        user = random.choice(MOCK_USERS)
        
        if action == "success":
            simulate_success(ip, user)
        elif action == "fail_password":
            simulate_failed_password(ip, user)
        elif action == "invalid_user":
            simulate_invalid_user(ip, user)
            
        # Sleep between 10 to 30 seconds
        time.sleep(random.randint(10, 30))

if __name__ == "__main__":
    # If run with --scenario-only, just run the scenario and exit
    # otherwise loop indefinitely.
    try:
        run_simulation()
    except KeyboardInterrupt:
        print("\nMock generator stopped.")
