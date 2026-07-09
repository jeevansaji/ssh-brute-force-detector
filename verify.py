import os
import subprocess
import time
import sqlite3
import shutil

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(PROJECT_DIR, "logs", "auth.log")
DB_FILE = os.path.join(PROJECT_DIR, "data", "auth_monitor.db")

def cleanup():
    print("Cleaning up old test files...")
    for path in [LOG_FILE, DB_FILE]:
        if os.path.exists(path):
            try:
                os.remove(path)
                print(f"Removed: {path}")
            except Exception as e:
                print(f"Failed to remove {path}: {e}")
                
    # Remove directories if empty
    for d in [os.path.join(PROJECT_DIR, "logs"), os.path.join(PROJECT_DIR, "data")]:
        if os.path.exists(d):
            try:
                shutil.rmtree(d)
                print(f"Removed directory: {d}")
            except Exception as e:
                print(f"Failed to remove directory {d}: {e}")

def run_test():
    cleanup()
    
    # Create directories
    os.makedirs(os.path.join(PROJECT_DIR, "logs"), exist_ok=True)
    os.makedirs(os.path.join(PROJECT_DIR, "data"), exist_ok=True)

    print("\n1. Starting SSH Detector in dry-run mode...")
    env = os.environ.copy()
    env["LOG_FILE_PATH"] = LOG_FILE
    env["DB_PATH"] = DB_FILE
    env["IPTABLES_ENABLED"] = "false"
    env["ENABLE_MOCK_LOGS"] = "false" # Keep mock generator off from detector's side since we run it manually
    env["PYTHONPATH"] = PROJECT_DIR

    detector_proc = subprocess.Popen(
        ["python3", "-u", "-m", "src.detector"],
        cwd=PROJECT_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )

    # Wait a moment for detector to initialize
    time.sleep(1.5)

    print("\n2. Starting Mock Log Generator to simulate traffic...")
    env_mock = os.environ.copy()
    env_mock["LOG_FILE_PATH"] = LOG_FILE
    env_mock["ENABLE_MOCK_LOGS"] = "true"
    
    mock_proc = subprocess.Popen(
        ["python3", "-u", "scripts/mock_log_generator.py"],
        cwd=PROJECT_DIR,
        env=env_mock,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True
    )

    # Let the simulation run for 15 seconds.
    # The scenario has sleeps: 2s (normal traffic) * 3 + 2s (1st fail) + 2s (2nd fail) + 5s (3rd fail/ban) = ~15 seconds.
    # This should be enough to trigger the first ban on 203.0.113.45.
    print("Running simulation scenario (18 seconds)...")
    for i in range(18):
        time.sleep(1)
        # Flush outputs to console so we can see what's happening
        while True:
            # Check non-blocking read
            # For simplicity we will read and print after execution, but let's print a tick
            sys.stdout.write(".")
            sys.stdout.flush()
            break

    print("\n\n3. Terminating processes...")
    mock_proc.terminate()
    detector_proc.terminate()
    
    try:
        mock_proc.wait(timeout=2)
        detector_proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        mock_proc.kill()
        detector_proc.kill()

    print("\n4. Displaying Detector Process Output:")
    det_out, _ = detector_proc.communicate()
    print("="*60)
    print(det_out)
    print("="*60)

    print("\n5. Displaying Mock Generator Process Output:")
    mock_out, _ = mock_proc.communicate()
    print("="*60)
    print(mock_out)
    print("="*60)

    print("\n6. Verifying Database contents...")
    if not os.path.exists(DB_FILE):
        print("FAIL: SQLite Database was not created!")
        return False

    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    print("\n--- AUTH LOGS TABLE ---")
    cursor.execute("SELECT timestamp, ip_address, username, status FROM auth_logs")
    logs = cursor.fetchall()
    for log in logs:
        print(f"[{log['timestamp']}] IP: {log['ip_address']:15} User: {log['username']:10} Status: {log['status']}")

    print("\n--- BLOCKED IPS TABLE ---")
    cursor.execute("SELECT ip_address, blocked_at, failed_attempts_count, status, geolocation_info FROM blocked_ips")
    blocks = cursor.fetchall()
    for block in blocks:
        print(f"Blocked: {block['ip_address']:15} At: {block['blocked_at']} Count: {block['failed_attempts_count']} Status: {block['status']}")
        print(f"  GeoIP: {block['geolocation_info']}")

    conn.close()

    # Simple validations
    has_attempts = len(logs) > 0
    has_blocks = len(blocks) > 0
    blocked_ips_list = [b['ip_address'] for b in blocks]
    correct_block_detected = "203.0.113.45" in blocked_ips_list

    print("\nVerification Summary:")
    print(f"- Auth attempts logged: {'PASS' if has_attempts else 'FAIL'}")
    print(f"- Blocked IPs recorded: {'PASS' if has_blocks else 'FAIL'}")
    print(f"- Correct attacker IP banned (203.0.113.45): {'PASS' if correct_block_detected else 'FAIL'}")

    if has_attempts and has_blocks and correct_block_detected:
        print("\nSTATUS: ALL TESTS PASSED SUCCESSFULLY!")
        return True
    else:
        print("\nSTATUS: TEST FAILURE!")
        return False

if __name__ == "__main__":
    import sys
    success = run_test()
    sys.exit(0 if success else 1)
