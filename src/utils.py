import subprocess
import logging
import shutil

logger = logging.getLogger("SSHDetector")

class IPTablesManager:
    def __init__(self, chain_name="SSH_BLOCKLIST", enabled=True):
        self.chain = chain_name
        self.enabled = enabled
        
        if self.enabled:
            self._verify_environment()
            self._initialize_chain()

    def _verify_environment(self):
        """Verifies if iptables command is available in the environment"""
        if not shutil.which("iptables"):
            logger.warning("iptables command not found in PATH. Disabling active firewall modifications.")
            self.enabled = False

    def _run_cmd(self, args):
        """Helper to run system commands and return success status"""
        if not self.enabled:
            logger.info(f"[DRY-RUN] Would run: {' '.join(args)}")
            return True
            
        try:
            # Run command capturing stderr
            res = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode == 0:
                return True
            else:
                # Some checks (like -C check rules) return non-zero if rule doesn't exist, which is normal
                logger.debug(f"Command {' '.join(args)} returned non-zero code {res.returncode}: {res.stderr.strip()}")
                return False
        except Exception as e:
            logger.error(f"Failed to execute command {' '.join(args)}: {e}")
            return False

    def _initialize_chain(self):
        """Creates the custom blocklist chain and hooks it to INPUT chain"""
        logger.info(f"Initializing iptables chain '{self.chain}'...")
        
        # 1. Create custom chain if it doesn't exist
        # We can try to create it. If it returns false, it might already exist.
        if not self._run_cmd(["iptables", "-N", self.chain]):
            logger.debug(f"Chain '{self.chain}' might already exist.")

        # 2. Check if INPUT has a jump to our chain. If not, insert it at the top (position 1)
        has_jump = self._run_cmd(["iptables", "-C", "INPUT", "-j", self.chain])
        if not has_jump:
            logger.info(f"Adding jump rule from INPUT to {self.chain}")
            # Insert at the very top of INPUT
            success = self._run_cmd(["iptables", "-I", "INPUT", "1", "-j", self.chain])
            if not success:
                logger.error("Failed to inject blocklist chain jump rule into INPUT! Firewall blocking may not work.")
        else:
            logger.info(f"Jump rule from INPUT to {self.chain} is already active.")

    def block_ip(self, ip):
        """Blocks an IP address by adding it to our custom chain"""
        # First check if the IP is already in our chain to prevent duplicate rules
        is_blocked = self._run_cmd(["iptables", "-C", self.chain, "-s", ip, "-j", "DROP"])
        if is_blocked:
            logger.info(f"IP {ip} is already blocked in iptables.")
            return True

        logger.warning(f"Blocking IP {ip} using iptables...")
        success = self._run_cmd(["iptables", "-A", self.chain, "-s", ip, "-j", "DROP"])
        if success:
            logger.info(f"Successfully blocked IP {ip} in firewall.")
        return success

    def unblock_ip(self, ip):
        """Unblocks an IP address by removing it from our custom chain"""
        # Check if the IP is in our chain
        is_blocked = self._run_cmd(["iptables", "-C", self.chain, "-s", ip, "-j", "DROP"])
        if not is_blocked:
            logger.info(f"IP {ip} is not present in iptables chain. No action needed.")
            return True

        logger.info(f"Unblocking IP {ip} from iptables...")
        success = self._run_cmd(["iptables", "-D", self.chain, "-s", ip, "-j", "DROP"])
        if success:
            logger.info(f"Successfully unblocked IP {ip} from firewall.")
        return success

    def sync_blocked_ips(self, active_ips):
        """Ensures iptables rules match the database active blocks list.
        Useful for startup reconciliation."""
        if not self.enabled:
            return
            
        logger.info("Synchronizing database active blocks with iptables...")
        active_set = set(active_ips)
        
        # Get list of current rules in our chain
        try:
            res = subprocess.run(["iptables", "-S", self.chain], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode != 0:
                logger.error(f"Could not list rules in chain {self.chain}: {res.stderr}")
                return
                
            current_blocked = set()
            for line in res.stdout.splitlines():
                # Line looks like: -A SSH_BLOCKLIST -s 1.2.3.4/32 -j DROP
                parts = line.split()
                if "-s" in parts:
                    idx = parts.index("-s")
                    ip_subnet = parts[idx+1]
                    # strip mask /32 if present
                    ip = ip_subnet.split("/")[0]
                    current_blocked.add(ip)
                    
            # 1. Block any IP that is active in DB but missing from iptables
            for ip in active_set:
                if ip not in current_blocked:
                    logger.info(f"Startup Reconcile: IP {ip} is active in DB but missing from iptables. Re-blocking.")
                    self.block_ip(ip)
                    
            # 2. Unblock any IP that is blocked in iptables but not active in DB
            for ip in current_blocked:
                if ip not in active_set:
                    logger.info(f"Startup Reconcile: IP {ip} is blocked in iptables but not active in DB. Unblocking.")
                    self.unblock_ip(ip)
                    
        except Exception as e:
            logger.error(f"Error during iptables startup reconciliation: {e}")
