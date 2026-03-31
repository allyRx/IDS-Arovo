#!/usr/bin/env python3
"""
IDS-Arovo: Intrusion Detection Agent
=====================================
Monitors system logs, network activity, and file changes,
then sends real-time alerts to the dashboard backend.

Usage:
    sudo python3 ids_agent.py                              # Default: dashboard at localhost:3000
    sudo python3 ids_agent.py --dashboard-url http://192.168.1.100:3000
    sudo python3 ids_agent.py --config /path/to/ids_config.json
"""

import json
import time
import re
import os
import sys
import hashlib
import subprocess
import threading
import logging
import argparse
from datetime import datetime
from pathlib import Path

try:
    import requests
    import psutil
except ImportError:
    print("[!] Installing required packages...")
    os.system("pip3 install requests psutil")
    import requests
    import psutil

# ─────────────────────────────────────────────────────────
# CLI Arguments
# ─────────────────────────────────────────────────────────
parser = argparse.ArgumentParser(description="IDS-Arovo Intrusion Detection Agent")
parser.add_argument("--dashboard-url", default=None,
                    help="Dashboard URL (ex: http://192.168.1.100:3000)")
parser.add_argument("--config", default=None,
                    help="Path to config JSON file")
parser.add_argument("--check-interval", type=int, default=None,
                    help="Check interval in seconds (default: 2)")
args = parser.parse_args()

# ─────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────
def find_config_path():
    """Search for config file in multiple locations."""
    search_paths = [
        args.config,
        "./ids_config.json",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "ids_config.json"),
        "/opt/ids/ids_config.json",
        os.path.expanduser("~/.ids-arovo/ids_config.json"),
    ]
    for path in search_paths:
        if path and os.path.exists(path):
            return path
    return None


def detect_nginx_log():
    """Auto-detect the nginx access log path."""
    candidates = [
        "/var/log/nginx/access.log",
        "/var/log/nginx/vulnerable-app-access.log",
        "/var/log/apache2/access.log",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return "/var/log/nginx/access.log"  # default


def setup_logging():
    """Setup logging with fallback if /var/log/ids is not writable."""
    log_paths = [
        "/var/log/ids/agent.log",
        os.path.expanduser("~/ids_agent.log"),
        "/tmp/ids_agent.log",
    ]
    handlers = [logging.StreamHandler(sys.stdout)]

    for log_path in log_paths:
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            handlers.append(logging.FileHandler(log_path))
            break
        except (PermissionError, OSError):
            continue

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s',
        handlers=handlers
    )
    return logging.getLogger("IDS-Agent")


logger = setup_logging()


def load_config():
    """Load configuration from JSON file or generate defaults."""
    config_path = find_config_path()
    if config_path:
        logger.info(f"Loading config from: {config_path}")
        with open(config_path, "r") as f:
            return json.load(f)

    # Auto-detect settings
    nginx_log = detect_nginx_log()
    return {
        "dashboard_url": "http://localhost:3000",
        "alert_endpoint": "/api/alerts",
        "check_interval": 2,
        "monitored_logs": [
            "/var/log/auth.log",
            "/var/log/syslog",
            nginx_log,
            "/var/log/snort/alert"
        ],
        "monitored_files": [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/ssh/sshd_config",
            "/etc/sudoers"
        ]
    }


config = load_config()

# CLI args override config file
DASHBOARD_URL = args.dashboard_url or config["dashboard_url"]
ALERT_ENDPOINT = config.get("alert_endpoint", "/api/alerts")
CHECK_INTERVAL = args.check_interval or config.get("check_interval", 2)


# ─────────────────────────────────────────────────────────
# Alert Sender
# ─────────────────────────────────────────────────────────
def send_alert(alert_type, severity, message, source, details=None):
    """Send alert to the dashboard backend."""
    alert = {
        "timestamp": datetime.now().isoformat(),
        "type": alert_type,
        "severity": severity,
        "message": message,
        "source": source,
        "details": details or {},
        "hostname": os.uname().nodename,
        "agent_version": "1.0.0"
    }

    try:
        url = f"{DASHBOARD_URL}{ALERT_ENDPOINT}"
        response = requests.post(url, json=alert, timeout=5)
        if response.status_code == 200:
            logger.info(f"Alert sent: [{severity}] {message}")
        else:
            logger.warning(f"Dashboard returned {response.status_code}")
    except requests.exceptions.ConnectionError:
        logger.warning(f"Cannot reach dashboard at {DASHBOARD_URL}")
    except Exception as e:
        logger.error(f"Error sending alert: {e}")


# ─────────────────────────────────────────────────────────
# Auth Log Monitor (SSH brute force, sudo, login failures)
# ─────────────────────────────────────────────────────────
class AuthLogMonitor:
    def __init__(self):
        self.log_path = "/var/log/auth.log"
        self.last_position = self._get_file_size()
        self.failed_attempts = {}
        self.BRUTE_FORCE_THRESHOLD = 3
        self.BRUTE_FORCE_WINDOW = 60  # seconds

    def _get_file_size(self):
        try:
            return os.path.getsize(self.log_path)
        except OSError:
            return 0

    def check(self):
        """Check auth.log for new entries."""
        try:
            current_size = self._get_file_size()
            if current_size < self.last_position:
                self.last_position = 0  # Log rotated

            if current_size == self.last_position:
                return

            with open(self.log_path, "r") as f:
                f.seek(self.last_position)
                new_lines = f.readlines()
                self.last_position = f.tell()

            for line in new_lines:
                self._analyze_line(line.strip())

        except Exception as e:
            logger.error(f"AuthLogMonitor error: {e}")

    def _analyze_line(self, line):
        # Failed password attempt
        match = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", line)
        if match:
            user, ip = match.groups()
            self._track_failed_attempt(user, ip, line)
            send_alert(
                alert_type="AUTH_FAILURE",
                severity="MEDIUM",
                message=f"Failed login attempt for user '{user}' from {ip}",
                source="auth.log",
                details={"user": user, "source_ip": ip, "raw_log": line}
            )
            return

        # Successful login
        match = re.search(r"Accepted (\S+) for (\S+) from (\S+)", line)
        if match:
            method, user, ip = match.groups()
            send_alert(
                alert_type="AUTH_SUCCESS",
                severity="INFO",
                message=f"Successful login: user '{user}' from {ip} via {method}",
                source="auth.log",
                details={"user": user, "source_ip": ip, "method": method}
            )
            return

        # Root login attempt
        if "root" in line and ("Failed" in line or "Accepted" in line):
            severity = "CRITICAL" if "Accepted" in line else "HIGH"
            send_alert(
                alert_type="ROOT_ACCESS",
                severity=severity,
                message=f"Root access attempt detected",
                source="auth.log",
                details={"raw_log": line}
            )
            return

        # Sudo usage
        match = re.search(r"sudo:\s+(\S+)\s+:", line)
        if match:
            user = match.group(1)
            send_alert(
                alert_type="SUDO_USAGE",
                severity="LOW",
                message=f"Sudo command executed by '{user}'",
                source="auth.log",
                details={"user": user, "raw_log": line}
            )

    def _track_failed_attempt(self, user, ip, line):
        key = f"{user}@{ip}"
        now = time.time()

        if key not in self.failed_attempts:
            self.failed_attempts[key] = []

        self.failed_attempts[key].append(now)

        # Clean old entries
        self.failed_attempts[key] = [
            t for t in self.failed_attempts[key]
            if now - t < self.BRUTE_FORCE_WINDOW
        ]

        if len(self.failed_attempts[key]) >= self.BRUTE_FORCE_THRESHOLD:
            send_alert(
                alert_type="BRUTE_FORCE",
                severity="HIGH",
                message=f"Brute force attack detected: {len(self.failed_attempts[key])} failed attempts for '{user}' from {ip}",
                source="auth.log",
                details={
                    "user": user,
                    "source_ip": ip,
                    "attempt_count": len(self.failed_attempts[key]),
                    "window_seconds": self.BRUTE_FORCE_WINDOW
                }
            )
            self.failed_attempts[key] = []


# ─────────────────────────────────────────────────────────
# Nginx Access Log Monitor (Web attacks)
# ─────────────────────────────────────────────────────────
class WebLogMonitor:
    # SQL Injection patterns
    SQL_PATTERNS = [
        r"(?:UNION\s+SELECT|UNION\s+ALL\s+SELECT)",
        r"(?:OR\s+1\s*=\s*1|OR\s+'1'\s*=\s*'1')",
        r"(?:AND\s+1\s*=\s*1|AND\s+'1'\s*=\s*'1')",
        r"(?:DROP\s+TABLE|ALTER\s+TABLE|INSERT\s+INTO)",
        r"(?:--|;|'|\"|%27|%22)",
        r"(?:SLEEP\s*\(|BENCHMARK\s*\(|WAITFOR\s+DELAY)",
    ]

    # XSS patterns
    XSS_PATTERNS = [
        r"<script",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*=",
        r"onclick\s*=",
        r"alert\s*\(",
        r"document\.cookie",
        r"eval\s*\(",
    ]

    # Directory traversal patterns
    TRAVERSAL_PATTERNS = [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e%2f",
        r"%2e%2e/",
        r"etc/passwd",
        r"etc/shadow",
        r"boot\.ini",
        r"win\.ini",
    ]

    def __init__(self):
        self.log_path = detect_nginx_log()
        self.last_position = self._get_file_size()
        self.request_count = {}
        self.DOS_THRESHOLD = 50
        self.DOS_WINDOW = 10

    def _get_file_size(self):
        try:
            return os.path.getsize(self.log_path)
        except OSError:
            return 0

    def check(self):
        """Check nginx access log for suspicious requests."""
        try:
            current_size = self._get_file_size()
            if current_size < self.last_position:
                self.last_position = 0

            if current_size == self.last_position:
                return

            with open(self.log_path, "r") as f:
                f.seek(self.last_position)
                new_lines = f.readlines()
                self.last_position = f.tell()

            for line in new_lines:
                self._analyze_request(line.strip())

        except Exception as e:
            logger.error(f"WebLogMonitor error: {e}")

    def _analyze_request(self, line):
        # Parse nginx log format
        match = re.match(
            r'(\S+) - - \[(.+?)\] "(\S+) (.+?) \S+" (\d+) (\d+) "(.+?)" "(.+?)"',
            line
        )
        if not match:
            return

        ip, timestamp, method, path, status, size, referer, user_agent = match.groups()

        # Track request rate for DoS detection
        self._track_request_rate(ip)

        # Check for SQL injection
        for pattern in self.SQL_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                send_alert(
                    alert_type="SQL_INJECTION",
                    severity="HIGH",
                    message=f"SQL Injection attempt from {ip}: {path}",
                    source="nginx_access",
                    details={"source_ip": ip, "path": path, "method": method, "pattern": pattern}
                )
                return

        # Check for XSS
        for pattern in self.XSS_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                send_alert(
                    alert_type="XSS_ATTACK",
                    severity="HIGH",
                    message=f"XSS attempt from {ip}: {path}",
                    source="nginx_access",
                    details={"source_ip": ip, "path": path, "method": method}
                )
                return

        # Check for directory traversal
        for pattern in self.TRAVERSAL_PATTERNS:
            if re.search(pattern, path, re.IGNORECASE):
                send_alert(
                    alert_type="DIR_TRAVERSAL",
                    severity="HIGH",
                    message=f"Directory traversal attempt from {ip}: {path}",
                    source="nginx_access",
                    details={"source_ip": ip, "path": path, "method": method}
                )
                return

        # Check for scanner user agents
        scanner_agents = ["nikto", "sqlmap", "dirbuster", "gobuster", "nmap", "masscan"]
        for scanner in scanner_agents:
            if scanner.lower() in user_agent.lower():
                send_alert(
                    alert_type="SCANNER_DETECTED",
                    severity="MEDIUM",
                    message=f"Security scanner detected from {ip}: {scanner}",
                    source="nginx_access",
                    details={"source_ip": ip, "scanner": scanner, "user_agent": user_agent}
                )
                return

    def _track_request_rate(self, ip):
        now = time.time()
        if ip not in self.request_count:
            self.request_count[ip] = []

        self.request_count[ip].append(now)
        self.request_count[ip] = [
            t for t in self.request_count[ip]
            if now - t < self.DOS_WINDOW
        ]

        if len(self.request_count[ip]) >= self.DOS_THRESHOLD:
            send_alert(
                alert_type="DOS_ATTACK",
                severity="CRITICAL",
                message=f"Possible DoS attack from {ip}: {len(self.request_count[ip])} requests in {self.DOS_WINDOW}s",
                source="nginx_access",
                details={
                    "source_ip": ip,
                    "request_count": len(self.request_count[ip]),
                    "window_seconds": self.DOS_WINDOW
                }
            )
            self.request_count[ip] = []


# ─────────────────────────────────────────────────────────
# Snort Alert Monitor
# ─────────────────────────────────────────────────────────
class SnortMonitor:
    def __init__(self):
        self.log_path = "/var/log/snort/alert"
        self.last_position = self._get_file_size()

    def _get_file_size(self):
        try:
            return os.path.getsize(self.log_path)
        except OSError:
            return 0

    def check(self):
        """Check Snort alert log for new alerts."""
        try:
            current_size = self._get_file_size()
            if current_size < self.last_position:
                self.last_position = 0

            if current_size == self.last_position:
                return

            with open(self.log_path, "r") as f:
                f.seek(self.last_position)
                new_lines = f.readlines()
                self.last_position = f.tell()

            for line in new_lines:
                self._analyze_alert(line.strip())

        except Exception as e:
            logger.error(f"SnortMonitor error: {e}")

    def _analyze_alert(self, line):
        if not line or line.startswith("#"):
            return

        # Parse Snort fast alert format
        match = re.match(r"(\S+ \S+)\s+\[\*\*\]\s+\[(.+?)\]\s+(.+?)\s+\[\*\*\]", line)
        if match:
            timestamp, sid, message = match.groups()

            severity = "MEDIUM"
            alert_type = "SNORT_ALERT"

            if "CRITICAL" in message or "Flood" in message or "Reverse Shell" in message:
                severity = "CRITICAL"
            elif "Brute Force" in message or "SQL Injection" in message or "XSS" in message:
                severity = "HIGH"
            elif "Scan" in message:
                severity = "MEDIUM"

            if "Port Scan" in message or "Scan" in message:
                alert_type = "PORT_SCAN"
            elif "Brute Force" in message:
                alert_type = "BRUTE_FORCE"
            elif "Flood" in message or "DoS" in message:
                alert_type = "DOS_ATTACK"
            elif "SQL" in message:
                alert_type = "SQL_INJECTION"
            elif "XSS" in message:
                alert_type = "XSS_ATTACK"
            elif "Traversal" in message:
                alert_type = "DIR_TRAVERSAL"
            elif "Reverse Shell" in message:
                alert_type = "REVERSE_SHELL"

            send_alert(
                alert_type=alert_type,
                severity=severity,
                message=message.strip(),
                source="snort",
                details={"sid": sid, "raw_alert": line}
            )


# ─────────────────────────────────────────────────────────
# File Integrity Monitor
# ─────────────────────────────────────────────────────────
class FileIntegrityMonitor:
    def __init__(self):
        self.monitored_files = config.get("monitored_files", [])
        self.file_hashes = {}
        self._initialize_hashes()

    def _initialize_hashes(self):
        for filepath in self.monitored_files:
            self.file_hashes[filepath] = self._compute_hash(filepath)

    def _compute_hash(self, filepath):
        try:
            with open(filepath, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except (FileNotFoundError, PermissionError):
            return None

    def check(self):
        """Check if monitored files have been modified."""
        for filepath in self.monitored_files:
            current_hash = self._compute_hash(filepath)
            stored_hash = self.file_hashes.get(filepath)

            if stored_hash is not None and current_hash != stored_hash:
                send_alert(
                    alert_type="FILE_INTEGRITY",
                    severity="CRITICAL",
                    message=f"File integrity violation: {filepath} has been modified!",
                    source="file_monitor",
                    details={
                        "file": filepath,
                        "old_hash": stored_hash,
                        "new_hash": current_hash
                    }
                )
                self.file_hashes[filepath] = current_hash


# ─────────────────────────────────────────────────────────
# Packet Sniffer Monitor (ICMP/TCP)
# ─────────────────────────────────────────────────────────
class PacketSnifferMonitor:
    def __init__(self):
        self.alerts = []
        self.ping_count = {}
        self.syn_count = {}
        self.thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.thread.start()

    def _sniff_loop(self):
        try:
            # Capturer ICMP (Ping) et TCP SYN (Scan de ports)
            cmd = ['tcpdump', '-l', '-n', '-i', 'any', 'icmp', 'or', '(tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0)']
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in iter(process.stdout.readline, ''):
                self._analyze_packet(line.strip())
        except Exception as e:
            logger.error(f"PacketSniffer error: {e}")

    def _analyze_packet(self, line):
        if not line:
            return
        
        now = time.time()
        
        # Exemple ICMP: "15:47:32.123456 IP 192.168.1.100 > 192.168.1.50: ICMP echo request..."
        if "ICMP echo request" in line:
            match = re.search(r"IP (\d+\.\d+\.\d+\.\d+) >", line)
            if match:
                src_ip = match.group(1)
                
                # Cleanup and track
                if src_ip not in self.ping_count:
                    self.ping_count[src_ip] = []
                self.ping_count[src_ip].append(now)
                self.ping_count[src_ip] = [t for t in self.ping_count[src_ip] if now - t < 10]
                
                count = len(self.ping_count[src_ip])
                if count == 1:
                    # Premier ping
                    self.alerts.append({
                        "type": "SNORT_ALERT",
                        "severity": "INFO",
                        "message": f"Ping (ICMP request) reçu de {src_ip}",
                        "source": "packet_sniffer",
                        "details": {"source_ip": src_ip, "raw": line}
                    })
                elif count == 10:
                    # Flood de ping
                    self.alerts.append({
                        "type": "DOS_ATTACK",
                        "severity": "CRITICAL",
                        "message": f"Flood ICMP (Ping) détecté depuis {src_ip}",
                        "source": "packet_sniffer",
                        "details": {"source_ip": src_ip, "count": count}
                    })
                    
        # Exemple TCP SYN: "15:47:32.123 IP 192.168.1.100.12345 > 192.168.1.50.80: Flags [S]..."
        elif "Flags [S]" in line:
            match = re.search(r"IP (\d+\.\d+\.\d+\.\d+)\.\d+ > (\d+\.\d+\.\d+\.\d+)\.(\d+):", line)
            if match:
                src_ip = match.group(1)
                dest_ip = match.group(2)
                dest_port = match.group(3)
                
                # Cleanup and track
                if src_ip not in self.syn_count:
                    self.syn_count[src_ip] = set()
                self.syn_count[src_ip].add(dest_port)
                
                if len(self.syn_count[src_ip]) == 10: # Si 10 ports différents scannés
                    self.alerts.append({
                        "type": "PORT_SCAN",
                        "severity": "MEDIUM",
                        "message": f"Scan de ports détecté depuis {src_ip} (TCP SYN)",
                        "source": "packet_sniffer",
                        "details": {"source_ip": src_ip, "ports_scanned": len(self.syn_count[src_ip])}
                    })

    def check(self):
        # Envoyer les alertes mises en file d'attente
        while self.alerts:
            a = self.alerts.pop(0)
            send_alert(
                alert_type=a["type"],
                severity=a["severity"],
                message=a["message"],
                source=a["source"],
                details=a["details"]
            )


# ─────────────────────────────────────────────────────────
# Network Monitor
# ─────────────────────────────────────────────────────────
class NetworkMonitor:
    def __init__(self):
        self.known_connections = set()
        self.suspicious_ports = [4444, 5555, 6666, 1234, 31337, 12345]

    def check(self):
        """Monitor network connections for suspicious activity."""
        try:
            connections = psutil.net_connections(kind='inet')

            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    remote_ip = conn.raddr.ip
                    remote_port = conn.raddr.port
                    local_port = conn.laddr.port

                    conn_key = f"{remote_ip}:{remote_port}->{local_port}"

                    if conn_key not in self.known_connections:
                        self.known_connections.add(conn_key)

                        # Check for suspicious ports
                        if local_port in self.suspicious_ports or remote_port in self.suspicious_ports:
                            send_alert(
                                alert_type="SUSPICIOUS_CONNECTION",
                                severity="CRITICAL",
                                message=f"Suspicious connection: {remote_ip}:{remote_port} -> local:{local_port}",
                                source="network_monitor",
                                details={
                                    "remote_ip": remote_ip,
                                    "remote_port": remote_port,
                                    "local_port": local_port,
                                    "pid": conn.pid
                                }
                            )

            # Cleanup old connections
            if len(self.known_connections) > 1000:
                self.known_connections.clear()

        except Exception as e:
            logger.error(f"NetworkMonitor error: {e}")


# ─────────────────────────────────────────────────────────
# System Resource Monitor
# ─────────────────────────────────────────────────────────
class SystemMonitor:
    def __init__(self):
        self.last_check = 0
        self.CHECK_INTERVAL = 30  # Check every 30 seconds

    def check(self):
        """Monitor system resources for anomalies."""
        now = time.time()
        if now - self.last_check < self.CHECK_INTERVAL:
            return
        self.last_check = now

        try:
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage("/")

            # High CPU usage could indicate crypto mining or DoS
            if cpu_percent > 90:
                send_alert(
                    alert_type="HIGH_CPU",
                    severity="HIGH",
                    message=f"Abnormally high CPU usage: {cpu_percent}%",
                    source="system_monitor",
                    details={"cpu_percent": cpu_percent}
                )

            # High memory usage
            if memory.percent > 90:
                send_alert(
                    alert_type="HIGH_MEMORY",
                    severity="MEDIUM",
                    message=f"High memory usage: {memory.percent}%",
                    source="system_monitor",
                    details={"memory_percent": memory.percent}
                )

            # Disk full
            if disk.percent > 90:
                send_alert(
                    alert_type="DISK_FULL",
                    severity="MEDIUM",
                    message=f"Disk usage critical: {disk.percent}%",
                    source="system_monitor",
                    details={"disk_percent": disk.percent}
                )

        except Exception as e:
            logger.error(f"SystemMonitor error: {e}")


# ─────────────────────────────────────────────────────────
# Main Agent Loop
# ─────────────────────────────────────────────────────────
def main():
    print()
    print("╔════════════════════════════════════════════════╗")
    print("║   🛡️  IDS-Arovo Agent v1.0.0                   ║")
    print("╠════════════════════════════════════════════════╣")
    print(f"║   Dashboard : {DASHBOARD_URL:<32s}║")
    print(f"║   Interval  : {CHECK_INTERVAL}s{' ' * 30}║")
    print(f"║   Nginx log : {detect_nginx_log()[:32]:<32s}║")
    print("║   Status    : MONITORING ✅                    ║")
    print("╚════════════════════════════════════════════════╝")
    print()

    logger.info("=" * 60)
    logger.info("  IDS-Arovo Agent v1.0.0 Starting...")
    logger.info("=" * 60)
    logger.info(f"Dashboard URL: {DASHBOARD_URL}")
    logger.info(f"Check Interval: {CHECK_INTERVAL}s")
    logger.info(f"Nginx log: {detect_nginx_log()}")

    # Initialize monitors
    monitors = [
        AuthLogMonitor(),
        WebLogMonitor(),
        SnortMonitor(),
        FileIntegrityMonitor(),
        PacketSnifferMonitor(),
        NetworkMonitor(),
        SystemMonitor(),
    ]

    logger.info(f"Initialized {len(monitors)} monitors")

    # Send startup alert
    send_alert(
        alert_type="AGENT_STATUS",
        severity="INFO",
        message="IDS Agent started and monitoring",
        source="agent",
        details={"monitors": [m.__class__.__name__ for m in monitors]}
    )

    # Main monitoring loop
    try:
        while True:
            for monitor in monitors:
                try:
                    monitor.check()
                except Exception as e:
                    logger.error(f"Error in {monitor.__class__.__name__}: {e}")
            time.sleep(CHECK_INTERVAL)
    except KeyboardInterrupt:
        logger.info("Agent stopped by user")
        send_alert(
            alert_type="AGENT_STATUS",
            severity="INFO",
            message="IDS Agent stopped",
            source="agent"
        )


if __name__ == "__main__":
    main()
