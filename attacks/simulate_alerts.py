#!/usr/bin/env python3
"""
IDS-Arovo: Test Alert Simulator
=================================
Sends simulated alerts to the dashboard to verify the system works
WITHOUT needing a Vagrant VM running.
"""

import json
import time
import random
import sys
import http.client

DASHBOARD_URL = sys.argv[1] if len(sys.argv) > 1 else "localhost"
DASHBOARD_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 3000

BANNER = """
╔════════════════════════════════════════════════════╗
║                                                    ║
║   🧪 IDS-Arovo: Alert Simulator                   ║
║                                                    ║
║   Sends test alerts to verify the dashboard        ║
║   works correctly without a Vagrant VM.            ║
║                                                    ║
╠════════════════════════════════════════════════════╣
║   Dashboard: http://{host}:{port}             ║
╚════════════════════════════════════════════════════╝
""".format(host=DASHBOARD_URL, port=DASHBOARD_PORT)

# Simulated alert scenarios
SCENARIOS = [
    {
        "type": "AGENT_STATUS",
        "severity": "INFO",
        "message": "IDS Agent started and monitoring",
        "source": "agent",
        "details": {"monitors": ["AuthLogMonitor", "WebLogMonitor", "SnortMonitor", "FileIntegrityMonitor", "NetworkMonitor", "SystemMonitor"]}
    },
    {
        "type": "PORT_SCAN",
        "severity": "MEDIUM",
        "message": "Port Scan Detected: SYN scan from 10.0.2.15 on 100 ports",
        "source": "snort",
        "details": {"source_ip": "10.0.2.15", "scan_type": "SYN", "ports_scanned": 100}
    },
    {
        "type": "PORT_SCAN",
        "severity": "MEDIUM",
        "message": "Stealth Scan Detected: FIN scan from 10.0.2.15",
        "source": "snort",
        "details": {"source_ip": "10.0.2.15", "scan_type": "FIN"}
    },
    {
        "type": "AUTH_FAILURE",
        "severity": "MEDIUM",
        "message": "Failed login attempt for user 'admin' from 10.0.2.15",
        "source": "auth.log",
        "details": {"user": "admin", "source_ip": "10.0.2.15"}
    },
    {
        "type": "AUTH_FAILURE",
        "severity": "MEDIUM",
        "message": "Failed login attempt for user 'testuser' from 10.0.2.15",
        "source": "auth.log",
        "details": {"user": "testuser", "source_ip": "10.0.2.15"}
    },
    {
        "type": "AUTH_FAILURE",
        "severity": "MEDIUM",
        "message": "Failed login attempt for user 'testuser' from 10.0.2.15",
        "source": "auth.log",
        "details": {"user": "testuser", "source_ip": "10.0.2.15"}
    },
    {
        "type": "BRUTE_FORCE",
        "severity": "HIGH",
        "message": "Brute force attack detected: 15 failed attempts for 'testuser' from 10.0.2.15",
        "source": "auth.log",
        "details": {"user": "testuser", "source_ip": "10.0.2.15", "attempt_count": 15, "window_seconds": 60}
    },
    {
        "type": "AUTH_SUCCESS",
        "severity": "INFO",
        "message": "Successful login: user 'testuser' from 10.0.2.15 via password",
        "source": "auth.log",
        "details": {"user": "testuser", "source_ip": "10.0.2.15", "method": "password"}
    },
    {
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "message": "SQL Injection attempt from 10.0.2.15: GET /search.php?q=' OR '1'='1' --",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/search.php?q=' OR '1'='1' --", "method": "GET"}
    },
    {
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "message": "SQL Injection attempt from 10.0.2.15: POST /login.php username=admin' --",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/login.php", "method": "POST"}
    },
    {
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "message": "SQL Injection attempt: UNION SELECT username,password FROM users",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/search.php?q=' UNION SELECT username,password FROM users--"}
    },
    {
        "type": "XSS_ATTACK",
        "severity": "HIGH",
        "message": "XSS attempt from 10.0.2.15: <script>alert(document.cookie)</script>",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/comment.php", "method": "POST"}
    },
    {
        "type": "XSS_ATTACK",
        "severity": "HIGH",
        "message": "XSS attempt from 10.0.2.15: <img src=x onerror=alert('XSS')>",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/search.php?q=<img src=x onerror=alert('XSS')>"}
    },
    {
        "type": "DIR_TRAVERSAL",
        "severity": "HIGH",
        "message": "Directory traversal attempt from 10.0.2.15: ../../../../etc/passwd",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/../../../../etc/passwd", "method": "GET"}
    },
    {
        "type": "DIR_TRAVERSAL",
        "severity": "HIGH",
        "message": "Directory traversal attempt from 10.0.2.15: /etc/shadow",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "path": "/download?file=../../../etc/shadow"}
    },
    {
        "type": "DOS_ATTACK",
        "severity": "CRITICAL",
        "message": "Possible DoS attack from 10.0.2.15: 250 requests in 10s",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "request_count": 250, "window_seconds": 10}
    },
    {
        "type": "DOS_ATTACK",
        "severity": "CRITICAL",
        "message": "SYN Flood detected from 10.0.2.15 on port 80",
        "source": "snort",
        "details": {"source_ip": "10.0.2.15", "target_port": 80, "sid": "1000020"}
    },
    {
        "type": "SCANNER_DETECTED",
        "severity": "MEDIUM",
        "message": "Security scanner detected from 10.0.2.15: nmap",
        "source": "nginx_access",
        "details": {"source_ip": "10.0.2.15", "scanner": "nmap", "user_agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)"}
    },
    {
        "type": "FILE_INTEGRITY",
        "severity": "CRITICAL",
        "message": "File integrity violation: /etc/passwd has been modified!",
        "source": "file_monitor",
        "details": {"file": "/etc/passwd", "old_hash": "abc123def456", "new_hash": "xyz789ghi012"}
    },
    {
        "type": "SUSPICIOUS_CONNECTION",
        "severity": "CRITICAL",
        "message": "Suspicious connection: 10.0.2.15:4444 -> local:4444 (possible reverse shell)",
        "source": "network_monitor",
        "details": {"remote_ip": "10.0.2.15", "remote_port": 4444, "local_port": 4444, "pid": 12345}
    },
    {
        "type": "ROOT_ACCESS",
        "severity": "CRITICAL",
        "message": "Root login attempt detected from 10.0.2.15",
        "source": "auth.log",
        "details": {"user": "root", "source_ip": "10.0.2.15"}
    },
    {
        "type": "HIGH_CPU",
        "severity": "HIGH",
        "message": "Abnormally high CPU usage: 97.3% (possible crypto mining)",
        "source": "system_monitor",
        "details": {"cpu_percent": 97.3}
    },
    {
        "type": "SNORT_ALERT",
        "severity": "MEDIUM",
        "message": "IDS-AROVO: ICMP Ping Detected from 10.0.2.15",
        "source": "snort",
        "details": {"source_ip": "10.0.2.15", "sid": "1000100"}
    },
    {
        "type": "SUDO_USAGE",
        "severity": "LOW",
        "message": "Sudo command executed by 'testuser'",
        "source": "auth.log",
        "details": {"user": "testuser", "raw_log": "Mar 31 14:40:01 ids-target sudo: testuser : TTY=pts/0 ; COMMAND=/bin/cat /etc/shadow"}
    },
]


def send_alert(alert):
    """Send alert to dashboard via HTTP POST."""
    try:
        from datetime import datetime
        alert["timestamp"] = datetime.now().isoformat()
        alert["hostname"] = "ids-target"
        alert["agent_version"] = "1.0.0-simulator"

        conn = http.client.HTTPConnection(DASHBOARD_URL, DASHBOARD_PORT, timeout=5)
        body = json.dumps(alert)
        headers = {"Content-Type": "application/json"}
        conn.request("POST", "/api/alerts", body, headers)
        response = conn.getresponse()
        result = json.loads(response.read().decode())
        conn.close()
        return result
    except Exception as e:
        return {"error": str(e)}


def main():
    print(BANNER)
    print(f"[*] Loaded {len(SCENARIOS)} alert scenarios")
    print(f"[*] Sending alerts with 1.5s delay between each...")
    print()

    for i, scenario in enumerate(SCENARIOS, 1):
        severity_colors = {
            "CRITICAL": "\033[91m",  # Red
            "HIGH": "\033[93m",      # Yellow
            "MEDIUM": "\033[33m",    # Orange
            "LOW": "\033[94m",       # Blue
            "INFO": "\033[90m",      # Gray
        }
        reset = "\033[0m"
        color = severity_colors.get(scenario["severity"], "")

        result = send_alert(scenario.copy())
        status = "✅" if "id" in result else "❌"
        
        print(f"  {status} [{i:2d}/{len(SCENARIOS)}] {color}[{scenario['severity']:8s}]{reset} {scenario['type']:22s} | {scenario['message'][:60]}")
        time.sleep(1.5)

    print()
    print("═" * 60)
    print(f"✅ Simulation complete! {len(SCENARIOS)} alerts sent.")
    print(f"   Open http://{DASHBOARD_URL}:{DASHBOARD_PORT} to see them!")
    print("═" * 60)


if __name__ == "__main__":
    main()
