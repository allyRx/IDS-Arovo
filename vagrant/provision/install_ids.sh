#!/bin/bash
# =============================================================
# IDS-Arovo: Install IDS Components (Snort + Custom Monitoring)
# =============================================================
set -e

echo "=============================================="
echo "  IDS-Arovo: Installing IDS components..."
echo "=============================================="

export DEBIAN_FRONTEND=noninteractive

# Install Snort IDS
apt-get install -y snort || {
    echo "Snort package not available, installing from source..."
    apt-get install -y libpcap-dev libpcre3-dev libdumbnet-dev bison flex zlib1g-dev liblzma-dev openssl libssl-dev libnghttp2-dev
    
    # Install DAQ
    cd /tmp
    wget -q https://www.snort.org/downloads/snortplus/daq-2.0.7.tar.gz 2>/dev/null || true
    if [ -f daq-2.0.7.tar.gz ]; then
        tar xzf daq-2.0.7.tar.gz
        cd daq-2.0.7
        ./configure && make && make install
    fi
}

# Create Snort directories
mkdir -p /etc/snort/rules
mkdir -p /var/log/snort

# Create basic Snort configuration
cat > /etc/snort/snort.conf << 'SNORTEOF'
# IDS-Arovo Snort Configuration
var HOME_NET 192.168.56.0/24
var EXTERNAL_NET any
var RULE_PATH /etc/snort/rules

# Preprocessors
preprocessor stream5_global: track_tcp yes, track_udp yes
preprocessor stream5_tcp: policy first

# Include rules
include $RULE_PATH/local.rules
include $RULE_PATH/ids-arovo.rules

# Output
output alert_fast: /var/log/snort/alert
output log_tcpdump: /var/log/snort/snort.log
SNORTEOF

# Create custom IDS rules
cat > /etc/snort/rules/ids-arovo.rules << 'RULESEOF'
# ==================================================
# IDS-Arovo Custom Snort Rules
# ==================================================

# Port Scanning Detection
alert tcp any any -> $HOME_NET any (msg:"IDS-AROVO: Port Scan Detected (SYN)"; flags:S; threshold: type both, track by_src, count 20, seconds 5; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"IDS-AROVO: Stealth Scan Detected (FIN)"; flags:F; sid:1000002; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"IDS-AROVO: XMAS Scan Detected"; flags:FPU; sid:1000003; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"IDS-AROVO: NULL Scan Detected"; flags:0; sid:1000004; rev:1;)

# Brute Force Detection
alert tcp any any -> $HOME_NET 22 (msg:"IDS-AROVO: SSH Brute Force Attempt"; flow:to_server,established; threshold: type both, track by_src, count 5, seconds 30; sid:1000010; rev:1;)

# DoS Detection
alert tcp any any -> $HOME_NET any (msg:"IDS-AROVO: Possible SYN Flood"; flags:S; threshold: type both, track by_src, count 100, seconds 10; sid:1000020; rev:1;)
alert icmp any any -> $HOME_NET any (msg:"IDS-AROVO: ICMP Flood (Ping of Death)"; threshold: type both, track by_src, count 50, seconds 10; sid:1000021; rev:1;)

# Web Attack Detection
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: SQL Injection Attempt"; flow:to_server,established; content:"UNION"; nocase; content:"SELECT"; nocase; sid:1000030; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: SQL Injection - OR 1=1"; flow:to_server,established; content:"OR 1=1"; nocase; sid:1000031; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: SQL Injection - Comment"; flow:to_server,established; content:"--"; content:"'"; sid:1000032; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: XSS Attempt - Script Tag"; flow:to_server,established; content:"<script"; nocase; sid:1000040; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: XSS Attempt - Event Handler"; flow:to_server,established; content:"onerror"; nocase; sid:1000041; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: Directory Traversal Attempt"; flow:to_server,established; content:"../"; sid:1000050; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"IDS-AROVO: Directory Traversal - /etc/passwd"; flow:to_server,established; content:"/etc/passwd"; sid:1000051; rev:1;)

# Suspicious Activity
alert tcp any any -> $HOME_NET 4444 (msg:"IDS-AROVO: Possible Reverse Shell (Port 4444)"; sid:1000060; rev:1;)
alert tcp any any -> $HOME_NET 5555 (msg:"IDS-AROVO: Possible Reverse Shell (Port 5555)"; sid:1000061; rev:1;)
RULESEOF

# Create local rules file
cat > /etc/snort/rules/local.rules << 'LOCALEOF'
# Local custom rules
alert icmp any any -> $HOME_NET any (msg:"IDS-AROVO: ICMP Ping Detected"; sid:1000100; rev:1;)
LOCALEOF

# Create Snort service (if not already running as service)
cat > /etc/systemd/system/snort.service << 'SERVICEEOF'
[Unit]
Description=Snort IDS
After=network.target

[Service]
Type=simple
ExecStart=/usr/sbin/snort -A fast -c /etc/snort/snort.conf -i enp0s8 -l /var/log/snort
Restart=on-failure

[Install]
WantedBy=multi-user.target
SERVICEEOF

# Try to enable snort (may fail if snort binary not found)
systemctl daemon-reload
systemctl enable snort 2>/dev/null || true
systemctl start snort 2>/dev/null || true

echo "=============================================="
echo "  IDS components installed!"
echo "=============================================="
