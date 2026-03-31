#!/bin/bash
# =============================================================
# IDS-Arovo: Port Scan Attack Script
# Uses nmap to perform various port scans on the target
# =============================================================

TARGET="${1:-192.168.56.10}"
echo ""
echo "╔════════════════════════════════════════════╗"
echo "║  🔍 IDS-Arovo: Port Scan Attack           ║"
echo "╠════════════════════════════════════════════╣"
echo "║  Target: $TARGET                      ║"
echo "╚════════════════════════════════════════════╝"
echo ""

# Check if nmap is installed
if ! command -v nmap &> /dev/null; then
    echo "❌ nmap not installed. Installing..."
    sudo apt-get install -y nmap
fi

echo "[1/5] 🔍 TCP SYN Scan (stealth)..."
echo "─────────────────────────────────"
sudo nmap -sS -T4 --top-ports 100 $TARGET
echo ""

echo "[2/5] 🔍 TCP Connect Scan..."
echo "─────────────────────────────────"
nmap -sT -T4 --top-ports 50 $TARGET
echo ""

echo "[3/5] 🔍 FIN Scan (stealth)..."
echo "─────────────────────────────────"
sudo nmap -sF -T4 --top-ports 50 $TARGET
echo ""

echo "[4/5] 🔍 XMAS Scan..."
echo "─────────────────────────────────"
sudo nmap -sX -T4 --top-ports 50 $TARGET
echo ""

echo "[5/5] 🔍 Aggressive Scan with OS Detection..."
echo "─────────────────────────────────"
sudo nmap -A -T4 --top-ports 20 $TARGET
echo ""

echo "═════════════════════════════════"
echo "✅ Port Scan complete!"
echo "═════════════════════════════════"
