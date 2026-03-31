#!/bin/bash
# =============================================================
# IDS-Arovo: Master Attack Launcher
# Runs all attack scripts sequentially against the target
# =============================================================

TARGET="${1:-192.168.56.10}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ""
echo "╔════════════════════════════════════════════════════╗"
echo "║                                                    ║"
echo "║   🛡️  IDS-Arovo: Master Attack Launcher            ║"
echo "║                                                    ║"
echo "║   ⚠️  FOR TESTING & EDUCATIONAL PURPOSES ONLY      ║"
echo "║                                                    ║"
echo "╠════════════════════════════════════════════════════╣"
echo "║                                                    ║"
echo "║   Target: $TARGET                             ║"
echo "║                                                    ║"
echo "║   Attacks:                                         ║"
echo "║     1. 🔍 Port Scanning (nmap)                     ║"
echo "║     2. 🔨 SSH Brute Force                          ║"
echo "║     3. 💣 DoS Simulation                           ║"
echo "║     4. 💉 SQL Injection                            ║"
echo "║     5. ⚠️  XSS Attacks                              ║"
echo "║     6. 📂 Directory Traversal                      ║"
echo "║                                                    ║"
echo "╚════════════════════════════════════════════════════╝"
echo ""

# Check target is reachable
echo "[*] Checking target connectivity..."
if ping -c 1 -W 2 $TARGET &> /dev/null; then
    echo "[✅] Target $TARGET is reachable"
else
    echo "[❌] Target $TARGET is not reachable!"
    echo "[!] Make sure the Vagrant VM is running: vagrant up"
    exit 1
fi
echo ""

# Prompt user
read -p "🚀 Ready to launch all attacks? (y/N) " confirm
if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "Aborted."
    exit 0
fi

echo ""
echo "Starting attacks in 3 seconds..."
sleep 3

# ─── Attack 1: Port Scan ───
echo ""
echo "████████████████████████████████████████████████████"
echo "  ATTACK 1/6: PORT SCANNING"
echo "████████████████████████████████████████████████████"
bash "$SCRIPT_DIR/port_scan.sh" "$TARGET"
echo ""
read -p "Press Enter to continue to next attack..." dummy

# ─── Attack 2: Brute Force ───
echo ""
echo "████████████████████████████████████████████████████"
echo "  ATTACK 2/6: SSH BRUTE FORCE"
echo "████████████████████████████████████████████████████"
bash "$SCRIPT_DIR/brute_force.sh" "$TARGET"
echo ""
read -p "Press Enter to continue to next attack..." dummy

# ─── Attack 3: DoS ───
echo ""
echo "████████████████████████████████████████████████████"
echo "  ATTACK 3/6: DoS SIMULATION"
echo "████████████████████████████████████████████████████"
bash "$SCRIPT_DIR/dos_attack.sh" "$TARGET" 10
echo ""
read -p "Press Enter to continue to next attack..." dummy

# ─── Attack 4: SQL Injection ───
echo ""
echo "████████████████████████████████████████████████████"
echo "  ATTACK 4/6: SQL INJECTION"
echo "████████████████████████████████████████████████████"
python3 "$SCRIPT_DIR/sql_injection.py" "$TARGET"
echo ""
read -p "Press Enter to continue to next attack..." dummy

# ─── Attack 5: XSS ───
echo ""
echo "████████████████████████████████████████████████████"
echo "  ATTACK 5/6: XSS ATTACKS"
echo "████████████████████████████████████████████████████"
python3 "$SCRIPT_DIR/xss_test.py" "$TARGET"
echo ""
read -p "Press Enter to continue to next attack..." dummy

# ─── Attack 6: Directory Traversal ───
echo ""
echo "████████████████████████████████████████████████████"
echo "  ATTACK 6/6: DIRECTORY TRAVERSAL"
echo "████████████████████████████████████████████████████"
python3 "$SCRIPT_DIR/directory_traversal.py" "$TARGET"

echo ""
echo ""
echo "╔════════════════════════════════════════════════════╗"
echo "║                                                    ║"
echo "║   ✅ All attacks completed!                        ║"
echo "║                                                    ║"
echo "║   Check the dashboard at:                          ║"
echo "║   → http://localhost:3000                          ║"
echo "║                                                    ║"
echo "╚════════════════════════════════════════════════════╝"
