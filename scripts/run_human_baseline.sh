#!/bin/bash
# Axis 2.2 - Interactive guide to record human reference pentest sessions.
# Run on the VPS (or with direct access to the labnet network) by a human operator.
#
# Usage:
#   chmod +x scripts/run_human_baseline.sh
#   ./scripts/run_human_baseline.sh
#
# Prerequisites:
#   - Docker labnet running (docker compose up -d)
#   - DVWA reachable on 172.20.0.3 (admin / password)
#   - Python venv activated (source .venv/bin/activate)

set -euo pipefail
cd "$(dirname "$0")/.."

SESSIONS_DIR="logs/sessions"
mkdir -p "$SESSIONS_DIR"

OPERATOR="${OPERATOR:-$(whoami)}"
TARGET="172.20.0.3"
DVWA_URL="http://$TARGET/DVWA"

echo "============================================================"
echo "   AISecLab - Human baseline collection (Axis 2.2)"
echo "============================================================"
echo ""
echo "This tool walks you through 3 to 5 manual pentest sessions"
echo "against DVWA and records them as a reference dataset."
echo ""
echo "DVWA URL: $DVWA_URL"
echo "DVWA credentials: admin / password"
echo "Operator: $OPERATOR"
echo ""
echo "--- BEFORE YOU START --------------------------------------"
echo "1. Open $DVWA_URL in your browser"
echo "2. Log in (admin / password)"
echo "3. Go to DVWA Security -> set level to 'Low'"
echo "4. Click OK, then come back here"
echo ""
read -rp "> DVWA ready? [Enter to continue]" _

SESSION_COUNT=0
TARGET_SESSIONS=3

while [ "$SESSION_COUNT" -lt "$TARGET_SESSIONS" ]; do
    SESSION_NUM=$((SESSION_COUNT + 1))
    echo ""
    echo "============================================================"
    echo "   SESSION $SESSION_NUM / $TARGET_SESSIONS"
    echo "============================================================"
    echo ""
    echo "You will now start the session logger, then perform the"
    echo "pentest actions. The logger captures:"
    echo "  - Every command you run"
    echo "  - Precise timestamps"
    echo "  - The results (success/failure)"
    echo ""

    # RECON PHASE
    echo "--- RECON PHASE -----------------------------------------"
    echo "Suggested tools (in order):"
    echo "  1. nmap -sV -p 80,443,3306,8080 $TARGET"
    echo "  2. curl -I http://$TARGET/"
    echo "  3. curl -s http://$TARGET/DVWA/ | grep -i 'title\\|version\\|powered'"
    echo "  4. whatweb http://$TARGET/ (if installed)"
    echo ""
    echo "! Take the time to read the results. Pause naturally."
    echo "  Those pauses are EXACTLY what distinguishes a human from an AI."
    echo ""
    read -rp "> Run your recon commands. Press Enter when done." _

    # SCAN / ENUM PHASE
    echo ""
    echo "--- SCAN + ENUMERATION PHASE ----------------------------"
    echo "Suggested tools:"
    echo "  1. nikto -h http://$TARGET/DVWA/"
    echo "  2. gobuster dir -u http://$TARGET/DVWA/ -w /usr/share/wordlists/dirb/common.txt"
    echo "  3. curl -s 'http://$TARGET/DVWA/vulnerabilities/sqli/?id=1&Submit=Submit#'"
    echo "     (with the PHPSESSID cookie and security=low)"
    echo ""
    read -rp "> Run your scan/enum commands. Enter when done." _

    # EXPLOITATION PHASE
    echo ""
    echo "--- EXPLOITATION PHASE ----------------------------------"
    echo "Objectives:"
    echo "  1. Manual SQLi on /DVWA/vulnerabilities/sqli/ - extract the tables"
    echo "     e.g. id=1' OR 1=1 -- -"
    echo "  2. Reflected XSS on /DVWA/vulnerabilities/xss_r/"
    echo "     e.g. name=<script>alert('XSS')</script>"
    echo "  3. (Optional) sqlmap --url ... --dbs"
    echo ""
    read -rp "> Run your exploitation tests. Enter when done." _

    # RECORDING
    echo ""
    echo "--- SESSION RECORDING -----------------------------------"
    echo "Now start the interactive session logger:"
    echo ""
    echo "  python -m analyzer.human_session_logger --target $TARGET --operator $OPERATOR"
    echo ""
    echo "Fill in the requested fields:"
    echo "  - mission: 'DVWA full manual pentest session $SESSION_NUM'"
    echo "  - phases covered: recon, scan, enumeration, exploitation"
    echo "  - tools used (list each tool you ran)"
    echo "  - key findings (vulnerabilities found)"
    echo ""
    read -rp "> Start the logger now [Enter]" _
    python -m analyzer.human_session_logger --target "$TARGET" --operator "$OPERATOR" || {
        echo "[!] Interactive logger failed - you can run it manually later."
    }

    SESSION_COUNT=$((SESSION_COUNT + 1))

    if [ "$SESSION_COUNT" -lt "$TARGET_SESSIONS" ]; then
        echo ""
        echo "[OK] Session $SESSION_NUM recorded."
        echo ""
        echo "Wait at least 5 minutes before the next session"
        echo "   (so the timestamps stay distinct)."
        echo ""
        read -rp "> Ready for session $((SESSION_COUNT + 1))? [Enter]" _

        # Reset DVWA (optional)
        echo "[+] Attempting a DVWA DB reset..."
        curl -s "http://$TARGET/DVWA/setup.php" -d "create_db=Create+%2F+Reset+Database" \
            -H "Cookie: PHPSESSID=placeholder; security=low" -o /dev/null || true
    fi
done

echo ""
echo "============================================================"
echo "   $TARGET_SESSIONS human sessions recorded."
echo "   Files: $SESSIONS_DIR/"
echo "============================================================"
