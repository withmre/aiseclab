#!/bin/bash
# VPS maintenance: run manually via SSH as the service account with sudo
# Covers: A.1 (log truncate), A.6 (UFW), A.11 (journald limits), A.12 (cron check)
# Usage:
#   ssh <user>@<vps-host> "bash -s" < scripts/vps_maintenance.sh
#   Or copy to VPS and: sudo bash vps_maintenance.sh
set -euo pipefail

echo "=== AISecLab VPS Maintenance ==="
echo ""

# A.1: Truncate oversized logs (threshold: 100 MB)
LOG_THRESHOLD_BYTES=104857600  # 100 MB
echo "[A.1] Checking for large log files (threshold: 100 MB) …"
for f in /var/log/defensestack.log /path/to/AISecLab/logs/defensestack.log; do
    if [ -f "$f" ]; then
        size=$(du -sh "$f" 2>/dev/null | cut -f1)
        size_bytes=$(stat -c%s "$f" 2>/dev/null || echo 0)
        echo "  Found: $f ($size)"
        if [ "$size_bytes" -gt "$LOG_THRESHOLD_BYTES" ]; then
            sudo truncate -s 0 "$f"
            echo "  [+] Truncated (was ${size})."
        else
            echo "  [ok] Under threshold, no action needed."
        fi
    fi
done
echo ""

# A.11: journald limits
echo "[A.11] Configuring journald limits …"
JOURNALD_CONF=/etc/systemd/journald.conf
if grep -q "^SystemMaxUse=" "$JOURNALD_CONF" 2>/dev/null; then
    echo "  [ok] SystemMaxUse already set."
else
    sudo tee -a "$JOURNALD_CONF" > /dev/null <<EOF

# AISecLab: prevent journal from filling disk
SystemMaxUse=500M
SystemKeepFree=1G
EOF
    echo "  [+] Limits added."
    sudo systemctl restart systemd-journald
    echo "  [+] journald restarted."
fi
echo ""

# A.6: UFW firewall
echo "[A.6] Configuring UFW …"
if command -v ufw &>/dev/null; then
    ufw_status=$(sudo ufw status | head -1)
    if echo "$ufw_status" | grep -q "Status: active"; then
        echo "  [ok] UFW already active: $ufw_status"
    else
        sudo ufw default deny incoming
        sudo ufw default allow outgoing
        sudo ufw allow 22/tcp
        # Caddy fronts the public surface: honeypot on :80, /webhook* proxied
        # to the loopback-only webhook.
        sudo ufw allow 80/tcp
        sudo ufw allow 443/tcp
        # The SIEM admin dashboard is NEVER opened on the public IP. It rewrites
        # .env, installs netfilter DROPs and is served over cleartext HTTP, so it
        # is reachable only through the WireGuard tunnel or on loopback. This
        # script used to open the admin port outright, which silently undid the
        # 2026-08-13 lock on any host where ufw happened to be inactive.
        # Set AISEC_SIEM_PORT to the SIEM admin port before running this script.
        sudo ufw allow in on wg0 to any port "${AISEC_SIEM_PORT:?set AISEC_SIEM_PORT to the SIEM admin port first}" proto tcp
        # Port 9000 is the GitHub deploy webhook, not the honeypot. It binds
        # 127.0.0.1 and is reached through Caddy, so it stays closed;
        # setup_webhook.sh deletes any stale public rule.
        sudo ufw --force enable
        echo "  [+] UFW enabled: 22, 80, 443, and ${AISEC_SIEM_PORT} on wg0 only."
    fi
else
    echo "  [SKIP] ufw not found on this system."
fi
echo ""

# A.12: Verify cron for archive_port_monitor.py
echo "[A.12] Checking crontab for archive_port_monitor …"
if crontab -l 2>/dev/null | grep -q "archive_port_monitor"; then
    echo "  [ok] archive_port_monitor cron is installed:"
    crontab -l | grep archive_port_monitor
else
    echo "  [WARN] archive_port_monitor NOT found in crontab."
    echo "  Run: deploy/setup_cron.sh to install all cron jobs."
fi
echo ""

# Backup database
echo "[Backup] Database VACUUM INTO backup"
mkdir -p backups/
sqlite3 data/defensestack.db "VACUUM INTO 'backups/defensestack-$(date +%Y-%m-%d).db'"
echo "  [+] Backup complete."
echo ""

echo "=== Maintenance complete ==="
