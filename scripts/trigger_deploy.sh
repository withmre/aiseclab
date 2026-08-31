#!/bin/bash
# trigger_deploy.sh: Force a local deployment without waiting for GitHub push.
# Usage (on VPS): ./scripts/trigger_deploy.sh
# This simply calls the same deploy.sh that the webhook uses.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_SCRIPT="${SCRIPT_DIR}/deploy/deploy.sh"

if [ ! -f "$DEPLOY_SCRIPT" ]; then
    echo "ERROR: deploy.sh not found at $DEPLOY_SCRIPT"
    exit 1
fi

echo "[trigger_deploy] Starting manual deployment..."
bash "$DEPLOY_SCRIPT"
echo "[trigger_deploy] Done."
