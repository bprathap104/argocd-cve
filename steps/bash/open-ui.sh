#!/usr/bin/env bash
# open-ui.sh — Port-forward ArgoCD and print login credentials
# =============================================================
# Run this whenever you want to access the ArgoCD UI in your browser.
# Keep this terminal open while browsing; Ctrl+C to stop.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CREDS_FILE="$SCRIPT_DIR/../../creds.env"

if [[ ! -f "$CREDS_FILE" ]]; then
    echo "ERROR: creds.env not found — run 02-install-argocd.sh first." >&2
    exit 1
fi
# shellcheck disable=SC1090
source "$CREDS_FILE"

echo -e "\n\033[36m ArgoCD UI\033[0m"
echo " ----------------------------------------"
echo " URL      :  https://localhost:8080"
echo " Username :  admin"
echo -e " Password :  \033[33m${ARGOCD_PASSWORD}\033[0m"
echo " ----------------------------------------"
echo " Browser will show a self-signed cert warning — click Advanced > Proceed."
echo " Ctrl+C to stop the port-forward."
echo ""

# Target port 443 — ArgoCD port 80 only issues 307 redirects to HTTPS
kubectl port-forward svc/argocd-server -n argocd 8080:443
