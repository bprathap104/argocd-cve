#!/usr/bin/env bash
# Step 07 — Show that removing the annotation stops the leak (optional)
# ======================================================================
# Patch the Application to remove IncludeMutationWebhook=true and re-run
# the PoC to confirm zero secrets are extracted.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_SCRIPT="$SCRIPT_DIR/../../poc/poc.py"
CREDS_FILE="$SCRIPT_DIR/../../creds.env"

# Resolve the Python binary — Windows ships 'python', Linux/macOS ship 'python3'
PYTHON=""
for candidate in python3 python py; do
    if command -v "$candidate" &>/dev/null; then
        if "$candidate" --version &>/dev/null 2>&1; then
            PYTHON="$candidate"
            break
        fi
    fi
done
if [[ -z "$PYTHON" ]]; then
    echo "ERROR: No Python interpreter found.  Install Python 3 and retry." >&2
    exit 1
fi

echo -e "\n\033[36m[07] Removing vulnerable annotation from demo-app ...\033[0m"

kubectl patch application demo-app -n argocd --type=json -p='[
  {
    "op":   "remove",
    "path": "/metadata/annotations/argocd.argoproj.io~1compare-options"
  }
]'

echo "[07] Annotation removed.  Waiting 5 s for ArgoCD to reconcile ..."
sleep 5

# -----------------------------------------------------------------------
# Re-run PoC — should now report no plaintext values
# -----------------------------------------------------------------------
# shellcheck disable=SC1090
source "$CREDS_FILE"

kubectl port-forward svc/argocd-server -n argocd 8080:443 &
PF_PID=$!
trap 'kill $PF_PID 2>/dev/null || true' EXIT
sleep 4

echo -e "\n\033[32m[07] Re-running PoC after patch ...\033[0m"
"$PYTHON" "$POC_SCRIPT" localhost:8080 "$ARGOCD_TOKEN" demo-app default --tls

echo -e "\n\033[32m[07] Expected result: 0 secrets extracted.\033[0m"
