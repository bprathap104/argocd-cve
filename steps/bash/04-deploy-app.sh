#!/usr/bin/env bash
# Step 04 — Login to ArgoCD, apply the vulnerable Application, sync it
# =====================================================================
# This creates the ArgoCD Application object with the critical annotation:
#
#   argocd.argoproj.io/compare-options: IncludeMutationWebhook=true
#
# That annotation flips ignoreMutationWebhook to false, bypassing
# removeWebhookMutation() and causing plaintext Secret data to leak.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_YAML="$SCRIPT_DIR/../../argocd-app.yaml"
CREDS_FILE="$SCRIPT_DIR/../../creds.env"

# -----------------------------------------------------------------------
# Load credentials saved by step 02
# -----------------------------------------------------------------------
if [[ ! -f "$CREDS_FILE" ]]; then
    echo "ERROR: creds.env not found — did step 02 complete successfully?" >&2
    exit 1
fi
# shellcheck disable=SC1090
source "$CREDS_FILE"

# -----------------------------------------------------------------------
# Port-forward ArgoCD server in the background
# -----------------------------------------------------------------------
echo -e "\n\033[36m[04] Port-forwarding ArgoCD server to localhost:8080 (HTTPS/443) ...\033[0m"
kubectl port-forward svc/argocd-server -n argocd 8080:443 &
PF_PID=$!
trap 'kill $PF_PID 2>/dev/null || true' EXIT
sleep 4

# -----------------------------------------------------------------------
# ArgoCD CLI login
# -----------------------------------------------------------------------
echo "[04] Logging in to ArgoCD CLI ..."
argocd login localhost:8080 \
    --username admin \
    --password "$ARGOCD_PASSWORD" \
    --insecure

# -----------------------------------------------------------------------
# Apply the Application manifest (contains the vulnerable annotation)
# -----------------------------------------------------------------------
echo -e "\n[04] Applying vulnerable ArgoCD Application manifest ..."
kubectl apply -f "$APP_YAML"

echo -e "\n[04] Waiting for ArgoCD to sync the application ..."
if ! argocd app wait demo-app --sync --health --timeout 120; then
    echo -e "\033[33mWARNING: App did not reach Synced/Healthy within 120 s.\033[0m"
    echo "  Check git daemon is running (step 03) and run:"
    echo "    argocd app sync demo-app"
    echo "    argocd app get  demo-app"
fi

echo -e "\n[04] Application status:"
argocd app get demo-app

# -----------------------------------------------------------------------
# Obtain a bearer token for the PoC script
# -----------------------------------------------------------------------
echo -e "\n[04] Fetching ArgoCD API bearer token ..."

# ArgoCD requires the 'apiKey' capability to be listed for an account before
# generate-token works.  Patch argocd-cm to enable it for admin, then wait
# for argocd-server to pick up the change.
echo "     Enabling apiKey capability for admin account ..."
kubectl patch configmap argocd-cm -n argocd --type merge \
    -p '{"data":{"accounts.admin":"apiKey,login"}}'
sleep 5   # give argocd-server time to reload the ConfigMap

ARGOCD_TOKEN=$(argocd account generate-token --account admin 2>/dev/null || true)

# Fallback: obtain a session token via the REST API (no ConfigMap change needed)
if [[ -z "$ARGOCD_TOKEN" ]]; then
    echo "     generate-token failed — falling back to REST session token ..."
    ARGOCD_TOKEN=$(curl -sk -X POST https://localhost:8080/api/v1/session \
        -H 'Content-Type: application/json' \
        -d "{\"username\":\"admin\",\"password\":\"$ARGOCD_PASSWORD\"}" \
        | "${PYTHON:-python3}" -c "import sys,json; print(json.load(sys.stdin).get('token',''))" 2>/dev/null || true)
fi

if [[ -z "$ARGOCD_TOKEN" ]]; then
    echo -e "\033[31mERROR: Could not obtain any token. Get one manually:\033[0m"
    echo "  curl -s -X POST http://localhost:8080/api/v1/session \\"
    echo "    -H 'Content-Type: application/json' \\"
    echo "    -d '{\"username\":\"admin\",\"password\":\"$ARGOCD_PASSWORD\"}' | python3 -c \"import sys,json; print(json.load(sys.stdin)['token'])\""
    echo "  Then add  ARGOCD_TOKEN=<value>  to creds.env"
else
    echo -e "\033[33m     Token: $ARGOCD_TOKEN\033[0m"
    # Remove any stale ARGOCD_TOKEN line and append the fresh one
    grep -v '^ARGOCD_TOKEN=' "$CREDS_FILE" > "${CREDS_FILE}.tmp" && mv "${CREDS_FILE}.tmp" "$CREDS_FILE"
    echo "ARGOCD_TOKEN=$ARGOCD_TOKEN" >> "$CREDS_FILE"
    echo "     Saved ARGOCD_TOKEN to creds.env"
fi

echo -e "\n[04] Done.  Next: run steps/bash/05-add-second-fieldmanager.sh"
