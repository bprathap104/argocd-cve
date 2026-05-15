#!/usr/bin/env bash
# Step 02 — Install ArgoCD v3.3.6 (VULNERABLE — fixed in v3.3.9)
# ===============================================================
# We pin to the exact vulnerable version so the PoC is reproducible.
# DO NOT use this in production.

set -euo pipefail

ARGOCD_VERSION="v3.3.6"
ARGOCD_NS="argocd"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CREDS_FILE="$SCRIPT_DIR/../../creds.env"

echo -e "\n\033[36m[02] Installing ArgoCD $ARGOCD_VERSION ...\033[0m"

kubectl create namespace "$ARGOCD_NS" --dry-run=client -o yaml | kubectl apply -f -

MANIFEST_URL="https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml"
echo "     Applying: $MANIFEST_URL"
# --server-side avoids the 262144-byte annotation limit on the ApplicationSets CRD.
# --force-conflicts is needed when resources were previously created with client-side
# apply (kubectl-client-side-apply manager); it transfers field ownership cleanly.
kubectl apply -n "$ARGOCD_NS" --server-side --force-conflicts -f "$MANIFEST_URL"

echo -e "\n[02] Waiting for ArgoCD server deployment to be ready (up to 3 min) ..."
kubectl rollout status deployment/argocd-server -n "$ARGOCD_NS" --timeout=180s

# -----------------------------------------------------------------------
# Retrieve the auto-generated admin password
# -----------------------------------------------------------------------
echo "[02] Fetching initial admin password ..."

ADMIN_SECRET=""
for i in $(seq 1 10); do
    ADMIN_SECRET=$(kubectl get secret argocd-initial-admin-secret \
        -n "$ARGOCD_NS" -o jsonpath="{.data.password}" 2>/dev/null || true)
    [[ -n "$ADMIN_SECRET" ]] && break
    echo "     Waiting for secret to appear (attempt $i/10) ..."
    sleep 6
done

if [[ -z "$ADMIN_SECRET" ]]; then
    echo -e "\033[33m[02] WARNING: Initial admin secret not found yet — ArgoCD may still be initialising.\033[0m"
    echo "     Retry this script or run:"
    echo "       kubectl get secret argocd-initial-admin-secret -n argocd \\"
    echo "         -o jsonpath='{.data.password}' | base64 -d"
    exit 1
fi

ADMIN_PASSWORD=$(echo "$ADMIN_SECRET" | base64 -d)

echo -e "\n\033[32m[02] ArgoCD installed successfully.\033[0m"
echo -e "\033[33m     Admin password: $ADMIN_PASSWORD\033[0m"
echo "     Save this — it is needed in step 04."

# Persist to creds.env (not committed — covered by .gitignore)
echo "ARGOCD_PASSWORD=$ADMIN_PASSWORD" > "$CREDS_FILE"
echo "     Password saved to creds.env"

echo -e "\n[02] Next: run steps/bash/03-serve-git-repo.sh in a SEPARATE terminal window."
