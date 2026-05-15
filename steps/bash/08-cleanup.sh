#!/usr/bin/env bash
# Step 08 — Tear down the entire lab
# ===================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$SCRIPT_DIR/../../git-repo"
CREDS_FILE="$SCRIPT_DIR/../../creds.env"

echo -e "\n\033[36m[08] Cleaning up CVE-2026-42880 lab ...\033[0m"

kubectl delete application demo-app -n argocd --ignore-not-found
kubectl delete namespace demo-app --ignore-not-found
kubectl delete namespace argocd --ignore-not-found

minikube stop

if [[ -d "$REPO_DIR" ]]; then
    rm -rf "$REPO_DIR"
    echo "     Removed git-repo/"
fi

if [[ -f "$CREDS_FILE" ]]; then
    rm -f "$CREDS_FILE"
    echo "     Removed creds.env"
fi

echo -e "\033[32m[08] Lab cleaned up.\033[0m"
