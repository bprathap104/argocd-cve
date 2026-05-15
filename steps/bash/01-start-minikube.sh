#!/usr/bin/env bash
# Step 01 — Start minikube with enough resources for ArgoCD
# ==========================================================
# ArgoCD needs ~2 CPU / 4 GB RAM.

set -euo pipefail

echo -e "\n\033[36m[01] Starting minikube ...\033[0m"

minikube start \
    --driver=docker \
    --cpus=4 \
    --memory=4096 \
    --kubernetes-version=v1.31.0

echo -e "\033[32m[01] minikube is up.\033[0m"
kubectl get nodes
