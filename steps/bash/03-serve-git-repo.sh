#!/usr/bin/env bash
# Step 03 — Create a local git repo and serve it via git daemon
# =============================================================
# ArgoCD (running inside minikube) needs a git URL it can reach from the
# cluster.  minikube exposes the host at host.minikube.internal.
# We init a repo, populate it with app-manifests/, then start
# git daemon on port 9418 (the default git:// port).
#
# RUN THIS SCRIPT IN A DEDICATED TERMINAL — it blocks while serving.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$SCRIPT_DIR/../../git-repo"
SRC_DIR="$SCRIPT_DIR/../../app-manifests"

echo -e "\n\033[36m[03] Initialising git repo at: $REPO_DIR\033[0m"

rm -rf "$REPO_DIR"
mkdir -p "$REPO_DIR"

pushd "$REPO_DIR" > /dev/null
    git init
    git config user.email "cve-lab@localhost"
    git config user.name  "CVE Lab"

    # Copy app-manifests into the repo root
    cp -r "$SRC_DIR"/. .

    git add .
    git commit -m "Initial commit — demo-credentials and tls-cert secrets"
popd > /dev/null

echo "[03] Git repo created with the following objects:"
git -C "$REPO_DIR" ls-files

# Mark the repo as exportable (required by git daemon)
touch "$REPO_DIR/.git/git-daemon-export-ok"

BASE_DIR="$(dirname "$REPO_DIR")"

echo -e "\n\033[33m[03] Starting git daemon — KEEP THIS TERMINAL OPEN\033[0m"
echo "     ArgoCD will clone from:  git://host.minikube.internal:9418/git-repo"
echo "     Press Ctrl+C to stop."
echo ""

# --base-path means the URL path maps to subdirectories of BASE_DIR
# e.g.  git://host/git-repo  ->  $BASE_DIR/git-repo
git daemon \
    --reuseaddr \
    --base-path="$BASE_DIR" \
    --export-all \
    --verbose
