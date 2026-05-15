#!/usr/bin/env bash
# Step 05 — Inject a second SSA field-manager onto the demo Secrets
# ==================================================================
# CVE-2026-42880 requires the targeted Secret's data fields to be owned by
# at least ONE field-manager that is NOT argocd-controller.
#
# Why?  When ArgoCD calls the SSA dry-run with argocd-controller as the
# field-manager and the submitted manifest has NO 'data' field, Kubernetes
# garbage-collects those keys for that manager.  But if another manager
# (e.g. "external-manager" below) also claims ownership of the data fields,
# Kubernetes keeps them in the response — and since removeWebhookMutation()
# is bypassed, those real values flow straight into the API response.
#
# In production this second manager is commonly:
#   • kube-controller-manager  (for ServiceAccount token secrets)
#   • An external secrets operator
#   • A previous plain 'kubectl apply' (which uses "kubectl" as manager)

set -euo pipefail

NS="demo-app"

echo -e "\n\033[36m[05] Adding second SSA field-manager to demo secrets ...\033[0m"

# -----------------------------------------------------------------------
# Opaque secret — re-apply with a custom field-manager so its data keys
# are now co-owned by "external-manager" AND "argocd-controller"
# -----------------------------------------------------------------------
echo "[05] Patching demo-credentials (Opaque) ..."

kubectl apply \
    --server-side \
    --field-manager=external-manager \
    --force-conflicts \
    -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: demo-credentials
  namespace: $NS
type: Opaque
data:
  db-password: U3VwZXJTZWNyZXREQlBhc3MxMjMh
  api-key: c2stbGl2ZS1hYmNkZWYxMjM0NTY3ODkw
  jwt-secret: bXktand0LXNpZ25pbmctc2VjcmV0LWRvLW5vdC1sZWFr
EOF

echo "[05] Field-managers on demo-credentials:"
kubectl get secret demo-credentials -n "$NS" \
    -o jsonpath='{.metadata.managedFields[*].manager}'
echo ""

# -----------------------------------------------------------------------
# TLS secret — same approach
# -----------------------------------------------------------------------
echo -e "\n[05] Patching tls-cert (kubernetes.io/tls) ..."

kubectl apply \
    --server-side \
    --field-manager=external-manager \
    --force-conflicts \
    -f - <<'EOF'
apiVersion: v1
kind: Secret
metadata:
  name: tls-cert
  namespace: demo-app
type: kubernetes.io/tls
data:
  tls.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJwVENDQVV5Z0F3SUJBZ0lVUHpxL3BaUXNtQ2dmblpCNlh3VTBaV1UwWlU0d0NnWUpLb1pJaHZjTkFRRUwKQlFBd0VqRVFNQTRHQTFVRUF3d0haR1Z0YnkxallUQWVGdzB5TlRBMU1UUXhNalV3TURsYUZ3MHlOakExTVRReApNalV3TURsYU1CSXhFREFPQmdOVkJBTU1CMlJsYlc4dFkyRXdXVEFUQmdjcWhrak9QUUlCQmdncWhrak9QUU1CCkJ3TkRBQUFCRlZZb2t3NU5uMFZscVJEb3dNbXg4THFOdlBRYVB3OCtxMTIwdEY3SGVLc0FOZHNuNUNJcHBOVVEKaUdTQ1ppQklNQjhHQTFVZEl3UVlNQmFBRk9BRUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU1CMEdBMVVkRGdRVwpCQlFnQkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQURBT0JnTlZIUThCQWY4RUJBTUNCYUF3Q2dZSUtvWkl6ajBFCkF3SURNUUF3S3dJaEFQYTJscXFmSVFmOEV2SUZuZ3ZINVdHY3lFWE5BZXpKUjlIL0VZWXZXL3k0QWlCa0tmRlkKTzJMUVE1VU1hMEVqQ3JhNXBUT1pRNSt4OVVnT1A4cjZ5NDFhVEE9PQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0t
  tls.key: LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1IUUNBUUVFSUhXc0lpUnpKRzlHMHJOZG9RVDBxaE1VT2tMQ0xVYjZnWUd0bXJvRU9TdTVvQWNHQlN1QkJBQWoKb1dRRFlnQUVGVllva3c1Tm4wVmxxUkRvd01teDhMcU52UFFhUHc4K3ExMjB0RjdIZUtzQU5kc241Q0lwcE5VUQppR1NDWmlCSQotLS0tLUVORCBFQyBQUklWQVRFIEtFWS0tLS0t
EOF

echo "[05] Field-managers on tls-cert:"
kubectl get secret tls-cert -n "$NS" \
    -o jsonpath='{.metadata.managedFields[*].manager}'
echo ""

echo -e "\033[32m
[05] Done.  Both secrets now have TWO field-managers:
     • argocd-controller   (from ArgoCD sync)
     • external-manager    (just injected above)

     The second manager keeps Secret.data keys alive in the SSA dry-run
     response even though argocd-controller's submitted manifest omits them.
     This is what allows CVE-2026-42880 to extract plaintext values.

     Next: run steps/bash/06-run-poc.sh
\033[0m"
