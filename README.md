# CVE-2026-42880 — ArgoCD ServerSideDiff Secret Extraction Lab

> **For educational / research purposes only. Do not run against production systems.**

---

## Vulnerability Summary

| Field | Value |
|---|---|
| CVE | CVE-2026-42880 |
| CVSS | 9.6 (Critical) |
| Affected | ArgoCD ≥ 3.2.0 / ≥ 3.3.0-rc1 up to 3.3.8 / 3.2.10 |
| Fixed in | **ArgoCD 3.3.9 / 3.2.11** |
| Reference | [GHSA-3v3m-wc6v-x4x3](https://github.com/argoproj/argo-cd/security/advisories/GHSA-3v3m-wc6v-x4x3) · [Endor Labs](https://www.endorlabs.com/vulnerability/cve-2026-42880) |

The `ServerSideDiff` gRPC/REST endpoint in ArgoCD returns the raw Kubernetes
Server-Side Apply (SSA) dry-run response — including **plaintext Secret values**
read directly from etcd — without calling `hideSecretData()`. The one guard that
would have stripped these values (`removeWebhookMutation()`) is entirely skipped
when the Application carries the annotation:

```yaml
argocd.argoproj.io/compare-options: IncludeMutationWebhook=true
```

Any authenticated ArgoCD user (including read-only accounts) can therefore
extract database passwords, API keys, TLS private keys, and service-account
tokens for every Secret managed by a vulnerable Application.

---

## Root Cause — Code Path

```
// server/application/application.go  (ArgoCD ≤ 3.3.8)

// 1. ignoreMutationWebhook is FALSE when IncludeMutationWebhook=true is set
if o.ignoreMutationWebhook {
    predictedLive, err = removeWebhookMutation(...)   // SKIPPED
}

// 2. Raw SSA dry-run response (with real Secret.data) is returned as-is
responseDiffs = append(responseDiffs, &v1alpha1.ResourceDiff{
    TargetState: string(diffRes.PredictedLive),   // <-- contains real values
    LiveState:   string(diffRes.NormalizedLive),
})
```

All *other* endpoints (`GetManifests`, `GetResource`, `PatchResource`) call
`hideSecretData()` and are **not** affected.

---

## Pre-conditions for Exploitation

| # | Condition | Notes |
|---|---|---|
| 1 | ArgoCD is a vulnerable version (≤ 3.3.8 / ≤ 3.2.10) | This lab installs 3.3.6 |
| 2 | Application has `IncludeMutationWebhook=true` annotation | Applied in `argocd-app.yaml` |
| 3 | Target Secret has ≥ 2 SSA field-managers | Step 05 injects `external-manager` |
| 4 | Attacker has **any** authenticated ArgoCD session | Even a read-only token works |

**Why the second field-manager matters:** When ArgoCD submits a manifest with
no `data` field (the trick used by the PoC), Kubernetes SSA dry-run
garbage-collects those data keys *for the argocd-controller manager*. But a
second manager (e.g. `kube-controller-manager` on SA tokens, or an external
secrets operator) retains ownership, keeping the real values alive in the
dry-run response.

---

## Lab Architecture

```
┌──────────────────────────────────────────────────────────┐
│  Windows Host                                            │
│                                                          │
│  git daemon :9418  <──────────────────────────┐          │
│  (serves app-manifests/)                      │          │
│                                               │          │
│  poc/poc.py ──── HTTP ──→ localhost:8080 ──┐  │          │
│                           (port-forward)  │  │          │
│  ┌────────────────────────────────────────┼──┼────────┐ │
│  │  minikube                              │  │        │ │
│  │                                        ▼  │        │ │
│  │  argocd namespace                      │  │        │ │
│  │    argocd-server ──────────────────────┘  │        │ │
│  │    argocd-controller ─── clones ──────────┘        │ │
│  │                                                    │ │
│  │  demo-app namespace                                │ │
│  │    Secret/demo-credentials  (2 field-managers)     │ │
│  │    Secret/tls-cert          (2 field-managers)     │ │
│  └────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────┘
```

---

## Step-by-Step Simulation

### Prerequisites

- Docker Desktop running
- `minikube`, `kubectl`, `argocd` CLI, `python 3.x`, `git` — all installed ✓
  *(your environment already has all of these)*

---

### Step 01 — Start minikube

```powershell
.\steps\01-start-minikube.ps1
```

Starts a minikube cluster with 4 CPU / 4 GB RAM using the Docker driver.

---

### Step 02 — Install ArgoCD v3.3.6 (vulnerable)

```powershell
.\steps\02-install-argocd.ps1
```

- Installs ArgoCD into the `argocd` namespace from the official v3.3.6 manifest.
- Saves the auto-generated `admin` password to `creds.env`.

---

### Step 03 — Serve the git repo (run in a separate terminal, keep open)

```powershell
.\steps\03-serve-git-repo.ps1
```

- Initialises a local git repo in `git-repo/` from `app-manifests/`.
- Starts `git daemon` on port 9418 so ArgoCD can clone
  `git://host.minikube.internal:9418/git-repo`.
- **Keep this terminal open** for the rest of the lab.

---

### Step 04 — Deploy the vulnerable Application

```powershell
.\steps\04-deploy-app.ps1
```

- Port-forwards the ArgoCD server and logs in.
- Applies `argocd-app.yaml` which includes the critical annotation:
  ```yaml
  argocd.argoproj.io/compare-options: IncludeMutationWebhook=true
  ```
- Waits for the Application to sync (`demo-credentials` and `tls-cert` Secrets
  are deployed into the `demo-app` namespace).
- Generates an API bearer token and saves it to `creds.env`.

---

### Step 05 — Inject a second SSA field-manager

```powershell
.\steps\05-add-second-fieldmanager.ps1
```

- Re-applies both Secrets with `--server-side --field-manager=external-manager`.
- Now each Secret is co-owned by **two** field-managers:
  `argocd-controller` and `external-manager`.
- This mimics the real-world condition where `kube-controller-manager` co-owns
  ServiceAccount token secrets, or an external secrets operator co-owns app secrets.

You can verify ownership with:
```powershell
kubectl get secret demo-credentials -n demo-app \
  -o jsonpath='{range .metadata.managedFields[*]}{.manager}{"\n"}{end}'
```

---

### Step 06 — Run the exploit PoC

```powershell
.\steps\06-run-poc.ps1
```

This is the exploitation step. The script:
1. Port-forwards the ArgoCD API to `localhost:8080`.
2. Calls `GET /api/v1/applications/demo-app/managed-resources` — listing the Secrets.
3. For each Secret, calls `POST /application.ApplicationService/ServerSideDiff`
   with a minimal manifest that **omits** the `data` field.
4. Parses `PredictedLive` (field 5 in the response protobuf) for real Secret values.

#### Expected output

```
[*] Fetching managed resources for app 'demo-app' (project: default) ...
    [+] Found Secret  demo-app/demo-credentials  (type=Opaque)
    [+] Found Secret  demo-app/tls-cert  (type=kubernetes.io/tls)

[*] Attempting ServerSideDiff extraction on 2 secret(s) ...

  [!!!] EXTRACTED  demo-app/demo-credentials  (Opaque)
        3/3 key(s) leaked:
          api-key: sk-live-abcdef1234567890
          db-password: SuperSecretDBPass123!
          jwt-secret: my-jwt-signing-secret-do-not-leak

  [!!!] EXTRACTED  demo-app/tls-cert  (kubernetes.io/tls)
        2/2 key(s) leaked:
          tls.crt: -----BEGIN CERTIFICATE-----...
          tls.key: -----BEGIN EC PRIVATE KEY-----...

------------------------------------------------------------
[!!!] CRITICAL: 2 secret(s) with real plaintext values extracted.
```

---

### Step 07 — Verify the fix (remove the annotation)

```powershell
.\steps\07-demonstrate-patch.ps1
```

Removes the `IncludeMutationWebhook=true` annotation from the Application and
re-runs the PoC. Expected result: **0 secrets extracted**.

This proves the annotation is the decisive trigger — without it,
`removeWebhookMutation()` fires and strips the real values from the response.

---

### Step 08 — Clean up

```powershell
.\steps\08-cleanup.ps1
```

Deletes all namespaces, stops minikube, removes `git-repo/` and `creds.env`.

---

## File Structure

```
argocd-cve/
├── README.md                      ← this file
├── argocd-app.yaml                ← ArgoCD Application with vulnerable annotation
├── .gitignore
│
├── app-manifests/                 ← served by git daemon (step 03)
│   ├── namespace.yaml
│   └── secret.yaml                ← demo-credentials + tls-cert
│
├── poc/
│   └── poc.py                     ← extraction PoC (no external deps)
│
└── steps/
    ├── 01-start-minikube.ps1
    ├── 02-install-argocd.ps1
    ├── 03-serve-git-repo.ps1      ← run in a SEPARATE terminal, keep open
    ├── 04-deploy-app.ps1
    ├── 05-add-second-fieldmanager.ps1
    ├── 06-run-poc.ps1             ← the exploit
    ├── 07-demonstrate-patch.ps1   ← verification
    └── 08-cleanup.ps1
```

---

## Remediation

| Action | Detail |
|---|---|
| **Upgrade** | Update to ArgoCD **3.3.9** or **3.2.11** (or later). The fix adds a `hideSecretData()` call inside `ServerSideDiff` and makes `removeWebhookMutation()` unconditional. |
| **Workaround** | Audit all Applications for the `IncludeMutationWebhook=true` annotation and remove it if not required. |
| **RBAC hardening** | Restrict `get` on Applications to the minimum necessary set of users. Default role:catch-all gives all authenticated users `get` access. |
| **Monitoring** | Alert on high-frequency calls to `/application.ApplicationService/ServerSideDiff` from a single account. |
