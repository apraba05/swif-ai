# GitOps-Driven Compliance Policy Engine

Device compliance automation with pre-built control mappings to SOC 2/CIS, delivered through the candidate's actual infra stack (Helm/ArgoCD/Terraform-style GitOps) rather than a CRUD dashboard.

**Live demo:** https://swif-ai.ashanpraba.com

The demo runs entirely in the browser against seeded data — no API keys,
no accounts, and no external services required.

## Stack

- Go
- Redis
- Helm
- ArgoCD
- Kubernetes (k3d/kind)
- LangChain
- Bedrock

## How it works

- Write a small rules.yaml mapping 3-4 checks (disk encryption, screen lock timeout, OS patch age) to fake control IDs (SOC2-CC6.1, CIS-1.2).
- Write a ~80-line Go service: POST /evaluate takes a device fact JSON, checks it against rules.yaml, writes pass/fail result to Redis, returns a compliance report.
- Containerize the service and wrap it in a bare-minimum Helm chart, with rules.yaml mounted as a ConfigMap.
- Point an ArgoCD Application at the chart repo, sync to a local k3d cluster.
- Edit rules.yaml (tighten the patch-age threshold), git push, show ArgoCD auto-sync flip a previously-passing device to failing.
- Call Bedrock via LangChain with the JSON report to generate a one-paragraph human-readable audit narrative for the failed control.

## Running locally

```bash
cd src
bash run.sh
```

Then open the printed URL. A prebuilt static version of the UI lives in
`src/web/` and can be opened directly with no server.
