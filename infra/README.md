# infra

Deployment assets. The full guide is [`docs/deploy.md`](../docs/deploy.md).

| Path | What |
| --- | --- |
| `helm/antibot/` | Helm chart: edge (Deployment, HPA, PDB, TCP 443 + UDP 443 + TCP 80 Service), api, ingest, dashboard, migration hook Jobs, optional NetworkPolicies, `dev.enabled` databases for smoke tests |
| `helm/antibot/ci/` | values used by CI and the docs: `min-values.yaml` (smallest valid install), `prod-values.yaml` (prod-like), `dev-values.yaml` (kind smoke test). All secrets in them are fake |
| `terraform/modules/antibot/` | installs the chart on an existing cluster and creates its Secrets |
| `terraform/examples/existing-cluster/` | complete root module using the module |

Not here: Compose (`../docker-compose.yml`), Grafana/Prometheus assets (`grafana/`, `prometheus/`, added by T-053), the CI workflows (`../.github/`) and their helper scripts (`../scripts/ci/`).

## Checks (all window-free)

```bash
scripts/ci/helm-check.sh        # helm lint (min/prod/dev values), helm template | kubeconform -strict, negative tests
scripts/ci/terraform-check.sh   # terraform fmt -check, init -backend=false, validate (module and example)
scripts/ci/lint-workflows.sh    # actionlint + "no headed browser" assertion
scripts/ci/smoke-kind.sh        # kind cluster ab-t054: build images, install dev profile, curl the edge, clean up
```

Needed binaries: `helm` (3.x or 4.x), `kubeconform`, `terraform` (1.5 or newer), `actionlint`, and for the smoke test `docker`, `kind`, `kubectl`. `scripts/ci/install-tools.sh <dir> kubeconform kind actionlint` downloads pinned Linux versions. If `kubeconform` cannot reach GitHub, point `KUBECONFORM_SCHEMAS` at a local copy of `yannh/kubernetes-json-schema`.

Plain `helm lint infra/helm/antibot` (default values) prints "missing required values" warnings by design: the chart refuses to render without secrets and external service URLs. Lint with `-f infra/helm/antibot/ci/min-values.yaml`.

## Quick start

```bash
helm install antibot infra/helm/antibot -n antibot --create-namespace -f my-values.yaml   # production, external databases
helm install antibot infra/helm/antibot -n antibot --create-namespace -f infra/helm/antibot/ci/dev-values.yaml \
  --set image.tag=dev --set edge.image.repository=antibot-edge --set api.image.repository=antibot-api \
  --set dashboard.image.repository=antibot-dashboard --set image.pullPolicy=Never                # local images, in-chart databases
```

The repository placeholder `YOUR-ORG/antibot` is replaced when the repository is exported.
