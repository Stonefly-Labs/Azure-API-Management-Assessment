# apim-assess 🔍⚡

> **A read-only Azure API Management assessment toolkit** for security, reliability,
> cost, operations, and performance reviews - with deterministic findings and an
> interactive standalone report.

![Read-only assessment pipeline: collect Azure signals, analyze with deterministic rules, and report as standalone HTML.](docs/assets/assessment-overview.svg)

`apim-assess` exists to answer one practical question: **"How healthy and
well-architected is my APIM estate, based on what is actually configured?"**

It evaluates explicit APIM targets against deterministic rules aligned to:

- 🏛️ Azure Well-Architected pillars (REL, SEC, COST, OPS, PERF)
- 🛡️ selected Microsoft Cloud Security Benchmark mappings
- 🌐 effective policy, networking, telemetry, governance, and supported AI/MCP/A2A gateway configuration signals

## ✨ Why this project exists

APIM environments often accumulate policy fragments, network exceptions, and
telemetry blind spots over time. `apim-assess` provides:

- **Repeatable assessments** for one or many APIM instances
- **Portable artifacts** (`snapshot.json`, `findings.json`, HTML report)
- **Offline re-analysis/reporting** from saved artifacts
- **Coverage transparency** (unknown/unsupported/not-applicable/waived are explicit)

It is a **configuration assessment tool**, not a runtime attack simulation, not
continuous threat monitoring, and not a complete MCSB compliance certification.

## 🚀 Quick start

### 1) Install from source

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install .
.\.venv\Scripts\apim-assess --help
```

Need local MCP server support? Install with:

```powershell
.\.venv\Scripts\python -m pip install ".[mcp]"
```

### 2) Try offline mode first (no Azure required)

```powershell
.\.venv\Scripts\apim-assess analyze `
  --snapshot tests\fixtures\sample_multi_apim_snapshot.json `
  --output output\findings.json

.\.venv\Scripts\apim-assess report `
  --snapshot tests\fixtures\sample_multi_apim_snapshot.json `
  --findings output\findings.json `
  --output output\apim-assessment-report.html

Start-Process .\output\apim-assessment-report.html
```

### 3) Run a live assessment

```powershell
az login

.\.venv\Scripts\apim-assess assess `
  --resource-id "/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.ApiManagement/service/<apim-name>" `
  --env non-prod `
  --output-dir output
```

## 🧭 How it works

```mermaid
flowchart LR
  A[collect<br/>Azure read-only discovery] --> B[snapshot.json<br/>sanitized data]
  B --> C[analyze<br/>deterministic rule engine]
  C --> D[findings.json<br/>scored findings + evidence]
  D --> E[report<br/>self-contained renderer]
  E --> F[apim-assessment-report.html<br/>interactive readout]
```

### Artifact model

| Artifact | Produced by | Purpose |
|---|---|---|
| `snapshot.json` | `collect` / `assess` | Sanitized raw signals + collection warnings |
| `findings.json` | `analyze` / `assess` | Rule outcomes, evidence, scores, settings |
| `apim-assessment-report.html` | `report` / `assess` | Shareable standalone report (inline assets) |

## 🛠️ CLI modes and when to use them

| Command | Use when | Azure access required |
|---|---|---|
| `collect` | You want fresh sanitized discovery output only | ✅ Yes |
| `analyze` | You already have `snapshot.json` and want findings offline | ❌ No |
| `report` | You already have snapshot + findings and want HTML | ❌ No |
| `assess` | You want end-to-end execution in one command | ✅ Yes |
| `mcp` | You want to run the engine via Copilot/Claude over stdio | Depends on requested tool |

### Minimal command examples

```powershell
# collect only
.\.venv\Scripts\apim-assess collect --resource-id "<apim-resource-id>" --output output\snapshot.json

# analyze only
.\.venv\Scripts\apim-assess analyze --snapshot output\snapshot.json --output output\findings.json

# report only
.\.venv\Scripts\apim-assess report --snapshot output\snapshot.json --findings output\findings.json --output output\report.html

# all-in-one
.\.venv\Scripts\apim-assess assess --resource-id "<apim-resource-id>" --output-dir output
```

Use `--silent` (or `-s`) in automation to suppress banner/progress output.

## ⚙️ Configuration guide

Start from [`assessment.example.yaml`](assessment.example.yaml). Key sections:

```yaml
env: auto
targets:
  instances:
    - resource_id: /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.ApiManagement/service/<name>
      env: non-prod
  subscriptions: []
  resource_groups: []

modules:
  metrics: true
  networking: true
  defender_policy: true
  log_analytics_kql: false
  afd:
    enabled: false
    auto_discover: true
    resource_ids: []
  appgw:
    enabled: false
    auto_discover: true
    resource_ids: []

telemetry:
  lookback_days: 30

rules:
  waivers: []
  severity_overrides: {}
  thresholds:
    cert_expiry_days: 30
    backend_latency_ms: 2000
```

### Configuration concepts

- 🎯 **Targets are explicit**: no "scan all subscriptions" behavior.
- 🔌 **Modules are opt-in where needed**: App Gateway / AFD evaluation is disabled by default.
- 🧪 **Rule tuning is first-class**: thresholds + severity overrides + documented waivers.
- 🔐 **AI enrichment is optional**: enabled only when configured and explicitly requested with `--enrich-ai`.

For detailed semantics, see [docs/assessment-reference.md](docs/assessment-reference.md).

## 🤖 MCP mode (Copilot/Claude)

Run as a local stdio MCP server:

```powershell
.\.venv\Scripts\python -m pip install ".[mcp]"
New-Item -ItemType Directory -Force .\output
.\.venv\Scripts\apim-assess mcp --workspace .\output
```

Core MCP tools:

- `collect`, `analyze`, `report`, `assess`
- `get_job_status`, `get_job_result`, `cancel_job`
- `query_findings`, `explain_rule`

See the full MCP setup, limits, lifecycle, and troubleshooting guide in
[docs/mcp.md](docs/mcp.md).

## 🐳 Container modes

| Dockerfile | Best for | Notes |
|---|---|---|
| `Dockerfile` | Lean CLI and offline workflows | No Azure CLI inside image |
| `Dockerfile.mcp` | MCP runtime + Azure CLI login flow | Uses separate container auth/cache |

```powershell
docker build --tag apim-assess:local .
docker run --rm --network none apim-assess:local --help
```

## 🗂️ Repository structure

```text
.
|- src/apim_assess/         # CLI, collection, analysis, reporting, MCP server
|- tests/                   # unit/integration tests and fixtures
|- docs/                    # scope, plan, MCP guide, assessment reference
|- scripts/                 # helper scripts and smoke tooling
|- infra/                   # validation lab infrastructure (Bicep)
|- assessment.example.yaml  # baseline configuration template
|- Dockerfile               # lean CLI container
|- Dockerfile.mcp           # MCP-capable container
```

## 🔒 Security and data handling

- `apim-assess` is **read-only**: it does not modify Azure resources.
- Collection sanitizes output before writing artifacts.
- Secret values and private certificate payloads are not retrieved for report content.
- Treat live artifacts as sensitive operational data; do not commit them to source control.

## 🧑‍💻 Development

```powershell
.\.venv\Scripts\python -m pip install -e ".[dev,mcp]"
.\.venv\Scripts\python -m ruff check .
.\.venv\Scripts\python -m ruff format --check .
.\.venv\Scripts\python -m mypy
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\python -m build
```

## 📚 Learn more

- [Assessment reference](docs/assessment-reference.md)
- [MCP guide](docs/mcp.md)
- [Project scope](docs/project-scope.md)
- [Project plan / roadmap](docs/project-plan.md)
