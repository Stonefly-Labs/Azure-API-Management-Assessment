# Synthetic APIM portfolio showcase

**Real product output, entirely fictional inputs.** These artifacts were
generated offline using the published **apim-assess v1.0.1** wheel. They are
not a live assessment, an anonymized lab export, or a recommended deployment
template. No Azure resource or AI model was contacted to generate them.

## Open the example

[Download the interactive HTML report](apim-assessment-report.html?raw=1),
save it locally, and open it in a browser. GitHub displays source rather than
running interactive HTML. No web server or installation is required; report
styles, scripts, and charts are embedded.

From a checkout on Windows:

```powershell
Start-Process .\samples\example-output\apim-assessment-report.html
```

![Portfolio overview captured from the unmodified v1.0.1 HTML report.](report-preview.png)

## The fictional estate

| Instance | Workload and topology | Deliberate assessment story |
|---|---|---|
| `fictional-commerce-prod` | Classic Premium, two units in each of West Europe and North Europe, two zones per region, internal VNet, Application Gateway Prevention WAF, REST and SOAP APIs, a fulfilment workspace, partner product, two-member backend pool | Mostly configured controls, but one legacy ERP operation drops inherited authentication, rate limiting, payload protection, and outbound header cleanup. One backend lacks a circuit breaker. Specific-source NSG exceptions remain a review gap rather than proof of reachability. |
| `fictional-ai-prod` | Standard v2, two units, public ingress through Front Door, pooled Azure OpenAI backend metadata, chat and embeddings APIs, REST and GraphQL catalog APIs, REST-backed and passthrough MCP, an A2A support agent | Embeddings has no token budget, one model-pool member lacks 429-aware breakers, an MCP endpoint has outbound managed identity but no incoming OAuth validation, Front Door WAF is in Detection mode, scale-in is absent, and a certificate expires in 14 days. Modeled CPU spikes, gateway errors, and backend p95 latency exceed review thresholds. |
| `fictional-integration-dev` | Developer tier, REST and WebSocket APIs, a sandbox backend, preview integration operations | Limited access leaves an operation policy, network signals, Defender, Azure Policy, and Log Analytics unavailable or incomplete. Only the last 72 hours of metrics are present. Those gaps are not healthy passes or zero traffic. |

Across the estate there are **15 APIs, 26 operations, 10 backend entities,
two MCP tools, a workspace, a product, seven policy fragments, and 36 effective
policy contexts**. Sanitized XML includes global, workspace, product, API,
and operation scopes, fragment expansion, and intentional missing `<base />`
inheritance. All API inventory and business names are invented.

Production series contain **720 hourly points per series** for the fixed window
**2026-11-10 through 2026-12-10 UTC**. Generated demand has business-hour/weekend
variation and an AI incident pattern. Per-API request totals reconcile with
2xx/4xx/5xx totals; log aggregates and hotspots reconcile with the modeled
traffic. These are illustrative numbers, not measurements or load-test results.

## What to explore

1. Use **Scope** to compare commerce, AI, and development rather than relying
   only on portfolio averages.
2. In **Findings**, open the inheritance and MCP OAuth rules. Passing and failing
   evidence coexist: the REST-backed MCP entry point has caller validation,
   while its passthrough counterpart does not.
3. Check **Verification gaps** for missing development signals, unsupported
   SKU/protocol checks, and externally verifiable recovery evidence.
4. Explore **API policy coverage**, **MCSB controls**, the remediation
   **Roadmap**, and the per-instance telemetry charts.
5. Inspect the commerce-only recovery waiver. It retains its original
   **unknown** result and evidence; it does not manufacture a pass or certify
   an actual recovery plan.

The saved assessment contains **165 results**: 68 passes, 28 failures, 36 unknowns,
12 unsupported checks, 20 not-applicable checks, and one waived unknown result.
These counts illustrate this release's decisions, not a coverage or compliance
target. In particular, configured WAF protection is not a live attack test,
and outbound v2 VNet integration is not inbound isolation.

## Files and provenance

| File | Purpose |
|---|---|
| [`snapshot.json`](snapshot.json) | Schema 1.5 fictional inventory, sanitized policies, telemetry, and explicit synthetic/collection warnings |
| [`assessment.yaml`](assessment.yaml) | Offline rule settings and one clearly fictional, resource-scoped recovery waiver; no live collection targets |
| [`findings.json`](findings.json) | Unedited deterministic v1.0.1 analyzer output, bound to the snapshot digest |
| [`apim-assessment-report.html`](apim-assessment-report.html?raw=1) | Unmodified v1.0.1 report output |
| [`report-preview.png`](report-preview.png) | Browser screenshot of that report, not a mockup |
| [`provenance.json`](provenance.json) | Source release, exact release commit, wheel checksum, time window, and fictional-data declaration |

The generator is [`scripts\generate_example.py`](../../scripts/generate_example.py).
It constructs all data from code using fictional subscription/tenant IDs and
the normal policy sanitizer. It never imports a live snapshot, authenticates to
Azure, or fetches credentials. Synthetic provenance appears in each instance's
environment source and in collection warnings visible in the report.

Only this directory is exempted from the usual generated-artifact ignores.
**Do not replace these files with lab/customer output.**

## Regenerate with the pinned release

Run from the repository root with Python 3.11+ and internet access for the initial
wheel/dependency download. The generator and the two assessment stages then run
offline. The example uses PowerShell and a separate temporary virtual environment
so a source-checkout installation cannot silently substitute a different engine.

```powershell
$release = "https://github.com/Stonefly-Labs/Azure-API-Management-Assessment/releases/download/v1.0.1"
$work = Join-Path $env:TEMP ("apim-showcase-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work
$wheel = Join-Path $work "apim_assess-1.0.1-py3-none-any.whl"
Invoke-WebRequest "$release/apim_assess-1.0.1-py3-none-any.whl" -OutFile $wheel
$expected = "57c171db4ed4208c125965f77fb787e6c84bb57b50f8fd4119fcceb68cc33040"
if ((Get-FileHash $wheel -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw "Release wheel checksum mismatch"
}

python -m venv "$work\venv"
$python = Join-Path $work "venv\Scripts\python.exe"
$cli = Join-Path $work "venv\Scripts\apim-assess.exe"
& $python -m pip install $wheel

& $python scripts\generate_example.py --output samples\example-output\snapshot.json
& $cli analyze `
  --snapshot samples\example-output\snapshot.json `
  --config samples\example-output\assessment.yaml `
  --output samples\example-output\findings.json
& $cli report `
  --snapshot samples\example-output\snapshot.json `
  --findings samples\example-output\findings.json `
  --output samples\example-output\apim-assessment-report.html

Start-Process .\samples\example-output\apim-assessment-report.html
```

The snapshot's clock and signals are fixed for reproducibility. Regenerating
with a newer release may change results: update provenance, counts, and the
preview when intentionally refreshing the showcase. Never edit findings or
HTML to improve the scores or presentation independently of the generator.
