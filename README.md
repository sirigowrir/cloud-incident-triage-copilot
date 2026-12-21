# Cloud Incident & Log Triage Copilot

An AI-assisted **Cloud Operations & SRE Incident Triage Copilot** built in Python. It ingests heterogeneous cloud logs and monitoring alerts, normalizes and clusters anomalous error bursts, performs root-cause triage via any OpenAI-compatible LLM (with a zero-setup deterministic offline engine built in), and presents actionable incident reports through both a **Rich CLI** and a **FastAPI web dashboard**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Ingestion["1. Multi-Format Ingestion (parser.py)"]
        A1[JSON / JSONL Logs]
        A2[Syslog & Plain-Text Logs]
        A3[Alertmanager JSON Alerts]
        A1 & A2 & A3 --> N[Normalize Timestamps, Severity,\nServices & Trace IDs]
        N --> C[Signature Parameterization &\nSliding-Window Burst Clustering]
    end

    subgraph Triage["2. Dual-Mode Triage Engine (triage.py)"]
        C --> R{OPENAI_API_KEY\nConfigured?}
        R -- Yes --> LLM[OpenAI-Compatible LLM\nStructured JSON Output]
        R -- "No / --demo" --> HEUR[Offline Heuristic &\nCloud Pattern Engine]
        LLM & HEUR --> REP[Structured Pydantic\nTriageReport]
    end

    subgraph Interfaces["3. Delivery Interfaces"]
        REP --> CLI[CLI: incident-copilot\nTerminal / Markdown / JSON]
        REP --> WEB[FastAPI + Single-Page\nWeb Dashboard]
    end
```

---

## Key Capabilities

- **Multi-Format Log & Alert Normalization (`src/incident_copilot/parser.py`)**
  - Parses structured JSON/JSONL logs, RFC 3164 syslog, ISO-8601 plain-text service logs, and Alertmanager webhook JSON payloads.
  - Extracts and normalizes UTC timestamps, canonical severity levels (`CRITICAL`, `ERROR`, `WARNING`, `INFO`, `DEBUG`), service/component names, and trace/request IDs.
  - Parameterizes dynamic tokens (UUIDs, IPs, pod hashes, durations, numbers) into stable signatures and detects anomalous error bursts via a 60-second sliding-window peak rate calculation.
- **Dual-Mode Triage & Root-Cause Engine (`src/incident_copilot/triage.py`)**
  - Produces structured `TriageReport` objects with incident title, dynamic `P1`–`P4` severity scoring, probable root cause, contributing factors, affected services, key evidence timeline, prioritized remediation runbook steps, and a concise stakeholder update.
  - **OpenAI-Compatible LLM Support**: works with OpenAI, Azure OpenAI, vLLM, Ollama, OpenRouter, or any OpenAI-compatible `/chat/completions` endpoint via environment variables.
  - **Zero-Setup Offline Demo Engine**: runs automatically when no API key is configured (or with `--demo`), using weighted cloud failure pattern matching and cluster synthesis.
- **CLI & Interactive Web Dashboard**
  - **CLI (`incident-copilot`)**: `analyze`, `demo`, and `serve` subcommands with Rich terminal, Markdown, and JSON outputs.
  - **Web UI (FastAPI + Vanilla HTML/CSS/JS)**: dark-mode observability dashboard with one-click synthetic samples, log paste/upload, event activity timeline chart, interactive runbook checklist, evidence/cluster tables, and one-click Markdown/JSON export.

---

## Quickstart

### 1. Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Try the CLI Immediately (No API Key Needed)

List the bundled synthetic cloud incident scenarios:

```bash
incident-copilot demo --list
```

Run an end-to-end offline triage in the terminal:

```bash
incident-copilot demo --sample api-gateway-502
```

Analyze any local log file, directory, or stdin and export Markdown or JSON:

```bash
# Analyze a sample file and write a Markdown incident report
incident-copilot analyze samples/postgres_pool_exhaustion.log --format markdown --output report.md

# Pipe logs via stdin and output structured JSON
cat samples/node_volume_attach_alerts.json | incident-copilot analyze - --format json
```

### 3. Launch the Web Dashboard

```bash
incident-copilot serve --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser to:
1. Click any of the 3 built-in sample incidents (or paste/upload your own logs).
2. Inspect the `P1`–`P4` severity badge, root cause, affected services, activity timeline, evidence table, and clustered anomalies.
3. Track mitigation progress with the interactive runbook checklist and copy/export the Markdown or JSON report.

---

## Example Output (`--format markdown`)

```markdown
# [P1] API Gateway 502/504 Cascading Upstream Timeout (api-gateway)

| Field | Value |
| --- | --- |
| **Severity** | `P1` — Assigned P1 based on 2 critical events/alerts, high error density (15/20 events, 75%), 2 correlated error bursts, multi-service blast radius (3 services), active availability/outage indicators detected. |
| **Affected Services** | `api-gateway`, `checkout-service`, `payments-service` |
| **Confidence** | 94% |
| **Analysis Engine** | `heuristic` (`offline-heuristic-v1`) |
| **Source** | `api_gateway_502_cascade.jsonl` |
| **Events Analyzed** | 20 total (2 critical, 13 error, 3 warning) |

## Probable Root Cause

Upstream latency degradation and request timeouts in checkout-service triggered retry amplification and circuit-breaker tripping, cascading into HTTP 502/504 responses at api-gateway.

## Prioritized Remediation & Runbook Steps

### Immediate (0-15m)

- [ ] **Verify upstream service health, pod readiness, and saturation metrics for the failing backend.** *(Owner: On-Call SRE)*
  - Check/Command: `kubectl get pods -A | grep -E 'payment|checkout|gateway' && kubectl top pods`
- [ ] **Inspect recent deployments or config changes to upstream dependencies and roll back if correlated.** *(Owner: Service Owner)*
  - Check/Command: `kubectl rollout history deployment/payments-service && kubectl rollout status deployment/payments-service`

## Stakeholder Update

> [P1] API Gateway 502/504 Cascading Upstream Timeout (api-gateway): We are investigating an incident impacting api-gateway, checkout-service, payments-service...
```

---

## LLM Configuration (Optional)

When `OPENAI_API_KEY` is set, the copilot automatically uses the configured OpenAI-compatible endpoint with structured JSON output. Pass `--demo` (or check **Force Offline Demo Engine** in the UI) to run locally at any time.

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OPENAI_API_KEY` | Yes (for LLM mode) | — | Bearer API key for the LLM provider. |
| `OPENAI_BASE_URL` | No | `https://api.openai.com/v1` | Base URL for any OpenAI-compatible API (e.g., Ollama, vLLM, OpenRouter). |
| `OPENAI_MODEL` | No | `gpt-4o-mini` | Chat completion model identifier. |

Example using a local Ollama server:

```bash
export OPENAI_API_KEY="ollama"
export OPENAI_BASE_URL="http://localhost:11434/v1"
export OPENAI_MODEL="llama3.1:8b"
incident-copilot analyze samples/api_gateway_502_cascade.jsonl
```

---

## Bundled Synthetic Sample Incidents

All sample logs under `samples/` use strictly generic, synthetic hostnames, IPs (`10.0.x.x`), and service names:

| Sample ID | File | Format | Scenario |
| --- | --- | --- | --- |
| `api-gateway-502` | `samples/api_gateway_502_cascade.jsonl` | JSONL | Upstream `payments-service` timeouts triggering circuit breakers and 502/504 cascades. |
| `postgres-pool` | `samples/postgres_pool_exhaustion.log` | Syslog | Long-running locked queries saturating PostgreSQL `max_connections` and app `QueuePool`. |
| `node-volume-attach` | `samples/node_volume_attach_alerts.json` | Alertmanager JSON | `NodeDiskPressure`, `FailedAttachVolume` Multi-Attach errors, and unschedulable stateful pods. |

---

## Project Structure

```text
.
├── pyproject.toml
├── LICENSE
├── README.md
├── samples/
│   ├── api_gateway_502_cascade.jsonl
│   ├── node_volume_attach_alerts.json
│   └── postgres_pool_exhaustion.log
├── src/incident_copilot/
│   ├── __init__.py
│   ├── models.py          # Pydantic v2 schemas for logs, clusters & reports
│   ├── parser.py          # Multi-format ingestion, normalization & burst clustering
│   ├── triage.py          # OpenAI-compatible LLM + offline heuristic engine
│   ├── renderer.py        # Markdown, JSON, and Rich terminal renderers
│   ├── samples.py         # Bundled synthetic sample registry
│   ├── cli.py             # Click CLI entrypoint (incident-copilot)
│   ├── web.py             # FastAPI REST API & static file server
│   └── static/
│       ├── index.html     # Single-page web dashboard
│       ├── styles.css
│       └── app.js
└── tests/
    ├── test_cli.py
    ├── test_parser.py
    ├── test_renderer.py
    ├── test_triage.py
    └── test_web.py
```

---

## Running Tests & Linting

```bash
pytest -v
ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
