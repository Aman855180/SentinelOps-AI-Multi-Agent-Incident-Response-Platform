# SentinelOps AI (`SentinelOps-AI-Multi-Agent-Incident-Response-Platform`)

An evidence-driven, policy-gated **Agentic AI SRE Incident Response System** built with LangGraph, Pydantic v2, FastAPI, SQLAlchemy + PostgreSQL/`pgvector` (with SQLite local fallback), Prometheus/Alertmanager/Loki observability, and a React + TypeScript operations dashboard.

The project began as a 4-node proof-of-concept for an AI Engineering technical assessment (preserving the original [Research Report](report/research_report.md), [Presentation](presentation/product_strategy.pptx), and [Decision Log](decision_log.md)) and was systematically expanded through phases P0–P5 into a complete multi-agent incident response platform with a live monitored e-commerce microservices environment (`demo-ecommerce/`).

---

## Architecture Overview

```mermaid
flowchart TD
    A[Alert / Alertmanager Webhook / API] --> B[IncidentIngestionAgent<br/>normalize, deduplicate, leaf-first]
    B --> C[TriageAgent<br/>severity & blast radius]
    C -->|critical or invalid| J[Escalate / page_oncall]
    C --> D[Parallel InvestigationCoordinator<br/>Logs, Metrics, Dependencies, Deployments, History]
    D --> E[RootCauseAgent<br/>ranked hypotheses + evidence refs]
    E -->|cascading victim -> root active| N[Correlated Secondary<br/>suppress duplicate action; await root]
    E -->|cascading victim -> root cleared| L
    E --> F[RemediationPlanner<br/>runbook & action plan]
    F --> G[ReflectionCritic<br/>anti-loop & assumption check]
    G -->|rejected -> escalate| J
    G --> H[PolicyEngine<br/>RBAC, blast radius, SLO guardrails]
    H -->|requires approval| I[Human-in-the-Loop Gate<br/>LangGraph interrupt / approve-reject]
    H -->|auto-approved| K[ExecutionAgent<br/>idempotent adapter call]
    I -->|approved| K
    I -->|rejected / expired| J
    K --> L[VerificationAgent<br/>independent Prometheus/SLO check]
    L -->|within SLO| M[ReportingAgent<br/>postmortem + episodic memory]
    L -->|breached & loops < 2| E
    L -->|loops exhausted| J
    N -->|on root recovery or /verify| L
    J --> M
```

### Key Capabilities

- **9-Stage Agentic Graph (`graph.py`, `agents.py`, `investigators.py`):** Ingestion, triage, 5 parallel specialist investigators (logs, metrics, dependencies with transitive cascade tracing, deployments, historical incidents), ranked root-cause hypothesis generation, remediation planning, self-critique reflection, deterministic policy gatekeeping, HITL approval interrupts, post-action SLO verification, bounded loops (`MAX_REMEDIATION_LOOPS = 2`, `MAX_INVESTIGATION_ROUNDS = 2`), cascading incident correlation, and postmortem reporting.
- **Deterministic Policy & Approval Security (`policy.py`, `api/security.py`):**
  - Low-confidence / ambiguous / false-positive alerts cannot trigger autonomous restarts, scaling, or rollbacks.
  - Destructive/high-blast-radius actions (`rollback_deployment`, large `scale_service`, and mutating actions in `integration`/production policy) require explicit human approval bound to `(incident_id, thread_id, action, arguments_digest, service)`.
  - Approval bypass (`execute_action` without HITL verification) and unauthorized action names are blocked at execution boundaries.
  - Rejected or expired approvals route cleanly to `escalated` (`page_oncall`).
- **Pluggable Infrastructure Adapters (`adapters/`):**
  - `simulation` mode uses per-run `SimulationContext` (thread/run-isolated, zero shared mutable globals).
  - `integration` mode wires authenticated Prometheus (`PrometheusAdapter`), Loki (`LokiAdapter`), Grafana (`GrafanaAdapter`), OpenTelemetry (`OpenTelemetryAdapter`), Kubernetes (`KubernetesAdapter`), Demo Control (`DemoPlatformAdapter`), and PagerDuty/On-Call webhook (`OnCallNotificationAdapter`) adapters with strict timeout controls and **no silent fallback to simulated success** on missing config or errors.
- **Persistent State, Memory & Checkpointing (`db/`, `alembic/`, `memory.py`):**
  - SQLAlchemy 2.0 ORM + Alembic migrations (`0001_initial_schema`, `0002_correlation_metadata`) across `incidents`, `evidence_references`, `tool_executions`, `agent_decisions`, `approvals`, `remediation_actions`, `incident_reports`, `episodic_memories`, `runbooks`, and `audit_events`.
  - Vector similarity retrieval (64-dim normalized embeddings via `pgvector` on PostgreSQL or local SQLite fallback) with 90-day staleness filtering and prompt-injection sanitization of untrusted telemetry.
  - Durable LangGraph checkpointing (`SafePostgresSaver` / `SqliteSaver`) so paused HITL approvals survive backend restarts.
- **FastAPI Backend & React Dashboard (`api/`, `frontend/`):**
  - Authenticated REST + Alertmanager webhook ingestion + HMAC-SHA256 webhook verification + RBAC (`viewer`, `operator`, `admin`) + tenant isolation + sliding-window rate limiting + SSE live streaming (`/incidents/{id}/events`).
  - React + Vite + TypeScript UI showing active LLM provider/model & token usage, cascading correlation & independent verification controls, and Demo Environment telemetry alongside preserved CLI (`app.py`) and Streamlit (`streamlit_app.py`) entrypoints.
- **Observability & Evaluation (`logging_config.py`, `llm_client.py`, `evaluation/`):**
  - Single-line JSON structured logs with automatic secret redaction (`Bearer`, `sk-...`, `password=...`, `api_key=...`).
  - Per-run LLM token & call usage tracking across `MockLLMClient`, `AnthropicLLMClient`, and `OpenAICompatibleClient` (Gemini, GPT-4.1, Qwen3-32B-Instruct).
  - 12-scenario deterministic benchmark (`evaluation/benchmark.py`) covering CPU, memory/OOM, database latency, crashes, deployment regressions, queue backlogs, network failures, false-positive alerts, unknown incidents, transient tool failures, conflicting evidence, and failed remediation verification.

---

## Repository Structure

```text
├── adapters/                  # Simulation & real Prometheus/Loki/Grafana/K8s/DemoPlatform adapters
├── alembic/                   # Database migrations (Postgres+pgvector & SQLite)
├── api/                       # FastAPI app, Alertmanager webhook, Demo controls, RBAC, SSE events
├── db/                        # SQLAlchemy ORM models, repository, session/checkpointer
├── demo-ecommerce/            # Separate monitored e-commerce microservices (Gateway, Order, Payment, Inventory)
├── evaluation/                # Core tests, P0-P5 + Demo/Integration tests, 12-scenario benchmark, model comparison
├── frontend/                  # Vite + React + TypeScript SRE dashboard & nginx config
├── monitoring/                # Prometheus, Alertmanager, Loki, Grafana Alloy & provisioned Grafana dashboards
├── presentation/              # Original product strategy slide deck
├── report/                    # Research report comparing architectures & GPT-4.1 vs Qwen3-32B
├── scripts/                   # Local & Docker Compose stack launcher and smoke test runner
├── .env.example               # Environment variable template for local and Docker modes
├── alembic.ini                # Alembic migration configuration
├── decision_log.md            # Original AI engineering decision log
├── DEVELOPMENT_PROGRESS.md    # Chronological audit and implementation log (P0-P5 & Demo)
├── agents.py                  # Agent node implementations & Pydantic state updates
├── app.py                     # Offline CLI runner & trajectory JSON exporter
├── docker-compose.yml         # Base Postgres (pgvector), FastAPI backend, Nginx/React frontend
├── docker-compose.demo.yml    # Full monitored environment (4 microservices, Prometheus, Alertmanager, Loki, Alloy, Grafana, Agent)
├── Dockerfile.backend         # Production container image for FastAPI API server
├── graph.py                   # LangGraph StateGraph wiring & conditional routing
├── investigators.py           # 5 parallel read-only specialist investigators
├── llm_client.py              # Mock, Gemini, Anthropic, and OpenAI/Qwen clients + token usage tracking
├── logging_config.py          # JSON log formatter & secret redaction
├── memory.py                  # Sanitized episodic memory & alert deduplication
├── policy.py                  # Deterministic guardrail & blast-radius policy engine
├── prompts.py                 # Hardened system prompts for diagnosis, decision, reflection, reporting
├── requirements.txt           # Core backend & agent Python dependencies
├── requirements-ui.txt        # Optional legacy Streamlit UI dependency
├── schemas.py                 # Pydantic v2 structured output schemas
├── state.py                   # LangGraph IncidentState TypedDict & reducers
├── streamlit_app.py           # Preserved legacy Streamlit demo UI
└── tools.py                   # Thread-isolated tool facade & retry/timeout wrappers
```

---

## Quick Start (Local Development)

### 1. Python Environment & CLI Demo

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt

# Run the 4 built-in CLI scenarios in offline mock/simulation mode and regenerate trajectories.json:
# (trajectories.json is gitignored as a generated runtime artifact; run the first command to recreate it locally.)
python app.py --json trajectories.json

# Score exported trajectories:
python evaluation/trajectory_eval.py trajectories.json
```

### 2. Run the 12-Scenario SRE Benchmark & Tests

```bash
# Full pytest suite across all phases (P0–P5 + core tests):
pytest -v

# Reproducible 12-scenario offline benchmark:
python -m evaluation.benchmark
python -m evaluation.benchmark --json benchmark_results.json

# Dual-model comparison (GPT-4.1 vs Qwen3-32B-Instruct; requires OPENAI_API_KEY & QWEN_API_KEY):
python -m evaluation.run_model_comparison --benchmark
```

### 3. FastAPI Backend + React Frontend (No Docker Required)

```bash
# Terminal 1 — FastAPI API server (defaults to local SQLite checkpointing & simulation adapter):
uvicorn api.server:app --reload --port 8000

# Terminal 2 — React dashboard:
cd frontend
npm install
npm run dev
```

Open the Vite URL (typically `http://localhost:5173`) and launch incidents or review HITL approvals directly. Legacy Streamlit UI remains available via `streamlit run streamlit_app.py`.

### 4. Docker Compose Stack (PostgreSQL + pgvector, FastAPI, React/Nginx)

Copy `.env.example` to `.env`, review API keys / secrets, and start the full stack:

```bash
cp .env.example .env
docker compose up --build
```

Services exposed by `docker-compose.yml`:
- `postgres`: `pgvector/pgvector:pg16` with `pgvector` extension enabled
- `backend`: FastAPI server on port `8000`
- `frontend`: Nginx serving the React production bundle on port `5173`, proxying `/api/` requests (with SSE buffering disabled) to `backend:8000`

---

## Real Monitored E-Commerce Microservices Environment (`demo-ecommerce/` + `monitoring/`)

In addition to deterministic simulation tests, the repository includes a separate, runnable **e-commerce microservices environment** (`demo-ecommerce/`) connected to real Prometheus exposition metrics, structured JSON logging, Alertmanager webhooks, policy-gated remediation (`disable_fault` / `restore_service_state`), and post-remediation telemetry verification.

### Services & Responsibilities

| Service | Default Port | Responsibilities | Fault Scenarios Supported |
| :--- | :--- | :--- | :--- |
| `api-gateway` | `8001` | Public edge HTTP routing (`/orders`, `/inventory`, `/services/status`) | `high_latency`, `error_500`, `unavailable` |
| `order-service` | `8002` | Order persistence (PostgreSQL/SQLite), coordinates inventory & payment | `unavailable`, `db_degradation`, `high_latency`, `error_500` |
| `payment-service` | `8003` | Payment authorization (`/payments/charge`, `/payments/probe`, `/payments/stats`) | `high_latency`, `error_500`, `unavailable`, `load_spike` |
| `inventory-service` | `8004` | Stock tracking & reservations (`/inventory`, `/inventory/{sku}/reserve`) | `slow_response`, `db_degradation`, `error_500`, `unavailable` |

All four services expose `/health`, Prometheus `/metrics`, `/admin/faults`, `/admin/faults/enable` (Bearer-token authenticated), `/admin/faults/disable`, and `/admin/faults/reset`.

### Monitoring & Alert Flow

```text
demo-ecommerce services (:8001–:8004)
   ├── /metrics ──▶ Prometheus (:9090) evaluates alert_rules.yml ──▶ Alertmanager (:9093)
   │                                                                      │
   └── *.log    ──▶ Grafana Alloy ──▶ Loki (:3100)                         ▼
                                                         POST /webhooks/alertmanager (:8000)
                                                                          │
   React UI (:5173) ◀── SSE / REST ── Incident Response Agent ◀───────────┘
        │                                 │
        └── Approve / Reject HITL ────────┼──▶ PolicyEngine ──▶ POST /admin/faults/disable
                                          └──▶ VerificationAgent ──▶ Prometheus /api/v1/query
```

### Windows PowerShell Setup & Local Multi-Process Runbook (No Docker Required)

```powershell
# From the repository root (SentinelOps-AI-Multi-Agent-Incident-Response-Platform)
.\.venv\Scripts\Activate.ps1

# 1. Start the COMPLETE persistent local SRE stack in one terminal
# (launches all 4 microservices on 8001-8004, local Prometheus/Loki/Alertmanager daemon on 9090/3100/9093,
# integration-mode FastAPI backend on 8000, and React UI on 5173):
.\.venv\Scripts\python.exe scripts\start_local_stack.py

# Optional: run with Google Gemini (after setting GEMINI_API_KEY in .env):
.\.venv\Scripts\python.exe scripts\start_local_stack.py --llm-provider gemini

# Optional: automated 1-command smoke verification (fault -> auto-alert webhook -> HITL approve -> verify recovery):
.\.venv\Scripts\python.exe scripts\start_local_stack.py --smoke-test
.\.venv\Scripts\python.exe demo-ecommerce\scripts\run_live_e2e_demo.py
```

If you prefer manual per-terminal control, launch the microservices (`8001–8004`), `monitoring/local_prometheus_bridge.py`, `uvicorn api.server:app --port 8000` (reads `.env` automatically), and `cd frontend && npm run dev`.

### Full Containerized Stack (`docker-compose.demo.yml`)

```powershell
docker compose -f docker-compose.demo.yml up --build
```

Services in `docker-compose.demo.yml` (all host ports bind `127.0.0.1` loopback-only so dev/fault endpoints are not publicly exposed, `5433` / `5434` mapped for Postgres to avoid host `5432` conflicts, modest memory caps for 16 GB RAM laptops, no host Docker socket mounts):
- **Demo apps:** `api-gateway` (`8001`), `order-service` (`8002`), `payment-service` (`8003`), `inventory-service` (`8004`), `demo-postgres` (`5433`)
- **Monitoring:** `prometheus` (`9090`), `alertmanager` (`9093`), `loki` (`3100`), `alloy`, `grafana` (`3000`, default `admin`/`admin`)
- **Incident Response Agent:** `backend` (`8000`, `ADAPTER_MODE=integration`), `agent-postgres` (`5434`), `frontend` (`5173`)

### Safe Remediation, Correlation & API Endpoints

- `POST /webhooks/alertmanager` (supports `?background=true` for non-blocking Alertmanager delivery): Receives Prometheus Alertmanager v4 webhooks, sorts alerts leaf-first by service dependency topology, normalizes firing alerts into `TelemetryAlertModel`, deduplicates, and triggers live investigation with evidence provenance (`evidence_source`, `query`, `observed_at`).
- **Cascading Correlation & Secondary Verification:** When downstream faults (e.g., `payment-service`) cascade into upstream callers (`order-service`, `api-gateway`), correlated secondaries suppress duplicate remediation/approval prompts (`status=correlated`, linked via `parent_incident_id`) and require independent post-recovery Prometheus verification (`POST /incidents/{incident_id}/verify` or automatic child verification on root resolution) before closing as `resolved`.
- `GET /health` & React Topbar: Expose active LLM provider, model, mock/live indicator, and accumulated token usage alongside DB & checkpointer status.
- `GET /demo/monitoring/status`, `GET /demo/status`, `GET /demo/logs`: Real HTTP probes against configured monitoring/demo endpoints and live Loki log retrieval (never fabricates `"connected"` status or log lines when unconfigured/unreachable).
- `POST /demo/faults/enable`, `POST /demo/faults/disable`, `POST /demo/traffic/burst`: Operator-authenticated (`operator` role) demo controls audited in `audit_events`; development tokens (`dev-demo-control-token`, `dev-operator-key`) are automatically disabled when `APP_ENV=production`.
- **LLM Backends & `.env`:** `api/server.py` automatically loads `.env` if present; `docker-compose.demo.yml` forwards `LLM_PROVIDER`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GEMINI_MODEL`, `GEMINI_BASE_URL`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `QWEN_API_KEY`, and `QWEN_BASE_URL`; and `llm_client.py` defaults cleanly to deterministic `MockLLMClient` when no external provider key is configured.
- **Allowlisted Actions:** `disable_fault` and `restore_service_state` target only explicitly configured demo service URLs over authenticated HTTP (no arbitrary shell execution, no Docker socket access), pass through `PolicyEngine` + single-use human approval when `environment="production"`, and require independent live Prometheus SLO verification before resolving.

---

## Known Boundaries & Limitations

- **Simulation vs. Integration Benchmarks:** Offline pytest & the 12-scenario benchmark run deterministically with `MockLLMClient` and isolated `SimulationContext` state (`task_success_rate: 1.0`, `12/12` scenarios passing). Real integrations require `ADAPTER_MODE=integration` with live monitoring endpoints (failing closed rather than silently falling back to mock data).
- **Verified Stack Coverage:** All `72` pytest tests, `npm run typecheck && npm run build`, the full 13-container `docker-compose.demo.yml` stack (`demo-ecommerce`, PostgreSQL/`pgvector`/`SafePostgresSaver`, Prometheus, Alertmanager, Loki, Grafana Alloy, Grafana, FastAPI backend, Nginx/React UI), and end-to-end fault-injection -> Alertmanager -> agent -> HITL approval -> real Prometheus SLO verification were verified locally (`payment-service` recovered to `1.17 ms <= 500.0 ms`, `status=resolved`). Cascading correlation + independent secondary verification are verified end-to-end in integration tests ([evaluation/test_demo_ecommerce_and_integration.py](evaluation/test_demo_ecommerce_and_integration.py)).
- **Live LLM Provider Configuration:** Gemini (`gemini-3.8-flash`), Anthropic, OpenAI, and Qwen require valid API credentials (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `QWEN_API_KEY` in `.env`); when no key is set, the system runs deterministically via `MockLLMClient`. A live Gemini API run requires supplying `GEMINI_API_KEY` in `.env` before starting `docker-compose.demo.yml`.
- **Unverified External Clusters:** Live Kubernetes cluster mutations (`KUBECONFIG`), external OpenTelemetry collectors (`OTEL_QUERY_URL`), and hosted multi-model comparison runs (`GPT-4.1` vs `Qwen3-32B-Instruct`) require live credentials/clusters and are not fabricated.
