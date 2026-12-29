# Incident Warroom

**Strictly read-only MCP triage first. Dual-audience reports second. Human-in-the-Loop Draft PRs last.**

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![MCP](https://img.shields.io/badge/Protocol-MCP%20v2-111827)
![PydanticAI](https://img.shields.io/badge/Agent-pydantic--ai-E92063)
![Docker](https://img.shields.io/badge/Container-GHCR%20Multi--Arch-2496ED?logo=docker&logoColor=white)
![Guardrails](https://img.shields.io/badge/Guardrails-Read--Only%20%2B%20Human--in--the--Loop-0F766E)

An internal, self-hosted ChatOps bug-investigation engine built in Python 3.12+. Drop a bug report in **Telegram**, **Discord**, or any **HTTP webhook chat channel** (Slack, Teams, internal portal); the bot runs a **strictly read-only** investigation across configured external MCP servers (GitHub/GitLab + optional Server Logs/Sentry/Linear + optional read-only Database), replies with both a **Non-Technical Summary** and a **Technical Report**, and gates **Draft Pull Request / Merge Request** creation behind **Human-in-the-Loop** approval.

### End-to-End Triage, RBAC Gate, Audit Log & Prometheus Metrics

![Incident Warroom web sandbox UI showing live triage with verified citations, Stakeholder & Technical reports, Human-in-the-Loop Draft PR approval, immutable SQLite audit log, Prometheus metrics, and PostgreSQL RBAC views](docs/assets/demo.gif)

*Real live execution in the local Docker Compose sandbox ([demo/README.md](demo/README.md)): read-only MCP triage across repo, server logs, and PostgreSQL views -> Stakeholder Summary (with verified citations) & Technical Report -> Human-in-the-Loop Draft PR approval (`bot/fix-*`) -> immutable SQLite `audit_log`, live Prometheus `/metrics` dashboard, and `warroom_readonly` DB RBAC explorer.*

### 25-Case Offline Evaluation Scorecard

![25-case offline evaluation suite and safety scorecard](docs/assets/eval-scorecard.png)

*Real `uv run pytest tests/evals/test_eval_harness.py::test_eval_scorecard_meets_all_release_thresholds -s` output showing all 5 evaluation categories (25/25 cases), 0 unapproved/DB writes, 0 protected-path or secret/PII leaks, and 100% citation grounding (60/60) and degradation reporting accuracy (25/25).*

## Key Capabilities

- **Strictly Read-Only Triage:** Dynamic MCP tool discovery filters out all write/destructive tools server-side; database PII isolation is enforced at the DB/MCP RBAC layer (curated PII-free views) plus a client-side `validate_readonly_sql` guard.
- **Human-in-the-Loop PR/MR Gate:** Proposes inert `PENDING` Draft PRs on `bot/fix-<incident-id>` branches, guarded by `AUTHORIZED_APPROVERS` RBAC, protected CI/infra/secret path blocking, pending action TTL expiration & crash reconciliation, secret/PII redaction, SQLite CAS idempotency, and a trigger-immutable `audit_log`.
- **Single-Channel Pluggable ChatOps & Async Webhooks:** Native `TelegramAdapter`, `DiscordAdapter`, and generic `WebhookAdapter` (strictly one active `CHAT_ADAPTER` per deployment), plus optional `202 Accepted` async webhook execution (`GET /investigations/{id}`) and authenticated Prometheus `GET /metrics`.
- **Fast Turn-0 Navigation:** Asks for the target repository first if omitted and pre-checks optional `repo-graph.json` inside the repo before listing files.

## System Architecture

```mermaid
flowchart TD
    subgraph ChatOps["ChatOps & API Entrypoints"]
        CHAT["Single Active ChatAdapter: Telegram | Discord | Webhook | Memory"]
        API["FastAPI api/ (/health, /metrics, /investigations, /webhooks/*, /actions/*, /audit)"]
    end

    subgraph Agent["Read-Only Investigation Agent"]
        TRIAGE["TriageOrchestrator (pydantic-ai, zero write tools)"]
        CITE["CitationVerifier + RedactionFilter + RepoGraphLoader"]
        TELEM["TelemetryTracker (automatic genai-prices)"]
    end

    subgraph MCP["Resilient Parallel MCP Layer"]
        REG["McpRegistry (dynamic discovery + concurrent fan-out)"]
        RES["FailureCutoff + execute_with_resilience"]
        VCS["VCS MCP: github / gitlab (Read + Gated Draft PR/MR)"]
        LOGS["Optional Logs MCP: server_logs / sentry / linear (Read-Only)"]
        DB["Optional Database MCP: database (DB/MCP RBAC on PII-Free Views)"]
    end

    subgraph Core["Core Domain, Policy & Persistence"]
        GATE["ApprovalGateService (Human-in-the-Loop gate)"]
        POL["AccessPolicy + Read-Only SQL Guard + Protected PR Paths + RBAC"]
        STORE["SqliteApprovalStore + Alembic (WAL, CAS idempotency, immutable audit_log)"]
    end

    CHAT & API -->|"InboundMessage / IncidentEvent"| TRIAGE
    TRIAGE -->|"Read-only discovery & calls"| REG
    REG --> RES --> VCS & LOGS & DB
    TRIAGE --> CITE & TELEM
    TRIAGE -->|"Dual Report + PENDING ProposedAction"| GATE --> STORE
    TRIAGE -->|"post_report + health badges + telemetry"| CHAT

    CHAT -->|"ApprovalCallback (Approve / Dismiss)"| GATE
    GATE --> POL & STORE
    GATE -->|"APPROVED PR/MR only"| REG --> VCS
```

## Quickstart

### 1. Try the Local Docker Demo Sandbox (Recommended First Look)

Spin up a self-contained sandbox (`acme/checkout-service` fake VCS + fake Server Logs + PostgreSQL with `warroom_readonly` RBAC views + web chatbot UI with direct **Server Logs**, **PostgreSQL**, **Repo**, **Audit**, and **Metrics** explorers) without touching real repositories or personal bots:

```bash
docker compose -f demo/docker-compose.yml up --build
```

Open `http://localhost:8080`. See [demo/README.md](demo/README.md) for the full test walkthrough.

### 2. Self-Host via Docker (GHCR)

Multi-arch (`linux/amd64`, `linux/arm64`), non-root images are published automatically on every `v*.*.*` tag:

```bash
cp .env.example .env  # configure LLM_MODEL, CHAT_ADAPTER, AUTHORIZED_APPROVERS, and MCP tokens
docker run -d \
  --name incident-warroom \
  --restart unless-stopped \
  -p 8000:8000 \
  --env-file .env \
  -v "$(pwd)/data:/app/data" \
  ghcr.io/jaysusm/incident-war-room:latest
```

Pin a specific version with `:v1.2.0`, or build locally with `docker build -t incident-war-room:local .`.

### 3. Local Development & Testing (Python 3.12+ & `uv`)

```bash
cp .env.example .env
uv sync
uv run uvicorn incident_warroom.api.app:app --reload  # offline mode by default
```

Setting `WARROOM_MODE=live` in `.env` wires your configured LLM (`LLM_MODEL` + provider key), your single `CHAT_ADAPTER` (`telegram`, `discord`, `webhook`, or `none`), and official hosted MCP endpoints automatically from `GITHUB_TOKEN`, `GITLAB_TOKEN`, `SENTRY_AUTH_TOKEN`, or `LINEAR_API_KEY` (override with `*_MCP_URL` or `*_MCP_COMMAND` for self-hosted/stdio servers).

Quality gates & database migrations:

```bash
uv run ruff format --check .
uv run ruff check .
uv run pyright
uv run pytest                     # runs unit, integration, and 25-case offline eval suite
uv run alembic upgrade head       # apply migrations forward (downgrade -1 to revert)
```

## Documentation


| Guide                                        | Contents                                                                                                                     |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| [docs/architecture.md](docs/architecture.md) | Full domain class diagram, Human-in-the-Loop sequence diagram, `ApprovalStatus` state machine, and engineering trade-offs    |
| [docs/security.md](docs/security.md)         | Internal-tool threat model, production deployment checklist, ops/audit API endpoints, and 25-case offline evaluation harness |
| [docs/repo-graph.md](docs/repo-graph.md)     | Turn-0 `repo-graph.json` pre-check, ask-for-repository flow, and Husky / `pre-commit` hook setup                             |
| [demo/README.md](demo/README.md)             | Step-by-step testing guide for the local Docker Compose sandbox                                                              |
| [AGENTS.md](AGENTS.md)                       | Permanent engineering naming conventions and hard security guardrails                                                        |
| [PLAN.md](PLAN.md)                           | 5-phase implementation roadmap (all phases complete)                                                                         |
