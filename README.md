# incident-warroom

A decoupled, resilient ChatOps incident-triage engine built in Python 3.12+ that orchestrates parallel external MCP servers (GitHub, Sentry, Linear), enforces server-side Human-in-the-Loop (HITL) approval gates, and delivers interactive RCA briefs to Discord and Telegram via a unified adapter interface.

> **Project Status:** Initial scaffolding and phased implementation plan complete. See [PLAN.md](PLAN.md) for the 5-phase execution roadmap.

## Design Principles

- **Offline-First Determinism:** 100% runnable and testable offline using fault-injecting mock MCP providers, deterministic `pydantic-ai` test models, and an in-memory ChatOps adapter. Live credentials are loaded strictly via `.env`.
- **Server-Side HITL Boundary:** All write actions (e.g., revert PRs, Linear issue creation, status updates) are gated behind an explicit `READ`/`WRITE` policy, an `AUTHORIZED_APPROVERS` RBAC allowlist, and atomic SQLite compare-and-swap transitions.
- **Graceful Degradation:** Upstream MCP timeouts, HTTP 429s, or 500s never crash triage; per-server circuit breakers isolate faults and surface server health badges directly in the brief.

## Quickstart

### Prerequisites

- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/)

### Setup

```bash
cp .env.example .env
uv sync
```

### Run Quality Gates

```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```

### Start the API Server (Stub)

```bash
uv run uvicorn incident_warroom.api.app:app --reload
```

Then check liveness at `GET http://127.0.0.1:8000/health`.
