# incident-warroom

An internal, decoupled ChatOps bug-investigation and incident-triage engine built in Python 3.12+. A team member drops a bug report in **Telegram**, **Discord**, or any **HTTP webhook chat channel** (Slack, Teams, internal portal); the bot runs a **strictly read-only** investigation across configured external MCP servers (GitHub/GitLab repository + optional Server Logs/Sentry/Linear + optional read-only Database), replies with both a **Non-Technical Summary** and a **Technical Report**, and asks for **Human-in-the-Loop (HITL) approval** to open a Pull Request / Merge Request for developers to review.

> **Project Status:** Phase 1 complete and aligned to internal read-only investigation + HITL PR creation. See [PLAN.md](PLAN.md) for the 5-phase execution roadmap.

## Design Principles

- **Strictly Read-Only Investigation:** During triage, the agent can only read repository code, optional server logs (generic logs / Sentry / Linear), and optional database state. A server-side SQL guard blocks all mutating SQL (`INSERT`/`UPDATE`/`DELETE`/`DROP`/multi-statements), and write actions against `database` and `server_logs` are unconditionally forbidden.
- **Dual-Audience Output + HITL PR Gate:** Every investigation produces a plain-English **Non-Technical Summary** (for support/PMs/stakeholders) and a grounded **Technical Report** (for developers), followed by an `[Approve Create PR]` / `[Dismiss]` gate backed by `AUTHORIZED_APPROVERS` RBAC and atomic SQLite CAS transitions.
- **Offline-First Determinism:** 100% runnable and testable offline using fault-injecting mock MCP providers, deterministic `pydantic-ai` test models, and an in-memory ChatOps adapter. Live credentials are loaded strictly via `.env`.
- **Pluggable ChatOps:** Native `TelegramAdapter` (`aiogram` v3) and `DiscordAdapter` (`discord.py`), plus a generic `WebhookAdapter` (webhook-in / outbound-URL-out) so any channel can connect with minimal glue.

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

### Start the API Server

```bash
uv run uvicorn incident_warroom.api.app:app --reload
```

Then check liveness at `GET http://127.0.0.1:8000/health`.
