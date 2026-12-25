# incident-warroom

An internal, decoupled ChatOps bug-investigation and incident-triage engine built in Python 3.12+. A team member drops a bug report in **Telegram**, **Discord**, or any **HTTP webhook chat channel** (Slack, Teams, internal portal); the bot runs a **strictly read-only** investigation across configured external MCP servers (GitHub/GitLab repository + optional Server Logs/Sentry/Linear + optional read-only Database), replies with both a **Non-Technical Summary** and a **Technical Report**, and asks for **Human-in-the-Loop approval** to open a Pull Request / Merge Request for developers to review.

> **Project Status:** Phases 1–4 complete (core policy/Alembic storage, dynamic resilient MCP layer, read-only `pydantic-ai` investigation agent + FastAPI webhooks/approvals, and Telegram/Discord/Webhook/Memory ChatOps adapters). Phase 5 (25-case offline eval harness & production FDE docs) is next. See [PLAN.md](PLAN.md) for the 5-phase execution roadmap and [AGENTS.md](AGENTS.md) for security guardrails.

## Design Principles

- **Strictly Read-Only Investigation & Write Allowlist:** During triage, the agent can only read repository code, optional server logs (generic logs / Sentry / Linear), and optional database state. Table/view-level PII isolation is enforced at the **Database & Database MCP RBAC layer** (least-privilege read-only role granted `SELECT` only on PII-free views), while `incident-warroom` denies all writes except PR/MR creation (`DEFAULT_ALLOWED_WRITE_TOOLS`) and runs a fast-fail `validate_readonly_sql` sanity guard.
- **Dual-Audience Output + Human-in-the-Loop PR Gate:** Every investigation produces a plain-English **Non-Technical Summary** (for support/PMs/stakeholders) and a grounded **Technical Report** (for developers), followed by an `[Approve Create PR]` / `[Dismiss]` gate backed by `AUTHORIZED_APPROVERS` RBAC, protected CI/infra path blocking (`.gitlab-ci.yml`, `.github/workflows/**`, `Dockerfile*`, `*.tf`, `.env*`), and atomic SQLite CAS idempotency.
- **Offline-First Determinism:** 100% runnable and testable offline using `OfflineFakeMcpServer`, deterministic `pydantic-ai` test models, and an in-memory ChatOps adapter. Live fine-grained tokens are loaded strictly via `.env`.
- **Pluggable ChatOps:** Native `TelegramAdapter` (`aiogram` v3) and `DiscordAdapter` (`discord.py`), plus a generic `WebhookAdapter` (webhook-in / outbound-URL-out) so any channel can connect with minimal glue.

## Architecture & Domain Model (Current State)

All runtime components (**Phases 1–4**) are implemented and testable offline (`WARROOM_MODE=offline`).

### System Architecture & Data Flow

```mermaid
flowchart TD
    subgraph ChatOps["ChatOps & API Entrypoints (Phase 4 implemented)"]
        CHAT["ChatAdapter: TelegramAdapter, DiscordAdapter, WebhookAdapter, MemoryAdapter"]
        API["FastAPI api/app.py (/health, /investigations, /webhooks/*, /actions/*/decision)"]
    end

    subgraph Agent["Read-Only Investigation Agent (Phase 3 implemented)"]
        TRIAGE["TriageOrchestrator (pydantic-ai, zero write tools)"]
        CITE["CitationVerifier + RedactionFilter"]
        TELEM["TelemetryTracker"]
    end

    subgraph MCP["Resilient Parallel MCP Layer (Phase 2 implemented)"]
        REG["McpRegistry (concurrent fan-out)"]
        RES["FailureCutoff + execute_with_resilience"]
        MOCK["OfflineFakeMcpServer (fault simulation)"]
        VCS["VCS MCP: github / gitlab (Read + Human-in-the-Loop PR/MR)"]
        LOGS["Optional Logs MCP: server_logs / sentry / linear (Read-Only)"]
        DB["Optional Database MCP: database (DB/MCP RBAC on PII-Free Views)"]
    end

    subgraph Core["Core Domain, Policy & Persistence (Phase 1 implemented)"]
        CFG["Settings (config.py: offline | live)"]
        GATE["ApprovalGateService (Human-in-the-Loop gate)"]
        POL["AccessPolicy + Read-Only SQL Guard + Protected PR Paths + RBAC"]
        STORE["SqliteApprovalStore + Alembic migrations/ (WAL, CAS idempotency, immutable audit_log)"]
    end

    CHAT & API -->|"InboundMessage / IncidentEvent"| TRIAGE
    TRIAGE -->|"Read-only gather"| REG
    REG --> RES
    RES --> VCS & LOGS & DB
    RES -.->|"WARROOM_MODE=offline"| MOCK
    REG -->|"AggregatedContext"| TRIAGE
    TRIAGE --> CITE & TELEM
    TRIAGE -->|"InvestigationReport (Non-Technical + Technical) + PENDING ProposedAction"| GATE
    GATE -->|"propose_action (server risk override)"| STORE
    TRIAGE -->|"post_report + health badges + telemetry"| CHAT

    CHAT -->|"ApprovalCallback (Approve / Dismiss)"| GATE
    GATE -->|"RBAC + READ/WRITE + Protected Paths + SQL guard"| POL
    GATE -->|"Atomic CAS + audit_log"| STORE
    GATE -->|"APPROVED PR/MR only"| REG
    REG -->|"create_pull_request / create_merge_request"| VCS
    CFG -.-> API & POL & REG & STORE

    classDef done fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20

    class CFG,GATE,POL,STORE,REG,RES,MOCK,VCS,LOGS,DB,API,TRIAGE,CITE,TELEM,CHAT done
```

### Full Domain & Contract Class Model

```mermaid
classDiagram
    direction LR

    class ChatAdapter {
        <<Protocol>>
        +platform: str
        +post_report(report, server_health, telemetry) str
        +update_action_status(message_id, action) None
        +start() None
        +stop() None
    }

    class TelegramAdapter
    class DiscordAdapter
    class WebhookAdapter
    class MemoryAdapter

    ChatAdapter <|.. TelegramAdapter
    ChatAdapter <|.. DiscordAdapter
    ChatAdapter <|.. WebhookAdapter
    ChatAdapter <|.. MemoryAdapter

    class InboundMessage {
        +message_id: str
        +platform: str
        +channel_id: str
        +sender: str
        +text: str
        +repository: Optional~str~
        +received_at: datetime
    }

    class ApprovalCallback {
        +action_id: str
        +actor: str
        +decision: str
        +platform: str
        +callback_id: str
    }

    class IncidentEvent {
        +event_id: str
        +source: IncidentSource
        +title: str
        +summary: str
        +service: str
        +repository: Optional~str~
        +channel_id: Optional~str~
        +requested_by: Optional~str~
        +raw_payload: dict
        +received_at: datetime
    }

    class AggregatedContext {
        +incident_id: str
        +evidence: dict
        +server_health: dict~str, McpServerHealth~
        +degraded_servers: list~str~
        +skipped_servers: list~str~
        +latencies_ms: dict~str, float~
    }

    class InvestigationReport {
        +incident_id: str
        +root_cause_summary: str
        +non_technical_summary: str
        +technical_report: str
        +confidence: float
        +citations: list~Citation~
        +proposed_actions: list~ProposedAction~
        +degraded_sources: list~str~
        +skipped_optional_sources: list~str~
    }

    class Citation {
        +source: str
        +identifier: str
        +url: Optional~str~
        +verified: bool
    }

    class ProposedAction {
        +action_id: str
        +incident_id: str
        +tool_name: str
        +target_server: str
        +risk: ActionRisk
        +description: str
        +arguments: dict
        +idempotency_key: str
        +status: ApprovalStatus
    }

    class AuditEntry {
        +entry_id: str
        +incident_id: str
        +action_id: Optional~str~
        +actor: str
        +event_type: str
        +detail: dict
        +recorded_at: datetime
    }

    class TriageResult {
        +report: InvestigationReport
        +telemetry: TriageTelemetry
    }

    class TriageTelemetry {
        +incident_id: str
        +model_name: str
        +latency_ms: float
        +input_tokens: int
        +output_tokens: int
        +estimated_cost_usd: float
        +mcp_latencies_ms: dict
    }

    class AccessPolicy {
        +authorized_approvers: frozenset~str~
        +extra_read_only_tools: frozenset
        +allowed_write_tools: frozenset
        +classify_discovered_tool(tool) ActionRisk
        +classify_tool(server, tool_name) ActionRisk
        +is_authorized_approver(actor) bool
        +evaluate_action(action, actor) PolicyDecision
    }

    class PolicyDecision {
        +allowed: bool
        +requires_human_approval: bool
        +reason: str
    }

    class ApprovalStore {
        <<Protocol>>
        +initialize() None
        +enqueue_action(action) ProposedAction
        +get_action(action_id) Optional~ProposedAction~
        +transition_action(action_id, expected, new, actor) ProposedAction
        +append_audit(entry) None
        +list_audit_entries(incident_id) list~AuditEntry~
    }

    class SqliteApprovalStore {
        +db_path: Path
    }

    class ApprovalGateService {
        +propose_action(action) ProposedAction
        +approve(action_id, actor) ProposedAction
        +dismiss(action_id, actor) ProposedAction
        +handle_callback(callback) ProposedAction
    }

    class McpProvider {
        <<Protocol>>
        +server_name: McpServerName
        +list_tools() list~McpToolDescriptor~
        +fetch_context(event) dict
        +execute_tool(tool_name, arguments) dict
    }

    class OfflineFakeMcpServer {
        +server_name: McpServerName
    }

    class McpRegistry {
        +discover_readonly_tools() DiscoveredToolset
        +gather_incident_context(event) AggregatedContext
        +execute_approved_action(action) dict
    }

    InvestigationReport *-- Citation
    InvestigationReport *-- ProposedAction
    TriageResult *-- InvestigationReport
    TriageResult *-- TriageTelemetry
    ApprovalStore <|.. SqliteApprovalStore
    McpProvider <|.. OfflineFakeMcpServer
    McpRegistry o-- McpProvider
    McpRegistry --> AggregatedContext
    AccessPolicy --> PolicyDecision
    ApprovalGateService --> AccessPolicy
    ApprovalGateService --> ApprovalStore
    ApprovalGateService ..> ApprovalCallback : handles
    SqliteApprovalStore --> ProposedAction
    SqliteApprovalStore --> AuditEntry
    ChatAdapter ..> InboundMessage
    ChatAdapter ..> ApprovalCallback
    ChatAdapter ..> InvestigationReport
    IncidentEvent ..> AggregatedContext
```

### Human-in-the-Loop Action State Machine (`ApprovalStatus`)

Enforced atomically by `VALID_APPROVAL_TRANSITIONS` and SQLite CAS (`BEGIN IMMEDIATE`) in `SqliteApprovalStore`:

```mermaid
stateDiagram-v2
    [*] --> PENDING : propose_action() / enqueue_action()
    PENDING --> APPROVED : authorized approve()
    PENDING --> DISMISSED : authorized dismiss()
    APPROVED --> EXECUTED : executor succeeds (PR/MR created)
    APPROVED --> FAILED : executor raises error
    DISMISSED --> [*]
    EXECUTED --> [*]
    FAILED --> [*]
```

## Quickstart

### Prerequisites

- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/)

### Setup

```bash
cp .env.example .env
uv sync
```

### Run Database Migrations (Alembic)

```bash
uv run alembic upgrade head       # apply migrations forward
uv run alembic downgrade -1       # revert the last migration
uv run alembic downgrade base     # revert all migrations
```

### Run Quality Gates

```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```

### Start the API Server (Offline Mode)

```bash
uv run uvicorn incident_warroom.api.app:app --reload
```

Then check liveness at `GET http://127.0.0.1:8000/health` or open Swagger UI at `http://127.0.0.1:8000/docs`.

### Live Mode Testing (Telegram / Discord + Real LLM + MCP)

1. Copy `.env.example` to `.env` and set:
   - `WARROOM_MODE=live`
   - `AUTHORIZED_APPROVERS=telegram:<YOUR_TELEGRAM_USER_ID>` (or `discord:<YOUR_DISCORD_USER_ID>`)
   - `LLM_MODEL` (e.g. `anthropic:claude-sonnet-4-5`, `openai:gpt-4o`, `google:gemini-2.5-pro`, `openrouter:...`, or `deepseek:...`) and its matching API key (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, or `DEEPSEEK_API_KEY`)
   - A fine-grained `GITHUB_TOKEN` or `GITLAB_TOKEN` — this automatically uses the official hosted MCP (`https://api.githubcopilot.com/mcp/` or `https://gitlab.com/api/v4/mcp`). Override with `*_MCP_URL` for self-hosted instances (e.g. `https://gitlab.internal/api/v4/mcp`) or `*_MCP_COMMAND` for local `stdio` MCP servers.
   - Optional read-only MCPs: `SENTRY_AUTH_TOKEN` (defaults to `https://mcp.sentry.dev/mcp`), `LINEAR_API_KEY` (defaults to `https://mcp.linear.app/mcp/readonly`), plus custom `SERVER_LOGS_MCP_*` and `DATABASE_MCP_*`
   - Your **single** active chat adapter (`CHAT_ADAPTER=telegram` with `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`, `CHAT_ADAPTER=discord` with `DISCORD_BOT_TOKEN` + `DISCORD_CHANNEL_ID`, `CHAT_ADAPTER=webhook` with `WEBHOOK_ADAPTER_OUTBOUND_URL`, or `CHAT_ADAPTER=none` for API-only mode). Only one ChatOps adapter may be active at a time.
2. Start the service — FastAPI's lifespan runs Alembic migrations and starts configured chat listeners automatically:
   ```bash
   uv run uvicorn incident_warroom.api.app:app
   ```
3. Send a bug report in your configured Telegram chat or Discord channel. The bot discovers read-only MCP tools dynamically, investigates the repo/logs/DB views, replies with Non-Technical + Technical summaries, and presents `[Approve Create PR]` / `[Dismiss]` buttons gated by `AUTHORIZED_APPROVERS`.

### Local Docker Compose Demo Sandbox

To test the entire stack (fake VCS repo + fake Server Logs + PostgreSQL with real `warroom_readonly` RBAC views + a local webhook chatbot UI) without touching real repositories, follow [demo/README.md](demo/README.md):

```bash
docker compose -f demo/docker-compose.yml up --build
```
