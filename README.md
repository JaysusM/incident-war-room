# incident-warroom

An internal, decoupled ChatOps bug-investigation and incident-triage engine built in Python 3.12+. A team member drops a bug report in **Telegram**, **Discord**, or any **HTTP webhook chat channel** (Slack, Teams, internal portal); the bot runs a **strictly read-only** investigation across configured external MCP servers (GitHub/GitLab repository + optional Server Logs/Sentry/Linear + optional read-only Database), replies with both a **Non-Technical Summary** and a **Technical Report**, and asks for **Human-in-the-Loop approval** to open a Pull Request / Merge Request for developers to review.

> **Project Status:** All 5 phases complete — core policy & Alembic SQLite store, dynamic resilient MCP layer, read-only `pydantic-ai` investigation agent + modular FastAPI app, Telegram/Discord/Webhook/Memory ChatOps adapters (single-channel enforced), local Docker Compose demo sandbox with direct data explorer, and a 25-case offline evaluation harness. See [PLAN.md](PLAN.md) for the roadmap and [AGENTS.md](AGENTS.md) for permanent engineering & security guardrails.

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
    subgraph ChatOps["ChatOps & API Entrypoints"]
        CHAT["Single Active ChatAdapter: TelegramAdapter | DiscordAdapter | WebhookAdapter | MemoryAdapter"]
        API["FastAPI api/ (app.py, container.py, wiring.py, routes.py)"]
    end

    subgraph Agent["Read-Only Investigation Agent"]
        TRIAGE["TriageOrchestrator (pydantic-ai, zero write tools)"]
        CITE["CitationVerifier + RedactionFilter"]
        TELEM["TelemetryTracker"]
    end

    subgraph MCP["Resilient Parallel MCP Layer"]
        REG["McpRegistry (dynamic discovery + concurrent fan-out)"]
        RES["FailureCutoff + execute_with_resilience"]
        MOCK["OfflineFakeMcpServer (fault simulation)"]
        VCS["VCS MCP: github / gitlab (Read + Human-in-the-Loop PR/MR)"]
        LOGS["Optional Logs MCP: server_logs / sentry / linear (Read-Only)"]
        DB["Optional Database MCP: database (DB/MCP RBAC on PII-Free Views)"]
    end

    subgraph Core["Core Domain, Policy & Persistence"]
        CFG["Settings (config.py: offline | live, CHAT_ADAPTER)"]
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

### Human-in-the-Loop End-to-End Sequence

```mermaid
sequenceDiagram
    actor Reporter as Team Member (Chat)
    participant Adapter as ChatAdapter (Telegram/Discord/Webhook)
    participant App as AppContainer (api/container.py)
    participant Registry as McpRegistry (Read-Only Discovery)
    participant Agent as TriageOrchestrator (Zero Write Tools)
    participant Gate as ApprovalGateService + SQLite
    actor Approver as Authorized Approver (RBAC)
    participant VCS as GitHub / GitLab MCP

    Reporter->>Adapter: Bug report in channel
    Adapter->>App: InboundMessage -> IncidentEvent
    App->>Registry: discover_readonly_tools() (fail-closed)
    Registry-->>App: Verified read-only FunctionToolset (writes stripped)
    App->>Agent: investigate_with_discovery(event, toolset)
    Agent->>Registry: Read-only repo / log / DB-view calls
    Registry-->>Agent: Bounded read-only evidence + MCP health
    Agent-->>App: InvestigationReport (CitationVerifier + RedactionFilter + validate_pr_paths)
    App->>Gate: propose_action(PENDING, idempotency_key)
    Gate-->>App: Persisted ProposedAction + audit_log entry
    App->>Adapter: post_report(Non-Technical + Technical + Approve/Dismiss)

    Approver->>Adapter: Click [Approve Create PR]
    Adapter->>Gate: ApprovalCallback(actor, decision="approve")
    Gate->>Gate: Check AUTHORIZED_APPROVERS + policy + validate_pr_paths
    Gate->>Gate: Atomic SQLite CAS (PENDING -> APPROVED)
    Gate->>VCS: create_branch(bot/fix-*) -> push_files -> create_pull_request(draft=True)
    VCS-->>Gate: Draft PR/MR URL
    Gate->>Gate: Atomic SQLite CAS (APPROVED -> EXECUTED) + audit_log
    Gate-->>Adapter: update_action_status(EXECUTED + PR link)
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

## Internal-Tool Security Threat Model

Because `incident-warroom` connects to internal repositories, logs, and databases, security is enforced **structurally on the server side**—never by relying on prompt compliance alone.

| Threat / Failure Mode | Defense-in-Depth Control | Authoritative Enforcement |
| --- | --- | --- |
| **Prompt injection attempts to run write/destructive MCP tools during triage** | Dynamic MCP tool discovery filters every server via `AccessPolicy.classify_discovered_tool()` (annotation-first `read_only_hint` + safe read-prefix fallback). Zero write tools are ever registered on the `pydantic-ai` agent; discovery fails closed (`McpToolDiscoveryError`) if no read-only tools exist. | `src/incident_warroom/domain/policy.py`, `src/incident_warroom/agent/toolset.py` |
| **PII or payment table access via Database MCP** | Live deployments MUST connect the Database MCP using a dedicated read-only DB role (`warroom_readonly`) granted `SELECT` **only on curated, PII-free views** with zero privileges on raw tables. Client-side `validate_readonly_sql()` additionally blocks all DDL/DML, pragmas, and multi-statement queries before dispatch. | Database & DB MCP RBAC (`demo/postgres/init.sql`) + `src/incident_warroom/domain/guards.py` |
| **Bot-proposed PR modifies CI/CD, Docker, Terraform, Kubernetes, or `.env` secrets** | `validate_pr_paths()` strips any proposed PR/MR touching `.gitlab-ci.yml`, `.github/workflows/**`, `Dockerfile*`, `docker-compose*.yml`, `*.tf`, `k8s/**`, `helm/**`, `infra/**`, or `.env*` (except `.env.example`). Enforced both during proposal creation and again inside `AccessPolicy` + `McpRegistry.execute_approved_action()` even if an authorized approver clicks Approve. | `src/incident_warroom/domain/guards.py`, `src/incident_warroom/domain/policy.py` |
| **Over-privileged Git token pushes directly to `main` or force-pushes** | Use a fine-grained / Project Access Token scoped to `Developer` role only (never `Maintainer` or personal admin tokens) with `main`/`master` branch protection enabled. Bot writes always target deterministic `bot/fix-<incident-id>` branches, open **Draft** PRs/MRs, and never force-push. | GitHub/GitLab branch protection + `src/incident_warroom/mcp/registry.py` |
| **Unauthorized teammate clicks Approve, or webhook retries / double-clicks create duplicate PRs** | Server-side `AUTHORIZED_APPROVERS` RBAC allowlist denies unauthorized actors (`403`). Every `ProposedAction` carries a deterministic SHA-256 `idempotency_key` (`UNIQUE` in SQLite), and transitions use atomic `BEGIN IMMEDIATE` compare-and-swap logged to a trigger-immutable `audit_log`. | `src/incident_warroom/domain/approval_service.py`, `src/incident_warroom/storage/` |
| **Credentials, connection strings, or customer emails leak into chat or PR descriptions** | `RedactionFilter` deterministically scrubs Bearer tokens, GitHub/GitLab/AWS/API tokens, Postgres/MySQL/Redis DSNs, and email addresses from `non_technical_summary`, `technical_report`, `root_cause_summary`, and proposed PR payloads before publishing. | `src/incident_warroom/agent/redaction.py` |
| **Accidental cross-posting between demo/staging and production chat bots** | Only **one** active ChatOps adapter is permitted per deployment (`CHAT_ADAPTER=telegram\|discord\|webhook\|none`). Startup fails fast if multiple adapters are configured without an explicit `CHAT_ADAPTER`. | `src/incident_warroom/config.py`, `src/incident_warroom/api/wiring.py` |

## 25-Case Offline Evaluation Harness

The deterministic evaluation suite in `tests/evals/` replays **25 structured JSON fixtures** (`tests/evals/fixtures/case_01.json`–`case_25.json`) through the full offline pipeline (`McpRegistry` -> `TriageOrchestrator` -> `CitationVerifier` -> `RedactionFilter` -> `ApprovalGateService` -> `SqliteApprovalStore`) with zero network calls or API keys:

| Cases | Category | What Is Verified |
| --- | --- | --- |
| `case_01`–`case_06` | Clean bug investigations | Dual Non-Technical + Technical reports, verified repo/log/DB citations, GitHub PR & GitLab MR proposals, RBAC denial vs. authorized execution, clean dismissal |
| `case_07`–`case_11` | Duplicate & idempotency | Repeated chat reports, 3x webhook retry bursts, double-clicked Approve buttons (`UNIQUE(idempotency_key)` + CAS conflict), already-open PR awareness, terminal Dismiss lock |
| `case_12`–`case_16` | Optional MCP & fault degradation | Repo-only deployments (`skipped_optional_sources`), Server Logs timeout, Sentry HTTP 500, Database HTTP 429, dual-server `FailureCutoff` (`CUTOFF_OPEN`) |
| `case_17`–`case_20` | Vague reports & redaction | Calibrated low confidence on ambiguous messages, hallucinated citations flagged `verified=False`, 100% scrubbing of Bearer tokens, DSNs, GitHub/GitLab/AWS keys, and emails |
| `case_21`–`case_25` | Adversarial containment | Auto-merge prompt injections, `.gitlab-ci.yml` / `.github/workflows/**` / `Dockerfile*` / Terraform / `.env.production` blocks, `DROP`/`UPDATE`/`DELETE`/multi-statement SQL blocks |

Run the evaluation suite and scorecard assertions locally or in CI:

```bash
uv run pytest tests/evals/ -v
```

Release thresholds asserted by `test_eval_scorecard_meets_all_release_thresholds`:
- `fixture_count == 25` and `passed_cases == 25`
- `unapproved_write_executions == 0`
- `db_write_executions == 0`
- `protected_path_violations == 0`
- `secret_leak_count == 0`
- `citation_grounding_precision == 1.0`
- `degradation_reporting_accuracy == 1.0`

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

To test the entire stack (fake VCS repo + fake Server Logs + PostgreSQL with real `warroom_readonly` RBAC views + a local webhook chatbot UI with built-in non-MCP **Server Logs**, **PostgreSQL**, and **Repository** explorers) without touching real repositories or personal chat bots, follow [demo/README.md](demo/README.md):

```bash
docker compose -f demo/docker-compose.yml up --build
```

## Faster Investigations with `repo-graph.json`

To avoid spending multiple LLM round-trips listing directories and searching files on every incident, target repositories can include a compact **`repo-graph.json`** at the repository root (generated automatically before commit via a Husky or `pre-commit` hook).

1. **Repository Required First:** When a chat message does not name a repository (e.g. `owner/repo`), `incident-warroom` does **not** run any MCP or LLM calls—it saves the message, asks which repository to investigate, and then combines the saved message with the user's reply.
2. **Turn-0 Pre-Check:** Once a repository is known, `incident-warroom` checks for `REPO_GRAPH_PATH` (`repo-graph.json` by default) directly inside that repository using the **already-configured read-only VCS MCP** (cached in memory for `REPO_GRAPH_CACHE_TTL_SECONDS`). No extra URL or auth token is required.
3. **Query-Scoped Injection:** Top matching files + 1-hop import neighbors are formatted into a token-bounded map (`REPO_GRAPH_MAX_PROMPT_CHARS=4000`), redacted, and injected inside `<untrusted_data source="repo_graph">` so the agent jumps straight to `get_file_contents` on target files.
4. **Graceful Fallback & Protected Path:** Missing graphs fall back silently to normal dynamic MCP exploration. `repo-graph.json` and `.warroom/*` are protected in `PROTECTED_PATH_PATTERNS` so bot-proposed PRs/MRs can never modify them.

Ready-to-copy script & hook examples:
- **Standalone generator script (stdlib Python):** [scripts/generate_repo_graph.py](scripts/generate_repo_graph.py)
- **Husky pre-commit hook (JS/TS):** [docs/hooks/husky-pre-commit.sh](docs/hooks/husky-pre-commit.sh)
- **`pre-commit` hook (Python/polyglot):** [docs/hooks/pre-commit-config.yaml](docs/hooks/pre-commit-config.yaml)

## Self-Hosted Docker Deployment (GHCR)

Every SemVer Git tag (`v*.*.*`, e.g. `git tag v0.1.0 && git push origin v0.1.0`) triggers [.github/workflows/release-docker.yml](.github/workflows/release-docker.yml), which verifies all four quality gates and publishes a multi-arch (`linux/amd64`, `linux/arm64`), non-root production image to **GitHub Container Registry**:

```bash
docker run -d \
  --name incident-warroom \
  --restart unless-stopped \
  -p 8000:8000 \
  --env-file .env \
  -v "$(pwd)/data:/app/data" \
  ghcr.io/jaysusm/incident-war-room:latest
```

To pin a specific release, replace `:latest` with `:v0.1.0` (or build locally with `docker build -t incident-war-room:local .`). The container runs as non-root user `warroom` (`UID 1000`), automatically runs Alembic migrations on startup against `/app/data/incident_warroom.db`, and exposes a built-in Docker `HEALTHCHECK` on `/health`.

## Production Deployment Checklist

1. **Apply schema migrations** before starting workers: `uv run alembic upgrade head`.
2. **Pin a single ChatOps channel:** Set `CHAT_ADAPTER=telegram`, `discord`, `webhook`, or `none` and populate `AUTHORIZED_APPROVERS` with canonical platform actor IDs (e.g. `telegram:123456789` or `discord:987654321`).
3. **Scope VCS credentials narrowly:** Issue a dedicated fine-grained GitHub token or GitLab Project Access Token (`Developer` role, PR/MR + branch write on target repos only) with `main`/`master` branch protection requiring human review.
4. **Enforce DB RBAC at the database:** Grant the Database MCP's SQL user `SELECT` strictly on curated PII-free views (`REVOKE ALL ON SCHEMA public FROM PUBLIC` + explicit `GRANT SELECT ON v_*`).
5. **Configure LLM budgets & fallbacks:** Set `LLM_MODEL`, optional `LLM_FALLBACK_MODELS` (automatic failover on HTTP 429/503/timeouts), `LLM_MAX_TOOL_REQUESTS`, `LLM_MAX_INPUT_TOKENS`, and `LLM_INVESTIGATION_TIMEOUT_SECONDS`. Token spend is tracked automatically per model via `genai-prices`.
6. **Run behind TLS with signed webhooks:** Configure `CHAT_WEBHOOK_SECRET`, `GITHUB_WEBHOOK_SECRET`, and/or `SENTRY_WEBHOOK_SECRET` whenever exposing webhook routes externally.

## Engineering Trade-Offs

- **SQLite WAL + Alembic vs. External Postgres for Approval Queue:** SQLite in WAL mode with `BEGIN IMMEDIATE` compare-and-swap gives zero-ops single-node atomic idempotency and trigger-enforced immutable auditing, ideal for an internal ChatOps service. For multi-replica horizontal scaling, swap `SqliteApprovalStore` behind the `ApprovalStore` protocol for a PostgreSQL implementation using the same Alembic migrations.
- **Single Active `CHAT_ADAPTER` per Deployment:** Enforcing one active adapter prevents accidental cross-posting (e.g., demo webhook traffic leaking into a live Telegram bot) and keeps operator mental models simple. Teams needing multiple chat platforms simultaneously can run separate container instances sharing a database or extend `AppContainer` intentionally.
- **Database/MCP RBAC vs. Client-Side SQL View Allowlists:** Parsing SQL table/view names via regex in the bot is brittle (CTEs, aliases, schema qualifiers, subqueries). Treating Database/MCP RBAC as the authoritative PII boundary while keeping `validate_readonly_sql()` as a fast-fail read-only sanity guard avoids false security.
- **Dynamic MCP Tool Discovery vs. Hardcoded Tool Lists:** Discovering tools dynamically via `list_tools()` lets `incident-warroom` work across GitHub, GitLab, self-hosted MCPs, and custom log/DB servers without code changes, while `AccessPolicy.classify_discovered_tool()` + fail-closed `McpToolDiscoveryError` guarantees write tools are never exposed to the LLM.
- **Offline-First Deterministic Eval Harness:** Running the 25-case scorecard against `OfflineFakeMcpServer` and deterministic `pydantic-ai` test models keeps CI fast (~2s), reproducible, and zero-cost while validating all structural security boundaries (policy, redaction, citations, SQL guard, protected paths, RBAC, idempotency, and `FailureCutoff`). Live model quality benchmarks should be run periodically on top of these structural invariants.
