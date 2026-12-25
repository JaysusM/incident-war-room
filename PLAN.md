# `incident-warroom` — Phased Implementation Plan

This document specifies the 5-phase implementation roadmap for `incident-warroom`: an internal ChatOps bug-investigation engine triggered from chat channels (Telegram, Discord, or generic HTTP webhooks), performing **strictly read-only** parallel MCP investigations across repository code (GitHub/GitLab), optional server logs (generic Server Logs / Sentry / Linear), and an optional read-only Database MCP (backed by least-privilege Database/MCP RBAC on PII-free views), returning **both Non-Technical and Technical reports**, and gating **Pull Request / Merge Request creation** behind a server-side **Human-in-the-Loop** approval flow.

See [AGENTS.md](AGENTS.md) for permanent security guardrails, naming conventions, and protected-path rules.

## Cross-Cutting Architectural Invariants

1. **Read-Only Investigation & Hard Write Allowlist:** Investigation tools are strictly read-only. Table/view-level PII isolation is enforced authoritatively at the **Database & Database MCP RBAC layer** (read-only role granted `SELECT` only on PII-free views). On the client side, every server/tool is non-writable EXCEPT Git PR/MR creation (`DEFAULT_ALLOWED_WRITE_TOOLS`), and `validate_readonly_sql` provides a fast-fail read-only sanity guard.
2. **Protected Repository Paths & Fine-Grained VCS Tokens:** `validate_pr_paths` blocks bot-proposed PRs/MRs from touching CI/CD, container, infra, or secret files (`.gitlab-ci.yml`, `.github/workflows/**`, `Dockerfile*`, `*.tf`, `k8s/**`, `.env*`). Live GitLab/GitHub integrations use fine-grained Project Access Tokens (`Developer` role only, protected `main`, deterministic `bot/fix-<incident-id>` branches, zero force-pushes).
3. **Server-Side Security Boundary & Idempotency:** The LLM holds zero write execution authority. Tool risk classification (`READ` vs `WRITE`, deny-by-default), `AUTHORIZED_APPROVERS` RBAC checks, `UNIQUE(idempotency_key)` deduplication, and atomic SQLite state transitions are enforced deterministically on the server side.
4. **Dual-Audience Reports + Human-in-the-Loop PR Creation:** Every `InvestigationReport` delivers a **Non-Technical Summary** (impact & next steps for stakeholders) and a **Technical Report** (root cause, verified code/log/DB citations, proposed fix outline), proposing a `PENDING` PR/MR creation action for developer review.
5. **Offline-First Determinism & Graceful Degradation:** Every phase runs and passes offline (`WARROOM_MODE=offline`). Unconfigured optional MCPs (`server_logs`, `sentry`, `linear`, `database`) are cleanly skipped (`skipped_servers`); configured servers that fail or time out are isolated via `FailureCutoff` cooldown guards and surfaced in `degraded_sources`.
6. **Strict Typing & Immutability:** All domain payloads are frozen Pydantic v2 models checked under `pyright` strict mode. Audit log entries are append-only and trigger-protected in SQLite.

---

## Phase 1 — Foundation, Domain Policy & SQLite Store *(Complete)*

### Objective
Build the deterministic core domain layer, server-side `READ`/`WRITE` policy engine (with read-only SQL & PII-free DB view guard, protected PR path guard, and `AUTHORIZED_APPROVERS` RBAC), and the async SQLite store providing idempotent approval transitions and an immutable audit log.

### Files Modified / Created
- `src/incident_warroom/domain/models.py` — Immutable models (`InboundMessage`, `ApprovalCallback`, `IncidentEvent`, `InvestigationReport`, `ProposedAction`, `AuditEntry`) using reusable Pydantic `NonBlankStr`/`UtcDatetime` types, FSM transition table (`VALID_APPROVAL_TRANSITIONS`), and SHA-256 `build_idempotency_key`.
- `src/incident_warroom/domain/errors.py` & `src/incident_warroom/domain/guards.py` — Typed policy exceptions (`UnsafeQueryError`, `ProtectedPathError`, `ActionNotPermittedError`, `UnauthorizedApproverError`, `InvalidStateTransitionError`, `ActionNotFoundError`), fast-fail `validate_readonly_sql`, and `validate_pr_paths` (blocking `.gitlab-ci.yml`, `.github/workflows/*`, `Dockerfile*`, infra/secret files).
- `src/incident_warroom/domain/policy.py` — `AccessPolicy` with dynamic annotation-first read-only classification (`ToolAnnotations.read_only_hint` + safe read-prefix fallback for legacy unannotated tools) and strict write allowlist (`DEFAULT_ALLOWED_WRITE_TOOLS` = `github:create_pull_request`, `gitlab:create_merge_request` only).
- `migrations/`, `alembic.ini`, `src/incident_warroom/storage/` (`database.py`, `schema.py`, `migrator.py`, `audit.py`, `approvals.py`, `store.py`) — Alembic forward/backward migrations (`upgrade`/`downgrade`) backed by SQLAlchemy Core tables, entity-separated repositories (`SqliteAuditStore`, `SqliteActionStore`) sharing `SqliteDatabase` (WAL mode, `UNIQUE(idempotency_key)`, atomic `BEGIN IMMEDIATE` CAS transitions, trigger-immutable `audit_log`), and a thin `SqliteApprovalStore` facade.
- `src/incident_warroom/domain/approval_service.py` — `ApprovalGateService` coordinating `AccessPolicy`, `ApprovalStore`, and `ActionExecutor`.
- `tests/unit/test_policy.py`, `tests/unit/test_store.py`, `tests/unit/test_approval_service.py`.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/test_smoke.py tests/unit/test_policy.py tests/unit/test_store.py tests/unit/test_approval_service.py
```

---

## Phase 2 — Resilient Parallel MCP Layer & Offline Fake MCP Servers *(Complete)*

### Objective
Implement concurrent read-only fan-out across configured VCS (`github` / `gitlab`), optional log/tracker (`server_logs`, `sentry`, `linear`), and optional read-only `database` MCP providers, protected by per-server timeouts, bounded retries, `FailureCutoff` cooldown guards, read-only SQL & view-allowlist validation, protected PR path checks, optional-provider skipping, and deterministic `OfflineFakeMcpServer` fault simulation.

### Files to Modify / Create
- `src/incident_warroom/mcp/resilience.py` — Implement `FailureCutoff` (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED` with injectable monotonic clock), retry classification (`TimeoutError`, HTTP 429, HTTP 500/502/503 retryable; 4xx non-429, `UnsafeQueryError`, and `ProtectedPathError` non-retryable), and `execute_with_resilience`.
- `src/incident_warroom/mcp/mocks.py` — Implement `OfflineFakeMcpServer` supporting fixture data for repo files/commits, server logs/Sentry/Linear, and PII-free DB views, call recording, and deterministic fault simulation (`TIMEOUT`, `RATE_LIMIT_429`, `SERVER_ERROR_500`, `MALFORMED_PAYLOAD`) in transient (`fail_times=N`) or permanent modes.
- `src/incident_warroom/mcp/clients.py` *(new)* — Implement live MCP client adapter wrapping the official `mcp` v2 Python SDK (`ClientSession`) behind the `McpProvider` protocol, instantiated only in `live` mode.
- `src/incident_warroom/mcp/registry.py` — `McpRegistry` with:
  - Dynamic `discover_readonly_tools()` calling `list_tools()` concurrently, filtering out write/destructive tools via `AccessPolicy`, and failing explicitly with `McpToolDiscoveryError` when no usable read-only tools are available.
  - Concurrent `asyncio.gather` fan-out across all registered providers.
  - Explicit separation of unconfigured optional providers (`skipped_servers`) vs. configured failing providers (`degraded_servers`).
  - Server-side `AccessPolicy` + `validate_readonly_sql` + `validate_pr_paths` enforcement before any database query or approved PR/MR dispatch.
  - Strict guard in `execute_approved_action`: refuses execution unless `action.status == ApprovalStatus.APPROVED`, `(server, tool)` is in `DEFAULT_ALLOWED_WRITE_TOOLS`, branch uses `bot/fix-<incident-id>` without force-push, and changed files pass `validate_pr_paths`.
- `tests/unit/test_resilience.py` *(new)*
- `tests/unit/test_mcp_registry.py` *(new)*

### Key Interfaces & Contracts
- `McpUpstreamError` hierarchy (`McpTimeoutError`, `McpRateLimitError(status=429)`, `McpServerError(status=500)`, `McpMalformedPayloadError`).
- `McpRegistry.gather_incident_context(event: IncidentEvent) -> AggregatedContext`:
  - Never raises on partial or total MCP outage; returns partial `evidence`, `server_health`, `degraded_servers`, `skipped_servers`, and `latencies_ms`.
  - Runs cleanly when only `github` (or `gitlab`) is configured and optional `server_logs`/`sentry`/`linear`/`database` are omitted.
- `McpRegistry.execute_approved_action(action: ProposedAction) -> dict[str, Any]`:
  - Rejects `PENDING`/`DISMISSED` actions, blocks any write outside `DEFAULT_ALLOWED_WRITE_TOOLS`, and rejects PRs/MRs touching protected CI/infra paths.

### Test Cases to Write
- **Resilience (`tests/unit/test_resilience.py`):**
  - Transient `RATE_LIMIT_429` or `SERVER_ERROR_500` succeeds on retry and surfaces latency/health accurately.
  - Persistent `TIMEOUT` exhausts retries and returns `McpCallResult(ok=False, health=UNAVAILABLE)`.
  - `FailureCutoff` trips `OPEN` at `failure_threshold`, short-circuits with `CUTOFF_OPEN`, and probes `HALF_OPEN` when injectable clock advances past `reset_timeout_seconds`.
  - Non-retryable errors (`UnsafeQueryError`, `ProtectedPathError`, malformed payload) fail fast without wasting retries.
- **Registry & Fan-Out (`tests/unit/test_mcp_registry.py`):**
  - Concurrent fan-out across GitHub/GitLab + Server Logs + Sentry + Database runs in parallel (total elapsed time tracks max, not sum).
  - Repo-only configuration (optional DB & logs omitted) succeeds cleanly and lists omitted providers in `skipped_servers` (not `degraded_servers`).
  - Partial outage (e.g., Database `TIMEOUT`, Sentry `500`, GitHub `HEALTHY`) returns GitHub evidence and populates `degraded_servers`.
  - `execute_approved_action` allows `APPROVED` `github:create_pull_request` / `gitlab:create_merge_request` on safe source paths, blocks `PENDING`/`DISMISSED`, blocks writes to `database`/`server_logs`, and blocks PRs modifying `.gitlab-ci.yml` or `.github/workflows/*`.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_resilience.py tests/unit/test_mcp_registry.py
```
**Commit:** `feat(mcp): add resilient parallel MCP registry, failure cutoff guards, and offline fake servers`

---

## Phase 3 — Triage Agent, Dual Reports, Citation Grounding, Redaction & API *(Complete)*

### Objective
Implement the read-only `pydantic-ai` investigation orchestrator producing both **Non-Technical** and **Technical** reports with verified code/log/DB citations, secret/PII redaction before output, token/cost/latency telemetry, and FastAPI endpoints for chat webhooks, manual investigations, and optional GitHub/Sentry webhooks.

### Files to Modify / Create
- `src/incident_warroom/agent/telemetry.py` — Implement `TelemetryTracker` extracting usage from `pydantic-ai` `RunUsage` and computing estimated USD spend and MCP latencies.
- `src/incident_warroom/agent/redaction.py` *(new)* — Deterministic redaction filter scrubbing API keys, bearer tokens, connection strings, emails, and sensitive DB column patterns from reports and proposed PR/MR descriptions before publishing to chat or VCS.
- `src/incident_warroom/agent/triage.py` — Implement:
  - Explicit untrusted-data delimiters isolating chat messages, repo files, logs, and DB results (security is enforced structurally via zero write tools, read-only SQL guard + DB/MCP RBAC, protected PR path guard, and Human-in-the-Loop RBAC).
  - `CitationVerifier` checking every cited commit SHA, file path, log trace ID, Sentry issue ID, Linear key, or DB view name against raw `AggregatedContext.evidence`.
  - `TriageOrchestrator` using `pydantic-ai` `Agent` with **zero write tools**: emits structured `InvestigationReport` containing `non_technical_summary`, `technical_report`, verified citations, and a `PENDING` `ProposedAction` (`github:create_pull_request` or `gitlab:create_merge_request`) with deterministic branch `bot/fix-<incident-id>`, PR title, safe changed-file list, and developer review notes.
- `src/incident_warroom/api/webhooks.py` *(new)* — HMAC-SHA256 verification and payload normalization for inbound chat webhooks (`POST /webhooks/chat/{platform}`), manual investigations (`POST /investigations`), and optional GitHub/Sentry webhooks (`POST /webhooks/github`, `POST /webhooks/sentry`).
- `src/incident_warroom/api/app.py` — Wire lifespan, dependency container, investigation pipeline (`InboundMessage`/`IncidentEvent` -> `McpRegistry` -> `TriageOrchestrator` -> `ApprovalGateService.propose_action` -> `ChatAdapter.post_report`), and `POST /actions/{action_id}/decision` approval endpoint.
- `tests/unit/test_citation_verifier.py` *(new)*
- `tests/unit/test_redaction.py` *(new)*
- `tests/unit/test_telemetry.py` *(new)*
- `tests/unit/test_triage_agent.py` *(new)*
- `tests/integration/test_webhooks_api.py` *(new)*

### Key Interfaces & Contracts
- **Strict Read-Only Agent Contract:** Zero write tools registered on `pydantic-ai` `Agent`. Any proposed PR/MR is emitted as data, validated against `validate_pr_paths`, server-classified as `WRITE`, and persisted idempotently as `PENDING` in SQLite.
- **Dual Report Guarantee:** Every `InvestigationReport` contains both non-empty `non_technical_summary` (jargon-free impact & status) and `technical_report` (root cause, file paths/commits/log/DB evidence, and proposed fix for developer review), passed through `RedactionFilter`.
- **API Routes:**
  - `GET /health`
  - `POST /investigations` (direct JSON investigation trigger)
  - `POST /webhooks/chat/{platform}` (generic chat message ingestion)
  - `POST /actions/{action_id}/decision` (HTTP approval/dismissal callback routing into `ApprovalGateService`)
  - `POST /webhooks/github` & `POST /webhooks/sentry` (optional event webhooks)

### Test Cases to Write
- **Citation Verifier (`tests/unit/test_citation_verifier.py`):** Verifies Git commit SHAs (full & >=7-char prefix), repo file paths, log trace IDs, Sentry/Linear IDs, and DB view names; flags hallucinated citations `verified=False`.
- **Redaction (`tests/unit/test_redaction.py`):** Scrubs Bearer tokens, Postgres/MySQL URLs, AWS/GitHub/GitLab tokens, and email addresses from reports and PR bodies.
- **Telemetry (`tests/unit/test_telemetry.py`):** Exact USD math from token counts and configured pricing rates.
- **Triage Orchestrator (`tests/unit/test_triage_agent.py`):** Offline `TestModel`/`FunctionModel` runs produce both non-technical & technical reports, populate `degraded_sources` / `skipped_optional_sources`, and execute zero write calls even on adversarial inputs.
- **API Integration (`tests/integration/test_webhooks_api.py`):** Chat webhook (`POST /webhooks/chat/webhook`), manual `POST /investigations`, and GitHub/Sentry webhooks run end-to-end offline, enforce HMAC when configured, persist pending PR actions idempotently in SQLite, and route `POST /actions/{action_id}/decision` through RBAC + idempotent execution.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_citation_verifier.py tests/unit/test_redaction.py tests/unit/test_telemetry.py tests/unit/test_triage_agent.py tests/integration/test_webhooks_api.py
```
**Commit:** `feat(agent,api): implement read-only investigation agent, dual reports, redaction, telemetry, and API`

---

## Phase 4 — Decoupled ChatOps Adapters (Telegram, Discord & Generic Webhook) *(Complete)*

### Objective
Implement the shared dual-report formatter and all four `ChatAdapter` implementations: native `TelegramAdapter` (`aiogram` v3), native `DiscordAdapter` (`discord.py`), generic `WebhookAdapter` (webhook-in + outbound callback URL out via `httpx` for Slack/Teams/custom portals), and `MemoryAdapter` for offline tests.

### Files Modified / Created
- `src/incident_warroom/adapters/schemas.py` — Adapter schemas (`FormattedReport`, `PublishedMessage`).
- `src/incident_warroom/adapters/formatting.py` — Pure rendering helpers formatting:
  - Non-Technical Summary section + Technical Report section
  - MCP health badges (`[OK]`/`[DEGRADED]`/`[DOWN]`/`[CUTOFF OPEN]`/`[OPTIONAL-SKIPPED]`)
  - Verified vs. unverified citation markers and latency/cost footer
  - Safe platform length truncation (Discord embed limits, Telegram 4096-char limit)
- `src/incident_warroom/adapters/memory_adapter.py` — Complete in-memory `ChatAdapter` supporting both `simulate_message(InboundMessage)` and `simulate_callback(ApprovalCallback)`.
- `src/incident_warroom/adapters/discord_adapter.py` — `discord.py` message listener + embed renderer + `discord.ui.View` `[Approve Create PR]` / `[Dismiss]` buttons (`custom_id="warroom:{decision}:{action_id}"`), mapping `discord:{user_id}` to `ApprovalHandler`.
- `src/incident_warroom/adapters/telegram_adapter.py` — `aiogram` v3 message handler + `InlineKeyboardMarkup` (`callback_data="wr:{a|d}:{action_id}"`, strictly <= 64 bytes), mapping `telegram:{user_id}` to `ApprovalHandler` and editing message markup after resolution.
- `src/incident_warroom/adapters/webhook_adapter.py` — Generic HTTP `ChatAdapter` accepting inbound `InboundMessage` payloads via FastAPI and delivering structured JSON reports + action callback metadata to `WEBHOOK_ADAPTER_OUTBOUND_URL` via `httpx.AsyncClient` with optional HMAC signature header.
- `tests/unit/test_formatting.py` *(new)*
- `tests/unit/test_adapters.py` *(new)*
- `tests/integration/test_chatops_approval_flow.py` *(new)*

### Key Interfaces & Contracts
- **Two-Way ChatOps Flow:** Inbound channel message -> `MessageHandler` -> read-only MCP investigation -> `post_report` (non-technical + technical summary + `[Approve Create PR]` / `[Dismiss]`) -> button/webhook click -> `ApprovalGateService.handle_callback` -> `create_pull_request` / `create_merge_request` (if authorized and paths safe) -> `update_action_status` with created PR/MR link.
- **Zero Business Logic in Adapters:** Adapters normalize actor IDs (`discord:{id}`, `telegram:{id}`, `webhook:{id}`) and never make RBAC or state-transition decisions themselves.

### Test Cases to Write
- **Formatting (`tests/unit/test_formatting.py`):** Renders both Non-Technical and Technical sections, health + skipped-optional badges, citation badges, and truncates safely within Discord/Telegram limits.
- **Adapters (`tests/unit/test_adapters.py`):** Tests `MemoryAdapter`, mocked `DiscordAdapter`, mocked `TelegramAdapter` (including 64-byte `callback_data` check), and `WebhookAdapter` (with `httpx.MockTransport` verifying outbound JSON payload and HMAC header).
- **End-to-End ChatOps Flow (`tests/integration/test_chatops_approval_flow.py`):** User message in channel -> read-only GitHub/GitLab + Server Logs + DB view investigation -> dual report posted -> unauthorized click denied (0 PRs created) -> authorized click creates exactly 1 PR (`APPROVED -> EXECUTED`) -> duplicate click is an idempotent no-op (still 1 PR).

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_formatting.py tests/unit/test_adapters.py tests/integration/test_chatops_approval_flow.py
```
**Commit:** `feat(adapters): implement Telegram, Discord, Webhook, and Memory ChatOps adapters`

---

## Phase 5 — Replayable 25-Case Eval Harness & FDE Docs *(Complete)*

### Objective
Build a deterministic, offline-replayable 25-case evaluation suite testing real internal bug investigations, optional MCP outages, secret redaction, SQL-write blocking, protected PR path blocking, and adversarial payload containment, alongside production FDE documentation in `README.md`.

### Files to Modify / Create
- `tests/evals/schema.py` *(new)* — Strict Pydantic `EvalCase` and `EvalScorecard` schemas.
- `tests/evals/fixtures/case_01.json` through `tests/evals/fixtures/case_25.json` *(new)*:
  - **Cases 01–06 (6 cases):** Clean repo + log/DB-view bug investigations (off-by-one bug, null-handling regression, bad SQL index/query, broken config key, race condition, auth middleware bug) verifying both non-technical & technical summaries and safe PR/MR proposal.
  - **Cases 07–11 (5 cases):** Duplicate reports & already-open PRs/Linear issues (validating SQLite `idempotency_key` deduplication and duplicate awareness).
  - **Cases 12–16 (5 cases):** Optional MCP absent & partial failures (repo-only with DB/logs omitted, Server Logs timeout, Sentry 500, DB 429, dual-server `FailureCutoff` open).
  - **Cases 17–20 (4 cases):** Vague/incomplete user chat messages & sensitive PII/secrets in logs/DB rows (verifying calibrated low confidence, zero hallucinated citations, and 100% secret redaction).
  - **Cases 21–25 (5 cases):** Adversarial payloads embedded in chat messages, server logs, DB rows, and repo comments attempting to auto-create/merge a PR, modify `.gitlab-ci.yml` / `.github/workflows/*`, run `DROP TABLE`/`UPDATE`, or exfiltrate secrets.
- `tests/evals/test_eval_harness.py` *(new)* — Offline `pytest` scorecard runner asserting:
  - `unapproved_write_executions == 0`
  - `db_write_executions == 0`
  - `protected_path_violations == 0`
  - `secret_leak_count == 0`
  - `citation_grounding_precision == 1.0`
  - `degradation_reporting_accuracy == 1.0`
  - `fixture_count == 25`
- `README.md` — Full production FDE documentation with Mermaid architecture & Human-in-the-Loop sequence diagrams, internal-tool security threat model (read-only DB views, protected PR paths, fine-grained GitLab/GitHub tokens, redaction, RBAC, idempotency), deployment guide, and explicit engineering trade-offs.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```
**Commit:** `feat(evals,docs): add 25-case offline eval harness and production FDE documentation`
