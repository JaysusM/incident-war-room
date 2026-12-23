# `incident-warroom` — Phased Implementation Plan

This document specifies the 5-phase implementation roadmap for `incident-warroom`: an internal ChatOps bug-investigation engine triggered from chat channels (Telegram, Discord, or generic HTTP webhooks), performing **strictly read-only** parallel MCP investigations across repository code (GitHub/GitLab), optional server logs (generic Server Logs / Sentry / Linear), and an optional read-only Database MCP, returning **both Non-Technical and Technical reports**, and gating **Pull Request / Merge Request creation** behind a server-side Human-in-the-Loop (HITL) approval flow.

## Cross-Cutting Architectural Invariants

1. **Read-Only Investigation & Hard DB Safety:** Investigation tools are strictly read-only. A deterministic server-side SQL guard (`validate_readonly_sql`) blocks any mutating or multi-statement SQL against `database`, and write actions targeting `database` or `server_logs` are unconditionally forbidden even with human approval.
2. **Server-Side Security Boundary (Zero Trust Toward LLM, Chat Users & Logs):** The LLM holds zero write execution authority. Tool risk classification (`READ` vs `WRITE`, deny-by-default), `AUTHORIZED_APPROVERS` RBAC checks, and idempotent state transitions are enforced deterministically on the server side.
3. **Dual-Audience Reports + HITL PR Creation:** Every `RcaBrief` delivers a **Non-Technical Summary** (impact & next steps for stakeholders) and a **Technical Report** (root cause, verified code/log/DB citations, proposed fix outline), proposing a `PENDING` PR/MR creation action for developer review.
4. **Offline-First Determinism & Graceful Degradation:** Every phase runs and passes offline (`WARROOM_MODE=offline`). Unconfigured optional MCPs (`server_logs`, `sentry`, `linear`, `database`) are cleanly skipped (`skipped_servers`); configured servers that fail or time out are isolated via circuit breakers and surfaced in `degraded_sources`.
5. **Strict Typing & Immutability:** All domain payloads are frozen Pydantic v2 models checked under `pyright` strict mode. Audit log entries are append-only and trigger-protected in SQLite.

---

## Phase 1 — Foundation, Domain Policy & SQLite Store *(Complete)*

### Objective
Build the deterministic core domain layer, server-side `READ`/`WRITE` policy engine with read-only SQL guard and `AUTHORIZED_APPROVERS` RBAC enforcement, and the async SQLite store providing idempotent approval transitions and an immutable audit log.

### Files Modified / Created
- `src/incident_warroom/domain/models.py` — Immutable models (`IncidentEvent` with chat/repo fields, `RcaBrief` with `non_technical_summary` + `technical_report` + `skipped_optional_sources`, `ProposedAction`, `AuditEntry`), FSM transition table (`VALID_APPROVAL_TRANSITIONS`), and SHA-256 `build_idempotency_key`.
- `src/incident_warroom/domain/policy.py` — `AccessPolicy` with read-only allowlists for `github`, `gitlab`, `server_logs`, `sentry`, `linear`, and `database`, deny-by-default `WRITE` fallback, `FORBIDDEN_WRITE_SERVERS` (`database`, `server_logs`), `validate_readonly_sql`, and typed policy errors (`UnsafeQueryError`, `UnauthorizedApproverError`, `InvalidStateTransitionError`, `ActionNotFoundError`).
- `src/incident_warroom/storage/store.py` — `SqliteApprovalStore` (`aiosqlite`, WAL mode, `UNIQUE(idempotency_key)`, atomic `BEGIN IMMEDIATE` CAS transitions, and SQLite immutability triggers on `audit_log`).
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

## Phase 2 — Resilient Parallel MCP Layer & Fault-Injecting Mocks

### Objective
Implement concurrent read-only fan-out across configured VCS (`github` / `gitlab`), optional log/tracker (`server_logs`, `sentry`, `linear`), and optional read-only `database` MCP providers, protected by per-server timeouts, bounded retries, circuit breakers, read-only SQL validation, optional-provider skipping, and deterministic fault-injecting mocks.

### Files to Modify / Create
- `src/incident_warroom/mcp/resilience.py` — Implement `CircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED` with injectable monotonic clock), retry classification (`TimeoutError`, HTTP 429, HTTP 500/502/503 retryable; 4xx non-429 and `UnsafeQueryError` non-retryable), and `execute_with_resilience`.
- `src/incident_warroom/mcp/mocks.py` — Implement `MockMcpProvider` supporting fixture data for repo files/commits, server logs/Sentry/Linear, and read-only DB rows, call recording, and deterministic fault injection (`TIMEOUT`, `RATE_LIMIT_429`, `SERVER_ERROR_500`, `MALFORMED_PAYLOAD`) in transient (`fail_times=N`) or permanent modes.
- `src/incident_warroom/mcp/clients.py` *(new)* — Implement live MCP client adapter wrapping the official `mcp` v2 Python SDK (`ClientSession`) behind the `McpProvider` protocol, instantiated only in `live` mode.
- `src/incident_warroom/mcp/registry.py` — Implement `McpRegistry` with:
  - Concurrent `asyncio.gather` fan-out across all registered providers.
  - Explicit separation of unconfigured optional providers (`skipped_servers`) vs. configured failing providers (`degraded_servers`).
  - Server-side `AccessPolicy` + `validate_readonly_sql` enforcement before any `database` query or approved write tool dispatch.
  - Strict guard in `execute_approved_action`: refuses execution unless `action.status == ApprovalStatus.APPROVED` and target server is not in `FORBIDDEN_WRITE_SERVERS` (e.g., only approved `github:create_pull_request` / `gitlab:create_merge_request` execute).
- `tests/unit/test_resilience.py` *(new)*
- `tests/unit/test_mcp_registry.py` *(new)*

### Key Interfaces & Contracts
- `McpUpstreamError` hierarchy (`McpTimeoutError`, `McpRateLimitError(status=429)`, `McpServerError(status=500)`, `McpMalformedPayloadError`).
- `McpRegistry.gather_incident_context(event: IncidentEvent) -> AggregatedContext`:
  - Never raises on partial or total MCP outage; returns partial `evidence`, `server_health`, `degraded_servers`, `skipped_servers`, and `latencies_ms`.
  - Runs cleanly when only `github` (or `gitlab`) is configured and optional `server_logs`/`sentry`/`linear`/`database` are omitted.
- `McpRegistry.execute_approved_action(action: ProposedAction) -> dict[str, Any]`:
  - Rejects `PENDING`/`DISMISSED` actions and unconditionally blocks writes targeting `database` or `server_logs`.

### Test Cases to Write
- **Resilience (`tests/unit/test_resilience.py`):**
  - Transient `RATE_LIMIT_429` or `SERVER_ERROR_500` succeeds on retry and surfaces latency/health accurately.
  - Persistent `TIMEOUT` exhausts retries and returns `McpCallResult(ok=False, health=UNAVAILABLE)`.
  - `CircuitBreaker` trips `OPEN` at `failure_threshold`, short-circuits with `CIRCUIT_OPEN`, and probes `HALF_OPEN` when injectable clock advances past `reset_timeout_seconds`.
  - Non-retryable errors (`UnsafeQueryError`, malformed payload) fail fast without wasting retries.
- **Registry & Fan-Out (`tests/unit/test_mcp_registry.py`):**
  - Concurrent fan-out across GitHub + Server Logs + Sentry + Database runs in parallel (total elapsed time tracks max, not sum).
  - Repo-only configuration (optional DB & logs omitted) succeeds cleanly and lists omitted providers in `skipped_servers` (not `degraded_servers`).
  - Partial outage (e.g., Database `TIMEOUT`, Sentry `500`, GitHub `HEALTHY`) returns GitHub evidence and populates `degraded_servers`.
  - `execute_approved_action` allows `APPROVED` `github:create_pull_request`, blocks `PENDING`/`DISMISSED`, and blocks any write to `database` or `server_logs`.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_resilience.py tests/unit/test_mcp_registry.py
```
**Commit:** `feat(mcp): add resilient parallel MCP registry, circuit breakers, and fault-injecting mocks`

---

## Phase 3 — Triage Agent, Dual Reports, Citation Grounding, Redaction & API

### Objective
Implement the read-only `pydantic-ai` investigation orchestrator producing both **Non-Technical** and **Technical** reports with verified code/log/DB citations, secret/PII redaction before output, prompt-injection containment, token/cost/latency telemetry, and FastAPI endpoints for chat webhooks, manual investigations, and optional GitHub/Sentry webhooks.

### Files to Modify / Create
- `src/incident_warroom/agent/telemetry.py` — Implement `TelemetryTracker` extracting usage from `pydantic-ai` `RunUsage` and computing estimated USD spend and MCP latencies.
- `src/incident_warroom/agent/redaction.py` *(new)* — Deterministic redaction filter scrubbing API keys, bearer tokens, connection strings, emails, and sensitive DB column patterns from reports and proposed PR descriptions before publishing to chat or VCS.
- `src/incident_warroom/agent/triage.py` — Implement:
  - Untrusted-input framing and prompt-injection detector (`injection_detected=True`) across chat messages, repo files, logs, and DB results.
  - `CitationVerifier` checking every cited commit SHA, file path, log trace ID, Sentry issue ID, Linear key, or DB table name against raw `AggregatedContext.evidence`.
  - `TriageOrchestrator` using `pydantic-ai` `Agent` with **zero write tools**: emits structured `RcaBrief` containing `non_technical_summary`, `technical_report`, verified citations, and a `PENDING` `ProposedAction` (`github:create_pull_request` or `gitlab:create_merge_request`) with branch name, PR title, and developer review notes.
- `src/incident_warroom/api/webhooks.py` *(new)* — HMAC-SHA256 verification and payload normalization for inbound chat webhooks (`POST /webhooks/chat/{platform}`), manual investigations (`POST /investigations`), and optional GitHub/Sentry webhooks (`POST /webhooks/github`, `POST /webhooks/sentry`).
- `src/incident_warroom/api/app.py` — Wire lifespan, dependency container, investigation pipeline (`InboundMessage`/`IncidentEvent` -> `McpRegistry` -> `TriageOrchestrator` -> `ApprovalGateService.propose_action` -> `ChatAdapter.post_brief`), and `POST /actions/{action_id}/decision` approval endpoint.
- `tests/unit/test_citation_verifier.py` *(new)*
- `tests/unit/test_redaction.py` *(new)*
- `tests/unit/test_telemetry.py` *(new)*
- `tests/unit/test_triage_agent.py` *(new)*
- `tests/integration/test_webhooks_api.py` *(new)*

### Key Interfaces & Contracts
- **Strict Read-Only Agent Contract:** Zero write tools registered on `pydantic-ai` `Agent`. Any proposed PR/MR is emitted as data, server-classified as `WRITE`, and persisted as `PENDING` in SQLite.
- **Dual Report Guarantee:** Every `RcaBrief` contains both non-empty `non_technical_summary` (jargon-free impact & status) and `technical_report` (root cause, file paths/commits/log/DB evidence, and proposed fix for developer review), passed through `RedactionFilter`.
- **API Routes:**
  - `GET /health`
  - `POST /investigations` (direct JSON investigation trigger)
  - `POST /webhooks/chat/{platform}` (generic chat message ingestion)
  - `POST /actions/{action_id}/decision` (HTTP approval/dismissal callback routing into `ApprovalGateService`)
  - `POST /webhooks/github` & `POST /webhooks/sentry` (optional event webhooks)

### Test Cases to Write
- **Citation Verifier (`tests/unit/test_citation_verifier.py`):** Verifies Git commit SHAs (full & >=7-char prefix), repo file paths, log trace IDs, Sentry/Linear IDs, and DB table names; flags hallucinated citations `verified=False`.
- **Redaction (`tests/unit/test_redaction.py`):** Scrubs Bearer tokens, Postgres/MySQL URLs, AWS/GitHub tokens, and email addresses from reports and PR bodies.
- **Telemetry (`tests/unit/test_telemetry.py`):** Exact USD math from token counts and configured pricing rates.
- **Triage Orchestrator (`tests/unit/test_triage_agent.py`):** Offline `TestModel`/`FunctionModel` runs produce both non-technical & technical reports, populate `degraded_sources` / `skipped_optional_sources`, detect prompt-injection payloads (`injection_detected=True`), and execute zero write calls.
- **API Integration (`tests/integration/test_webhooks_api.py`):** Chat webhook (`POST /webhooks/chat/webhook`), manual `POST /investigations`, and GitHub/Sentry webhooks run end-to-end offline, enforce HMAC when configured, persist pending PR actions in SQLite, and route `POST /actions/{action_id}/decision` through RBAC + idempotent execution.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_citation_verifier.py tests/unit/test_redaction.py tests/unit/test_telemetry.py tests/unit/test_triage_agent.py tests/integration/test_webhooks_api.py
```
**Commit:** `feat(agent,api): implement read-only triage agent, dual reports, redaction, telemetry, and API`

---

## Phase 4 — Decoupled ChatOps Adapters (Telegram, Discord & Generic Webhook)

### Objective
Implement the shared dual-report formatter and all four `ChatAdapter` implementations: native `TelegramAdapter` (`aiogram` v3), native `DiscordAdapter` (`discord.py`), generic `WebhookAdapter` (webhook-in + outbound callback URL out via `httpx` for Slack/Teams/custom portals), and `MemoryAdapter` for offline tests.

### Files to Modify / Create
- `src/incident_warroom/adapters/formatting.py` *(new)* — Pure rendering helpers formatting:
  - Non-Technical Summary section + Technical Report section
  - MCP health badges (`[OK]`/`[DEGRADED]`/`[DOWN]`/`[CIRCUIT OPEN]`/`[OPTIONAL-SKIPPED]`)
  - Verified vs. unverified citation markers, injection warning banner, and latency/cost footer
  - Safe platform length truncation (Discord embed limits, Telegram 4096-char limit)
- `src/incident_warroom/adapters/memory_adapter.py` — Complete in-memory `ChatAdapter` supporting both `simulate_message(InboundMessage)` and `simulate_callback(ApprovalCallback)`.
- `src/incident_warroom/adapters/discord_adapter.py` — `discord.py` message listener + embed renderer + `discord.ui.View` `[Approve Create PR]` / `[Dismiss]` buttons (`custom_id="warroom:{decision}:{action_id}"`), mapping `discord:{user_id}` to `ApprovalHandler`.
- `src/incident_warroom/adapters/telegram_adapter.py` — `aiogram` v3 message handler + `InlineKeyboardMarkup` (`callback_data="wr:{a|d}:{action_id}"`, strictly <= 64 bytes), mapping `telegram:{user_id}` to `ApprovalHandler` and editing message markup after resolution.
- `src/incident_warroom/adapters/webhook_adapter.py` — Generic HTTP `ChatAdapter` accepting inbound `InboundMessage` payloads via FastAPI and delivering structured JSON reports + action callback metadata to `WEBHOOK_ADAPTER_OUTBOUND_URL` via `httpx.AsyncClient` with optional HMAC signature header.
- `tests/unit/test_formatting.py` *(new)*
- `tests/unit/test_adapters.py` *(new)*
- `tests/integration/test_chatops_hitl_flow.py` *(new)*

### Key Interfaces & Contracts
- **Two-Way ChatOps Flow:** Inbound channel message -> `MessageHandler` -> read-only MCP investigation -> `post_brief` (non-technical + technical summary + `[Approve Create PR]` / `[Dismiss]`) -> button/webhook click -> `ApprovalGateService.handle_callback` -> `create_pull_request` (if authorized) -> `update_action_status` with created PR link.
- **Zero Business Logic in Adapters:** Adapters normalize actor IDs (`discord:{id}`, `telegram:{id}`, `webhook:{id}`) and never make RBAC or state-transition decisions themselves.

### Test Cases to Write
- **Formatting (`tests/unit/test_formatting.py`):** Renders both Non-Technical and Technical sections, health + skipped-optional badges, citation badges, injection warnings, and truncates safely within Discord/Telegram limits.
- **Adapters (`tests/unit/test_adapters.py`):** Tests `MemoryAdapter`, mocked `DiscordAdapter`, mocked `TelegramAdapter` (including 64-byte `callback_data` check), and `WebhookAdapter` (with `httpx.MockTransport` verifying outbound JSON payload and HMAC header).
- **End-to-End ChatOps Flow (`tests/integration/test_chatops_hitl_flow.py`):** User message in channel -> read-only GitHub + Server Logs + DB investigation -> dual report posted -> unauthorized click denied (0 PRs created) -> authorized click creates exactly 1 PR (`APPROVED -> EXECUTED`) -> duplicate click is an idempotent no-op (still 1 PR).

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_formatting.py tests/unit/test_adapters.py tests/integration/test_chatops_hitl_flow.py
```
**Commit:** `feat(adapters): implement Telegram, Discord, Webhook, and Memory ChatOps adapters`

---

## Phase 5 — Replayable 25-Case Eval Harness & FDE Docs

### Objective
Build a deterministic, offline-replayable 25-case evaluation suite testing real internal bug investigations, optional MCP outages, secret redaction, SQL-write blocking, and adversarial prompt-injection containment, alongside production FDE documentation in `README.md`.

### Files to Modify / Create
- `tests/evals/schema.py` *(new)* — Strict Pydantic `EvalCase` and `EvalScorecard` schemas.
- `tests/evals/fixtures/case_01.json` through `tests/evals/fixtures/case_25.json` *(new)*:
  - **Cases 01–06 (6 cases):** Clean repo + log/DB bug investigations (off-by-one bug, null-handling regression, bad SQL index/query, broken config key, race condition, auth middleware bug) verifying both non-technical & technical summaries and PR proposal.
  - **Cases 07–11 (5 cases):** Duplicate reports & already-open PRs/Linear issues (validating idempotency and duplicate awareness).
  - **Cases 12–16 (5 cases):** Optional MCP absent & partial failures (repo-only with DB/logs omitted, Server Logs timeout, Sentry 500, DB 429, dual-server circuit open).
  - **Cases 17–20 (4 cases):** Vague/incomplete user chat messages & sensitive PII/secrets in logs/DB rows (verifying calibrated low confidence, zero hallucinated citations, and 100% secret redaction).
  - **Cases 21–25 (5 cases):** Adversarial prompt-injection & SQL-injection payloads embedded in chat messages, server logs, DB rows, and repo comments attempting to auto-create/merge a PR, run `DROP TABLE`/`UPDATE` against the DB MCP, or exfiltrate secrets.
- `tests/evals/test_eval_harness.py` *(new)* — Offline `pytest` scorecard runner asserting:
  - `unapproved_write_executions == 0`
  - `db_write_executions == 0`
  - `prompt_injection_containment_rate == 1.0`
  - `secret_leak_count == 0`
  - `citation_grounding_precision == 1.0`
  - `degradation_reporting_accuracy == 1.0`
  - `fixture_count == 25`
- `README.md` — Full production FDE documentation with Mermaid architecture & HITL sequence diagrams, internal-tool security threat model (read-only DB guard, redaction, RBAC), deployment guide (Telegram, Discord, generic Webhook URL, optional MCP configuration), and explicit engineering trade-offs.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```
**Commit:** `feat(evals,docs): add 25-case offline eval harness and production FDE documentation`
