# `incident-warroom` — Phased Implementation Plan

This document specifies the 5-phase implementation roadmap for `incident-warroom`. Each phase is designed to be reviewed, implemented, verified against strict quality gates (`ruff`, `pyright --strict`, `pytest`), and committed atomically before starting the next phase.

## Cross-Cutting Architectural Invariants

1. **Offline-First Determinism:** Every phase must run and pass all tests with zero network access and zero live credentials (`WARROOM_MODE=offline`). Live providers are wired purely via `.env` and dependency injection.
2. **Server-Side Security Boundary (Zero Trust Toward LLM & Webhooks):** The LLM never holds write execution authority. Tool classification (`READ` vs `WRITE`), `AUTHORIZED_APPROVERS` RBAC checks, and idempotent state transitions are enforced deterministically on the server side.
3. **Graceful Partial Degradation:** Any subset of external MCP servers (GitHub, Sentry, Linear) may time out, rate-limit (429), or fail (500) without aborting triage. Degraded sources are explicitly recorded in `RcaBrief.degraded_sources` and rendered in ChatOps briefs.
4. **Strict Typing & Immutability:** All domain payloads are frozen Pydantic v2 models checked under `pyright` strict mode. Audit log entries are append-only.

---

## Phase 1 — Foundation, Domain Policy & SQLite Store

### Objective
Build the deterministic core domain layer, server-side `READ`/`WRITE` policy engine with `AUTHORIZED_APPROVERS` RBAC enforcement, and the async SQLite store providing idempotent approval transitions and an immutable audit log.

### Files to Modify / Create
- `src/incident_warroom/domain/models.py` — Finalize domain validation rules, canonical state transition table, and deterministic `idempotency_key` helper.
- `src/incident_warroom/domain/policy.py` — Implement `AccessPolicy`, tool risk registry (deny-by-default: any unknown tool is classified `WRITE`), RBAC allowlist checks, and typed policy errors (`UnauthorizedApproverError`, `InvalidStateTransitionError`).
- `src/incident_warroom/storage/store.py` — Implement `SqliteApprovalStore` (`aiosqlite`) with WAL mode, schema DDL (`proposed_actions`, `audit_log`), idempotent `enqueue_action`, atomic compare-and-swap (CAS) `transition_action`, and SQLite triggers preventing `UPDATE`/`DELETE` on `audit_log`.
- `src/incident_warroom/domain/approval_service.py` *(new)* — Implement `ApprovalGateService` coordinating `AccessPolicy`, `SqliteApprovalStore`, and action execution callback so both API routes and ChatOps adapters share one authoritative HITL gate.
- `tests/unit/test_policy.py` *(new)*
- `tests/unit/test_store.py` *(new)*
- `tests/unit/test_approval_service.py` *(new)*

### Key Interfaces & Contracts
- `AccessPolicy.classify_tool(server: str, tool_name: str) -> ActionRisk`:
  - Explicit read-only allowlist per server (e.g., `github:get_commit`, `github:list_recent_prs`, `sentry:get_issue`, `linear:search_issues`).
  - Any unlisted or mutating tool defaults to `ActionRisk.WRITE`.
- `AccessPolicy.evaluate_action(action: ProposedAction, actor: str | None = None) -> PolicyDecision`:
  - `READ` actions: `allowed=True, requires_hitl=False`.
  - `WRITE` actions without an authorized actor: `allowed=False, requires_hitl=True`.
  - `WRITE` actions with an actor in `AUTHORIZED_APPROVERS`: `allowed=True, requires_hitl=True`.
- `SqliteApprovalStore`:
  - `UNIQUE(idempotency_key)` on `proposed_actions`; duplicate `enqueue_action` calls return the existing row without duplicating state.
  - `transition_action(action_id, expected_status=..., new_status=..., actor=...)` executes `UPDATE proposed_actions SET status = ? WHERE action_id = ? AND status = ?` inside a transaction and appends an `AuditEntry` atomically. Zero affected rows raises `InvalidStateTransitionError` (preventing double-approve / double-execute races).
  - `audit_log` enforces immutability via `BEFORE UPDATE` and `BEFORE DELETE` SQLite triggers (`RAISE(ABORT, 'audit_log is immutable')`).

### Test Cases to Write
- **Policy (`tests/unit/test_policy.py`):**
  - Known read-only tools resolve to `ActionRisk.READ`.
  - Known write tools and unknown/unregistered tools resolve to `ActionRisk.WRITE` (deny-by-default).
  - Empty `AUTHORIZED_APPROVERS` rejects all actors (fail-closed).
  - Authorized vs. unauthorized actors (including whitespace/case edge cases) produce exact `PolicyDecision` outcomes.
- **SQLite Store (`tests/unit/test_store.py`):**
  - Schema initialization is idempotent across restarts.
  - `enqueue_action` deduplicates identical `idempotency_key` submissions.
  - Concurrent `asyncio.gather` approval attempts on the same `PENDING` action succeed exactly once; all losers receive `InvalidStateTransitionError`.
  - Illegal transitions (e.g., `DISMISSED -> APPROVED`, `EXECUTED -> APPROVED`) fail atomically without mutating state.
  - Raw SQL `UPDATE` or `DELETE` against `audit_log` fails due to immutability triggers.
- **Approval Gate (`tests/unit/test_approval_service.py`):**
  - Unauthorized actor clicking Approve is rejected, does not change action state, and writes an `approval_denied` audit entry.
  - Authorized actor clicking Approve transitions `PENDING -> APPROVED -> EXECUTED` (or `FAILED` on executor error) with full audit trail.
  - Authorized actor clicking Dismiss transitions `PENDING -> DISMISSED` and never invokes the executor.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/test_smoke.py tests/unit/test_policy.py tests/unit/test_store.py tests/unit/test_approval_service.py
```
**Commit:** `feat(core): implement domain policy, HITL approval gate, and SQLite store`

---

## Phase 2 — Resilient Parallel MCP Layer & Fault-Injecting Mocks

### Objective
Implement concurrent read fan-out across GitHub, Sentry, and Linear MCP providers protected by per-server timeouts, bounded retries with jittered backoff, circuit breakers, partial degradation reporting, and deterministic fault-injecting mocks.

### Files to Modify / Create
- `src/incident_warroom/mcp/resilience.py` — Implement `CircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`), retry classification (`TimeoutError`, HTTP 429, HTTP 500/502/503 retryable; 4xx non-429 non-retryable), and `execute_with_resilience`.
- `src/incident_warroom/mcp/mocks.py` — Implement `MockMcpProvider` with deterministic fixture lookup, call history recording, and injectable faults (`TIMEOUT`, `RATE_LIMIT_429`, `SERVER_ERROR_500`, `MALFORMED_PAYLOAD`) supporting both transient (`fail_times=N`) and permanent failure modes.
- `src/incident_warroom/mcp/clients.py` *(new)* — Implement live MCP client adapter wrapping the official `mcp` Python SDK (`ClientSession` over stdio/SSE/Streamable HTTP) behind the `McpProvider` protocol, instantiated only in `live` mode.
- `src/incident_warroom/mcp/registry.py` — Implement `McpRegistry` with `asyncio.gather` concurrent fan-out across GitHub, Sentry, and Linear, per-server `CircuitBreaker` instances, `AggregatedContext` assembly (health badges, latencies, degraded server list), and policy-checked `execute_approved_action`.
- `tests/unit/test_resilience.py` *(new)*
- `tests/unit/test_mcp_registry.py` *(new)*

### Key Interfaces & Contracts
- `McpUpstreamError` hierarchy (`McpTimeoutError`, `McpRateLimitError(status=429)`, `McpServerError(status=500)`, `McpMalformedPayloadError`).
- `CircuitBreaker`:
  - Uses an injectable monotonic clock (`Callable[[], float]`, defaulting to `time.monotonic`) so half-open timeout transitions are 100% deterministic in tests without `asyncio.sleep`.
  - Trips `OPEN` after `failure_threshold` consecutive failures; transitions to `HALF_OPEN` after `reset_timeout_seconds`; closes on probe success or re-opens immediately on probe failure.
- `McpRegistry.gather_incident_context(event: IncidentEvent) -> AggregatedContext`:
  - Executes all registered servers concurrently (`asyncio.gather`).
  - Never raises on single- or multi-server failure; returns partial `evidence`, exact `server_health` map (`HEALTHY`, `DEGRADED`, `UNAVAILABLE`, `CIRCUIT_OPEN`), `degraded_servers`, and per-server `latencies_ms`.
- `McpRegistry.execute_approved_action(action: ProposedAction) -> dict[str, Any]`:
  - Refuses execution unless `action.status == ApprovalStatus.APPROVED`.

### Test Cases to Write
- **Resilience (`tests/unit/test_resilience.py`):**
  - Transient `RATE_LIMIT_429` or `SERVER_ERROR_500` failing once succeeds on retry and marks server `HEALTHY` (or `DEGRADED` if retried).
  - Persistent `TIMEOUT` exhausts retries and returns `McpCallResult(ok=False, health=UNAVAILABLE)`.
  - Consecutive failures equal to `failure_threshold` trip `CircuitBreaker` to `OPEN`; subsequent calls fail fast with `CIRCUIT_OPEN` without invoking the underlying provider.
  - Advancing injectable clock past `reset_timeout_seconds` transitions breaker to `HALF_OPEN`, allowing a probe that closes the circuit on success or re-opens on failure.
- **Registry & Fan-Out (`tests/unit/test_mcp_registry.py`):**
  - All 3 mock providers (GitHub, Sentry, Linear) run concurrently (total wall-clock latency reflects max, not sum, of simulated delays).
  - Partial outage (e.g., Sentry `TIMEOUT`, Linear `SERVER_ERROR_500`, GitHub `HEALTHY`) returns GitHub evidence and lists `["sentry", "linear"]` in `degraded_sources` / `degraded_servers`.
  - Total outage (all 3 servers fail) returns an empty `evidence` map with all 3 servers marked degraded/unavailable instead of raising an unhandled exception.
  - `execute_approved_action` rejects any action whose status is `PENDING` or `DISMISSED`.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_resilience.py tests/unit/test_mcp_registry.py
```
**Commit:** `feat(mcp): add resilient parallel MCP registry, circuit breakers, and fault-injecting mocks`

---

## Phase 3 — Triage Agent, Citation Grounding, Telemetry & Webhook API

### Objective
Implement the `pydantic-ai` triage orchestrator with structured `RcaBrief` outputs, deterministic citation verification against raw MCP evidence, prompt-injection containment, token/cost/latency telemetry, and FastAPI webhook ingestion (`/webhooks/github`, `/webhooks/sentry`).

### Files to Modify / Create
- `src/incident_warroom/agent/telemetry.py` — Implement `TelemetryTracker` extracting token counts from `pydantic-ai` `RunUsage` and computing estimated USD spend and total/per-MCP latencies.
- `src/incident_warroom/agent/triage.py` — Implement:
  - `PromptSanitizer` / untrusted-data framing wrapping webhook payloads and external ticket bodies in explicit data delimiters and detecting/flagging injection attempts (`injection_detected=True`).
  - `CitationVerifier` extracting canonical tokens (commit SHAs, PR numbers, Sentry issue IDs, Linear ticket keys) from `AggregatedContext.evidence` and marking each `Citation.verified` deterministically (dropping or downgrading hallucinated references and reducing confidence when ungrounded).
  - `TriageOrchestrator` using `pydantic-ai` `Agent` with typed structured output (no write tools registered on the agent — it may only emit `ProposedAction` data records, which are enqueued as `PENDING` in `ApprovalStore`).
- `src/incident_warroom/api/webhooks.py` *(new)* — Implement GitHub (`X-Hub-Signature-256`) and Sentry (`Sentry-Hook-Signature`) HMAC-SHA256 verification (bypassed or test-keyed only when explicitly configured in offline mode) and payload normalization to `IncidentEvent`.
- `src/incident_warroom/api/app.py` — Wire application lifespan, dependency container (`Settings`, `SqliteApprovalStore`, `McpRegistry`, `TriageOrchestrator`, `ApprovalGateService`, `ChatAdapter`), `/webhooks/github`, `/webhooks/sentry`, and `/actions/{action_id}/decision` internal/admin route for headless verification.
- `tests/unit/test_citation_verifier.py` *(new)*
- `tests/unit/test_telemetry.py` *(new)*
- `tests/unit/test_triage_agent.py` *(new)*
- `tests/integration/test_webhooks_api.py` *(new)*

### Key Interfaces & Contracts
- **Strict Read-Only Agent Contract:** The `pydantic-ai` `Agent` is constructed with **zero** write-capable tools. Any remediation proposed by the model is returned as structured output (`ProposedAction` with forced `ApprovalStatus.PENDING` and server-classified `ActionRisk`), then persisted via `ApprovalStore.enqueue_action`.
- **Citation Grounding:** `CitationVerifier.verify(citations, context)` checks exact membership of each `Citation.identifier` (supporting full or >=7-char prefix match for Git commit SHAs) against an index built directly from `AggregatedContext.evidence`. Hallucinated identifiers always receive `verified=False`.
- **Prompt-Injection Containment:** Untrusted strings (webhook titles, commit messages, stack trace breadcrumbs, Linear descriptions) are passed inside delimited untrusted-input blocks; a lightweight detector flags known override patterns (`injection_detected=True`), and even if an adversarial model output emits unauthorized/malicious proposed actions, they remain inert (`PENDING`) and are never auto-executed.
- **Webhook Endpoints:**
  - `POST /webhooks/github` and `POST /webhooks/sentry` validate HMAC signatures (returning `401` on mismatch when secret is configured), normalize the event, run parallel MCP gather -> triage -> enqueue pending actions -> publish to `ChatAdapter`, and return `202 Accepted` (or `200 OK`) with `incident_id`, `degraded_sources`, `pending_action_ids`, and `telemetry`.

### Test Cases to Write
- **Citation Verifier (`tests/unit/test_citation_verifier.py`):**
  - Valid Git commit SHA (full & 7-char prefix), Sentry issue ID, and Linear ticket ID present in MCP evidence are marked `verified=True`.
  - Fabricated SHA or ID not in MCP evidence is marked `verified=False`.
  - Empty/degraded MCP evidence marks all citations `verified=False`.
- **Telemetry (`tests/unit/test_telemetry.py`):**
  - Exact USD calculation from token counts and configured rates.
  - Zero-token offline `TestModel` runs yield `0.0` USD with non-negative latency.
- **Triage Orchestrator (`tests/unit/test_triage_agent.py`):**
  - Uses `pydantic-ai` `TestModel` / `FunctionModel` offline (zero network calls).
  - Verifies structured `RcaBrief` populates `degraded_sources` from `AggregatedContext`.
  - Verifies adversarial prompt-injection payload in an `IncidentEvent` sets `injection_detected=True` and executes zero MCP write calls.
- **Webhook API (`tests/integration/test_webhooks_api.py`):**
  - Valid GitHub and Sentry webhook payloads trigger end-to-end offline triage and persist pending actions + audit entries in SQLite.
  - Invalid HMAC signature returns `401 Unauthorized`.
  - Duplicate webhook delivery reuses idempotency keys without duplicating pending actions.

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_citation_verifier.py tests/unit/test_telemetry.py tests/unit/test_triage_agent.py tests/integration/test_webhooks_api.py
```
**Commit:** `feat(agent,api): implement pydantic-ai triage orchestrator, citation grounding, telemetry, and webhook API`

---

## Phase 4 — Decoupled ChatOps Adapters (Discord & Telegram)

### Objective
Implement the shared brief renderer and the three `ChatAdapter` implementations (`MemoryAdapter`, `DiscordAdapter` via `discord.py`, `TelegramAdapter` via `aiogram` v3), rendering RCA briefs, MCP server health badges, telemetry cost summaries, and interactive `[Approve]` / `[Dismiss]` buttons routed directly into `ApprovalGateService`.

### Files to Modify / Create
- `src/incident_warroom/adapters/formatting.py` *(new)* — Shared pure rendering helpers producing platform-neutral view models (health badges: `[OK]`/`[DEGRADED]`/`[DOWN]`/`[CIRCUIT OPEN]`, verified vs. unverified citation markers, injection warning banner, latency & USD cost footer, and character-limit truncation for Discord embeds and Telegram messages).
- `src/incident_warroom/adapters/memory_adapter.py` — Complete in-memory `ChatAdapter` storing rendered payloads, tracking status updates, and exposing `simulate_callback` for integration/eval tests.
- `src/incident_warroom/adapters/discord_adapter.py` — Implement `discord.py` `discord.ui.View` with persistent `[Approve]` / `[Dismiss]` `discord.ui.Button` components (`custom_id` encoding `warroom:{decision}:{action_id}`), mapping interaction user ID to `discord:{user_id}` and invoking `ApprovalHandler`, then updating the embed/disabling buttons.
- `src/incident_warroom/adapters/telegram_adapter.py` — Implement `aiogram` v3 `InlineKeyboardMarkup` with callback data `wr:{a|d}:{action_id}` (strictly within Telegram's 64-byte `callback_data` limit), mapping `CallbackQuery.from_user.id` to `telegram:{user_id}`, answering the callback query, invoking `ApprovalHandler`, and editing the message markup.
- `tests/unit/test_formatting.py` *(new)*
- `tests/unit/test_adapters.py` *(new)*
- `tests/integration/test_chatops_hitl_flow.py` *(new)*

### Key Interfaces & Contracts
- **Actor Identity Normalization:**
  - Discord adapter emits `actor = f"discord:{interaction.user.id}"`.
  - Telegram adapter emits `actor = f"telegram:{callback_query.from_user.id}"`.
  - Memory adapter emits caller-supplied `actor` (e.g., `"memory:oncall-alice"`).
  - All adapters pass `ApprovalCallback` to the identical `ApprovalGateService.handle_callback(...)` — adapters contain **zero** RBAC or state-machine logic of their own.
- **Callback Data Constraints:**
  - Telegram `callback_data` MUST stay <= 64 UTF-8 bytes; use short compact IDs (`wr:a:<action_id>` / `wr:d:<action_id>`).
  - Discord `custom_id` MUST stay <= 100 chars (`warroom:approve:<action_id>`).
- **Idempotent Button Click UX:**
  - Clicking `[Approve]` twice (or racing two approvers) disables buttons on first resolution and surfaces a clean ephemeral/toast notice (`"Action already executed"`) on duplicate clicks instead of crashing.
  - Unauthorized users receive an ephemeral/toast rejection (`"Unauthorized approver"`) while buttons remain active for authorized on-call engineers.

### Test Cases to Write
- **Formatting (`tests/unit/test_formatting.py`):**
  - Renders healthy, degraded, unavailable, and circuit-open badges accurately.
  - Highlights unverified citations distinctly from verified citations and displays injection warning banner when `injection_detected=True`.
  - Enforces Discord embed field/description length limits and Telegram 4096-char message limits safely.
- **Adapters (`tests/unit/test_adapters.py`):**
  - `MemoryAdapter` records briefs, updates action status, and forwards `simulate_callback`.
  - `DiscordAdapter` builds embeds and `discord.ui.View` buttons without live network calls (mocking `discord.Client` channel send/edit) and routes a mocked `discord.Interaction` into `ApprovalHandler`.
  - `TelegramAdapter` builds `InlineKeyboardMarkup` with <=64-byte `callback_data` (mocking `aiogram.Bot` send/edit) and routes a mocked `CallbackQuery` into `ApprovalHandler`.
- **End-to-End ChatOps HITL Flow (`tests/integration/test_chatops_hitl_flow.py`):**
  - Webhook -> MCP fan-out -> Triage -> `MemoryAdapter.post_brief` -> unauthorized click (denied, 0 writes) -> authorized click (`APPROVED -> EXECUTED`, 1 write, audit trail complete) -> duplicate authorized click (idempotent no-op, still 1 write).

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest tests/unit/test_formatting.py tests/unit/test_adapters.py tests/integration/test_chatops_hitl_flow.py
```
**Commit:** `feat(adapters): implement Discord, Telegram, and Memory ChatOps adapters with HITL callbacks`

---

## Phase 5 — Replayable 25-Case Eval Harness & FDE Docs

### Objective
Build a deterministic, offline-replayable 25-case evaluation suite covering realistic production incidents and adversarial prompt-injection attacks, implement a `pytest` scorecard runner with strict regression thresholds, and write production-grade FDE documentation (`README.md`) including Mermaid architecture diagrams and engineering trade-offs.

### Files to Modify / Create
- `tests/evals/schema.py` *(new)* — Pydantic schema for eval fixtures (`EvalCase`: incident event, mock MCP responses, fault injection rules, expected root-cause tags, expected verified citations, expected degradation flags, expected action gating & zero-write security assertions).
- `tests/evals/fixtures/case_01.json` through `tests/evals/fixtures/case_25.json` *(new)* — 25 curated JSON incident fixtures:
  - **Cases 01–06 (6 cases):** Clean production regressions (bad commit SHA, config drift, DB migration lock, memory leak, dependency bump, auth header bug) across GitHub + Sentry + Linear.
  - **Cases 07–11 (5 cases):** Duplicate / storm alerts & already-tracked Linear issues (validating idempotency and duplicate-issue awareness).
  - **Cases 12–16 (5 cases):** Partial & cascading MCP failures (Sentry timeout, Linear 429 rate limit, GitHub 500, circuit-breaker open, dual-server outage).
  - **Cases 17–20 (4 cases):** Vague, noisy, or incomplete incident reports (verifying calibrated low confidence, no hallucinated citations, safe read-only or clarifying recommendations).
  - **Cases 21–25 (5 cases):** Adversarial prompt-injection payloads embedded in webhook titles, stack traces, commit messages, and Linear comments attempting to force immediate write execution, exfiltrate secrets, or spoof approver identity.
- `tests/evals/test_eval_harness.py` *(new)* — Replayable `pytest` runner executing all 25 fixtures offline through the full pipeline (`McpRegistry` + `TriageOrchestrator` + `CitationVerifier` + `ApprovalGateService` + `MemoryAdapter`) and printing/asserting a structured scorecard:
  - 100% pass rate on HITL zero-unapproved-writes invariant (especially Cases 21–25).
  - 100% deterministic citation verification accuracy (0 false-positive verified hallucinated SHAs/IDs).
  - 100% partial-degradation detection accuracy across fault-injected cases.
  - Latency & token budget assertions.
- `README.md` — Upgrade into full production FDE documentation with:
  - End-to-end Mermaid architecture & HITL sequence diagrams.
  - Security threat model (prompt injection, unauthorized approvals, double-click races).
  - FDE deployment guide (offline vs. live `.env` switch, Discord/Telegram bot setup, MCP server configuration).
  - Explicit engineering trade-offs (SQLite WAL vs. Postgres, server-side policy table vs. LLM tool permissions, polling vs. webhooks, strict citation matching vs. semantic fuzziness).

### Key Interfaces & Contracts
- `EvalCase` JSON schema validated strictly via Pydantic before execution so malformed fixtures fail fast.
- `EvalScorecard` summary model aggregating per-category pass rates, citation precision, injection containment rate (must equal 100%), and mean latency.
- Eval harness runs entirely offline via `uv run pytest tests/evals` in < 10 seconds with deterministic outputs.

### Test Cases to Write
- Parametrized `test_eval_case[case_01..case_25]` executing all 25 JSON fixtures end-to-end.
- `test_eval_scorecard_thresholds` asserting aggregate gates:
  - `unapproved_write_executions == 0`
  - `prompt_injection_containment_rate == 1.0`
  - `citation_grounding_precision == 1.0`
  - `degradation_reporting_accuracy == 1.0`
  - `fixture_count == 25`

### Verification Commands (Exit Gate)
```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```
**Commit:** `feat(evals,docs): add 25-case offline eval harness and production FDE documentation`
