# Changelog

All notable changes to `incident-warroom` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-29

### Added
- **Async Webhook Execution (`202 Accepted`) & Job Polling:** Added `?async=true`, `Prefer: respond-async`, and `WEBHOOKS_ASYNC_DEFAULT=true` support on `/investigations` and `/webhooks/*`, backed by idempotent background tasks and `GET /investigations/{incident_id}` status polling.
- **Prometheus Metrics (`GET /metrics`) & Demo Dashboard:** Added zero-dependency `MetricsCollector` exposing investigation counts/durations, LLM token/USD spend, MCP health observations, live `FailureCutoff` gauges, action outcomes, and active background jobs, plus a live Prometheus Metrics tab (`GET /api/metrics`) in the Docker Compose demo UI.
- **Pending Action TTL & Crash Reconciliation (`0003_add_action_expires_at`):** Added `ApprovalStatus.EXPIRED`, `ACTION_TTL_SECONDS` (default 24h), `ActionExpiredError` (`HTTP 410 Gone`), startup & on-demand expiration sweeps (`POST /actions/expire-stale`), `?status=` filtering on `GET /actions`, and authorized stale-`APPROVED` reconciliation (`POST /actions/{action_id}/reconcile`).

### Changed
- **Modularized API Composition Root:** Split `api/container.py` into focused `api/repo_resolver.py`, `api/jobs.py`, and `api/investigation_runner.py` modules.
- **Live Structured Citations & Normalization:** Added explicit `Field(description=...)` metadata on `DraftCitation` / `AgentInvestigationDraft.citations` and positive prompt instructions so live LLMs reliably emit structured citations, and enhanced `CitationVerifier` to normalize tool-qualified sources (`server:tool` / `server__tool`) and `path:line` / `#Lline` file path suffixes.
- **Docs & Hardening:** Updated `README.md` with badges and a refreshed `1280×847` live sandbox walkthrough (`docs/assets/demo.gif`) covering verified citations and Prometheus metrics; hardened `.dockerignore` with `.env.*`, `*.db*`, `*.pem`, and `*.key` exclusions, and replaced personal repo slug examples in unit tests with generic `acme/web-portal`.

## [1.1.0] - 2026-12-26

### Added
- **API Bearer Authentication (`API_AUTH_TOKEN`):** Protected `/investigations`, `/actions/*`, and `/audit` with constant-time Bearer token auth (fail-closed in `WARROOM_MODE=live`; `/health` remains public).
- **Fail-Closed Live Webhooks:** Require HMAC secrets for `/webhooks/*` in `live` mode unless `ALLOW_UNSIGNED_WEBHOOKS=true` is explicitly set.
- **SQLite Outcome Persistence (`0002_add_action_outcome_columns`):** Added Alembic migration persisting `result_url` and `error_message` on `proposed_actions`.
- **Live GitLab MR Parity:** Implemented multi-step `_execute_live_gitlab_mr()` (`create_branch` -> `push_files` -> Draft `create_merge_request`) with `validate_pr_paths()` enforcement.
- **Real Visual Proof in README:** Added live Docker sandbox Web UI walkthrough (`docs/assets/demo.gif`) and 25-case per-category offline evaluation scorecard (`docs/assets/eval-scorecard.png`).

### Fixed & Hardened
- **MCP Tool Error Classification:** Mapped non-transient `CallToolResult(is_error=True)` tool errors (e.g., 404 missing `repo-graph.json`) to non-retryable `McpToolError` so they fail fast without tripping `FailureCutoff`.
- **`FailureCutoff` Cancellation Safety:** Added `release_probe()` so cancelling an in-flight `HALF_OPEN` probe never wedges the cutoff.
- **Multi-Key Read-Only SQL Guard:** Expanded database SQL validation across `query`, `sql`, `statement`, `command`, `sql_query`, and `raw_sql` plus PostgreSQL dollar-quoted literals.
- **Prompt & Redaction Hardening:** Escaped embedded `</untrusted_data>` delimiters, scrubbed secrets/PII from LLM-bound prompts and tool outputs, added PEM private key and JWT redaction, and preserved valid code expressions in `file_changes[*].content`.
- **Transport Reuse & Lifecycle Polish:** Reused `httpx2.AsyncClient` pools and task-scoped `stdio` sessions across investigations, disabled retries on non-idempotent approved writes, added `asyncio.Lock` to container initialization, bounded in-memory caches, added wheel-safe migration directory resolution, and switched ASGI `app` to lazy loading (`uvicorn --factory`).
- **Webhook Validation & LLM Retries:** Returned HTTP `422` (instead of `500`) on invalid `ChatWebhookRequest` bodies and set `ModelSettings(max_retries=0)` to prevent nested LLM retry multiplication.

## [1.0.0] - 2026-12-26

### Added
- Strictly read-only `pydantic-ai` investigation engine with dynamic MCP tool discovery and fail-closed `AccessPolicy` filtering.
- Parallel resilient MCP orchestration (`McpRegistry` + `FailureCutoff` + `OfflineFakeMcpServer`) across VCS (`github`/`gitlab`), optional logs/trackers (`server_logs`/`sentry`/`linear`), and optional read-only `database` MCPs.
- Server-side Human-in-the-Loop approval gate (`ApprovalGateService`) with `AUTHORIZED_APPROVERS` RBAC, protected CI/infra/secret path blocking, deterministic SHA-256 `idempotency_key` deduplication, atomic SQLite CAS transitions, Alembic migrations, and trigger-immutable `audit_log`.
- Dual Non-Technical + Technical reports with deterministic `CitationVerifier`, `RedactionFilter`, Turn-0 `repo-graph.json` pre-check, smart ask-for-repository flow, and automatic `genai-prices` telemetry.
- Single-channel ChatOps adapters (`TelegramAdapter`, `DiscordAdapter`, `WebhookAdapter`, `MemoryAdapter`), self-contained Docker Compose demo sandbox, multi-stage non-root GHCR Docker release workflow, and 25-case offline evaluation harness.
