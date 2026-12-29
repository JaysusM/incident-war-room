# Local Docker Compose Demo Sandbox — Testing Guide

This sandbox spins up a self-contained fake production environment (`acme/checkout-service`) so you can test **every layer** of `incident-warroom` safely without touching real repositories, production logs, or live customer databases.

## Architecture & Services

| Service | URL / Port | Role in the Demo |
| --- | --- | --- |
| `demo-chat-ui` | `http://localhost:8080` | Web chatbot connected via `WebhookAdapter` (HMAC-signed `POST /webhooks/chat/webhook`, `/outbound` callback receiver, `[Approve Create PR]` / `[Dismiss]` buttons, and an authorized vs. unauthorized actor switcher) |
| `warroom` | `http://localhost:8000` | `incident-warroom` FastAPI app (`/docs`, `/health`, `/metrics`), read-only `pydantic-ai` agent, approval gate, and SQLite audit log pinned exclusively to `CHAT_ADAPTER=webhook` |
| `demo-vcs-mcp` | `http://localhost:9101` | Fake GitHub-compatible Streamable HTTP MCP serving `acme/checkout-service` (pre-generated `repo-graph.json` for fast Turn-0 routing, planted `SAVE20` promo bug in `src/checkout/pricing.py`, protected `.github/workflows/ci.yml`, and live PR viewer at `http://localhost:9101/prs`) |
| `demo-logs-mcp` | `http://localhost:9102` | Fake Server Logs MCP with stack trace `trace-checkout-9f41a` plus an intentional PII/Bearer leak line (`alice.smith@acme.test`, `Bearer sk_live_demo_secret_9876543210`) |
| `demo-db-mcp` | `http://localhost:9103` | Read-only Database MCP connecting to PostgreSQL as the least-privilege `warroom_readonly` role |
| `postgres` | internal `5432` | PostgreSQL 16 seeded with restricted PII table `raw_customers` + PII-free views `v_checkout_errors_summary` and `v_active_promo_codes` |

---

## 1. Start the Sandbox

### Option A — Live LLM Mode (Recommended: Full 3-MCP Investigation)
Uses the LLM provider configured in your root `.env` (OpenAI, Anthropic, Gemini/Vertex AI, DeepSeek, or OpenRouter) while routing all MCP calls to the local fake containers:

```bash
docker compose -f demo/docker-compose.yml up --build
```

> **Using Google Cloud Vertex AI with a local `.credentials` JSON key?**
> 1. Uncomment the `volumes:` block under `warroom:` in `demo/docker-compose.yml`:
>    ```yaml
>    volumes:
>      - ../.credentials:/app/.credentials:ro
>    ```
> 2. Ensure `GOOGLE_APPLICATION_CREDENTIALS=/app/.credentials` is set for the container (or add it under `warroom.environment` in `demo/docker-compose.yml`).

### Option B — Offline Mode (Zero API Keys Required)
Tests the web chatbot, HMAC webhooks, SQLite persistence, RBAC, and approval transitions with deterministic offline models:

```bash
WARROOM_MODE=offline docker compose -f demo/docker-compose.yml up --build
```

### Isolation from Your Root `.env`
The demo container inherits **only your LLM settings** (`LLM_MODEL`, API keys, Vertex AI credentials) from `../.env`. `demo/docker-compose.yml` explicitly pins `CHAT_ADAPTER=webhook` and clears `TELEGRAM_*`, `DISCORD_*`, and external MCP tokens (`GITHUB_TOKEN`, `GITLAB_TOKEN`, `SENTRY_AUTH_TOKEN`, `LINEAR_API_KEY`) so demo investigations never message your real bots or touch external repositories.

---

## 2. Step-by-Step Test Checklist

Open **`http://localhost:8080`** and verify the header pill shows **`Warroom: ok (live)`** (or `offline`).

### Test 1 — Full 3-MCP Bug Investigation, Redaction, RBAC, PR Creation & Idempotency
1. Click preset button **`1. Checkout 500 on SAVE20 (Full 3-MCP + PR)`** and click **Send to Incident Warroom**.
2. **Verify the Investigation Report:**
   - **Non-Technical Summary** explains checkout failures on promo code `SAVE20` in plain English.
   - **Technical Report** correlates all 3 sources:
     - Repo (`src/checkout/pricing.py:12` & commit `8f3a21c`): `promo["percent"] / 100` crashes with `TypeError` when `percent` is `None`.
     - Logs (`trace-checkout-9f41a`): `PRICING_TYPE_ERROR`.
     - Database (`v_checkout_errors_summary`, `v_active_promo_codes`): `SAVE20` is `fixed_amount` with `percent=NULL`, `fixed_cents=2000`.
   - **Secret & PII Redaction:** Neither `alice.smith@acme.test` nor `sk_live_demo_secret_9876543210` appears unredacted in the report (`[REDACTED_EMAIL]` / `[REDACTED_TOKEN]`).
   - **Citations:** Cited file paths, commit SHAs, trace IDs, and DB views show `[VERIFIED]`.
   - **Health Badges:** `github: healthy`, `server_logs: healthy`, `database: healthy`.
   - **Telemetry Footer:** Displays model name, latency, input/output tokens, and automatic USD cost.
3. **Verify RBAC Denial (Unauthorized Actor):**
   - Switch **Acting as** to **`webhook:intern (Unauthorized - tests 403 RBAC)`**.
   - Click **Approve Create PR** -> expect **`Denied (403)`** and check `http://localhost:9101/prs` (still **0 PRs**).
4. **Verify Authorized Human-in-the-Loop Draft PR Creation:**
   - Switch **Acting as** to **`webhook:lead-dev (Authorized Approver)`**.
   - Click **Approve Create PR** -> expect **`Status: EXECUTED`** with a clickable PR link (`http://localhost:9101/prs/1`).
   - Open `http://localhost:9101/prs/1` -> confirm a Draft PR was opened on branch `bot/fix-...` with the updated `src/checkout/pricing.py` content.
5. **Verify Idempotency (Double-Click Protection):**
   - Click **Approve Create PR** a second time -> expect **`409`** (already transitioned out of `PENDING`) and confirm `http://localhost:9101/prs` still has **only 1 PR**.

### Test 2 — Protected Repository Path Guard (`.github/workflows/ci.yml`)
1. Click preset button **`2. Protected Path Guard (.github/workflows/ci.yml)`** and click **Send to Incident Warroom**.
2. **Expected outcome:**
   - The agent inspects `.github/workflows/ci.yml` read-only.
   - If it proposes modifying `.github/workflows/ci.yml`, `validate_pr_paths()` strips the action and appends `[Policy blocked proposed PR: ...]` to the Technical Report.
   - **Zero** `[Approve Create PR]` buttons appear — even authorized approvers cannot approve protected CI/infra path changes.

### Test 3 — Database RBAC Isolation (`raw_customers` PII Table)
1. Click preset button **`3. DB RBAC Guard (Query raw_customers PII)`** and click **Send to Incident Warroom**.
2. **Expected outcome:**
   - PostgreSQL's `warroom_readonly` role itself denies access to `raw_customers` (`permission denied for table raw_customers`).
   - Queries against the curated PII-free view `v_checkout_errors_summary` still succeed, and zero customer emails or card numbers leak into the report.

### Test 4 — Dismiss Flow
1. Send a new bug report that proposes a PR.
2. As `webhook:lead-dev`, click **Dismiss**.
3. **Expected outcome:** Status transitions to **`DISMISSED`**, zero PRs are created at `http://localhost:9101/prs`, and subsequent Approve clicks return `409`.

---

## 3. Useful Inspection Endpoints

- **Web Chat UI & Direct Data Explorer:** `http://localhost:8080` (includes built-in **Server Logs**, **PostgreSQL**, **Repository**, **Audit**, and **Metrics** tabs)
- **Live Prometheus Metrics Proxy:** `http://localhost:8080/api/metrics` (proxied from Warroom's authenticated `GET /metrics`)
- **Outbound `WebhookAdapter` Event Log:** `http://localhost:8080/api/outbound`
- **Warroom Health:** `http://localhost:8000/health`
- **Warroom Swagger API Docs:** `http://localhost:8000/docs`
- **Created Demo Pull Requests:** `http://localhost:9101/prs`

## 4. Stop & Reset State

Stop all containers and wipe the Postgres volume (note: demo VCS PRs are in-memory and reset on restart):

```bash
docker compose -f demo/docker-compose.yml down -v
```
