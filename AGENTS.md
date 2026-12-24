# AGENTS.md — Engineering & Security Guardrails for `incident-warroom`

This repository is an **internal ChatOps bug-investigation tool**. Any engineer or AI coding agent contributing to this codebase—and the bot itself when proposing fixes—MUST follow the guardrails below.

## 1. Plain-English Naming Conventions

Prefer explicit, self-explanatory names over cryptic acronyms or jargon:
- Use **`InvestigationReport`** (not `RcaBrief`).
- Use **`FailureCutoff`** / **`CutoffState`** / **`CUTOFF_OPEN`** (not `CircuitBreaker` / `CircuitState`).
- Use **`OfflineFakeMcpServer`** (not `MockMcpProvider`).
- Spell out **`Human-in-the-Loop`** in docs, diagrams, comments, and field names (`requires_human_approval`) instead of `HITL`.
- Keep roadmap/phase references out of source code (`src/` and `tests/`); track delivery phases only in `PLAN.md` and `AGENTS.md`.
- Keep custom exception hierarchies in dedicated `errors.py` modules per package (e.g., `domain/errors.py`, `mcp/errors.py`) rather than inline in logic files.
- Keep Pydantic DTOs, request/response models, enums, and protocols in dedicated `schemas.py` modules per package (`api/schemas.py`, `agent/schemas.py`, `mcp/schemas.py`)—or `domain/models.py` for core domain entities—rather than inline in logic files.

## 2. Hard Security Boundaries (Never Bypass)

1. **Strictly Read-Only Investigation (Dynamic Discovery + Fail-Closed Filter):**
   - The `pydantic-ai` investigation agent must NEVER be registered with write-capable MCP tools.
   - Investigation tools are discovered dynamically via MCP `list_tools()`, filtered server-side by `AccessPolicy.classify_discovered_tool()` (annotation-first `read_only_hint` + safe read-prefix fallback), and fail explicitly (`McpToolDiscoveryError`) if no usable read-only tools are available.
   - All write actions (specifically Pull Request / Merge Request creation) are emitted only as inert `PENDING` `ProposedAction` records and must pass through `ApprovalGateService` + `AccessPolicy` + `AUTHORIZED_APPROVERS` RBAC.

2. **Protected Repository Paths (Never Modify in Bot PRs/MRs):**
   - Bot-proposed Pull Requests and Merge Requests are strictly forbidden from modifying CI/CD, container, infrastructure, or environment secret files, including:
     - `.gitlab-ci.yml`, `.gitlab-ci.yaml`, `.gitlab/**`
     - `.github/workflows/**`, `.github/actions/**`, `.circleci/**`, `Jenkinsfile`
     - `Dockerfile`, `Dockerfile.*`, `docker-compose*.yml`, `docker-compose*.yaml`
     - `*.tf`, `*.tfvars`, `terraform/**`, `k8s/**`, `helm/**`, `infra/**`
     - `.env`, `.env.*` (except `.env.example`)
   - This rule is enforced server-side by `validate_pr_paths()` in `src/incident_warroom/domain/policy.py` and applies even if an authorized approver clicks Approve.

3. **Fine-Grained GitLab / GitHub Write Posture:**
   - Live deployments must use a dedicated **fine-grained / Project Access Token** (`Developer` role only—never `Maintainer` or personal admin tokens) with `main` / `master` protected (no direct pushes, human review required to merge).
   - Bot branches must use a deterministic prefix (`bot/fix-<incident-id>`) and NEVER force-push.

4. **Database MCP Safety (DB/MCP RBAC + Client-Side Read-Only Sanity Guard):**
   - **Authoritative PII & View Isolation:** Live environments MUST enforce table/view-level access control at the **Database and Database MCP RBAC layer** (a dedicated read-only SQL role granted `SELECT` only on curated, PII-free views, with zero privileges on raw user/payment tables). Do not duplicate view allowlists via brittle client-side SQL regex parsing in `incident-warroom`.
   - **Client-Side Defense-in-Depth:** Every server and tool is unconditionally non-writable by default EXCEPT Pull Request / Merge Request creation on Git repositories (`DEFAULT_ALLOWED_WRITE_TOOLS = {("github", "create_pull_request"), ("gitlab", "create_merge_request")}`), and all database queries pass a fast-fail `validate_readonly_sql()` check (single statement, no DDL/DML/pragmas).

5. **Idempotency & Immutable Auditing:**
   - Every proposed action must carry a deterministic `idempotency_key` (`UNIQUE` in SQLite) so duplicate chat messages, webhook retries, or double-clicked approval buttons never create duplicate branches or PRs/MRs.
   - State transitions (`PENDING -> APPROVED -> EXECUTED | FAILED`, `PENDING -> DISMISSED`) must remain atomic (`BEGIN IMMEDIATE` compare-and-swap) and log to the trigger-immutable `audit_log`.

6. **Secret & PII Redaction:**
   - All investigation reports and proposed PR/MR descriptions must be scrubbed of tokens, credentials, connection strings, and PII before being posted to chat or pushed to Git history.

## 3. Required Quality Gates

Every change must remain 100% runnable offline (`WARROOM_MODE=offline`) and pass all four checks with zero errors before committing:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest
```
