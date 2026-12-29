"""Lightweight local webhook chatbot UI talking to Incident Warroom over HTTP webhooks.

Also exposes direct (non-MCP) read-only inspection endpoints for the demo Server Logs,
PostgreSQL database, and Repository so users can verify ground-truth evidence directly
without going through any MCP server.
"""

import hashlib
import hmac
import json
import os
import uuid
from collections.abc import Callable
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from demo.logs_mcp import DEMO_LOGS
from demo.vcs_mcp import COMMITS, INITIAL_FILES, REPO_NAME, REPO_OWNER
from incident_warroom.domain.errors import UnsafeQueryError
from incident_warroom.domain.guards import validate_readonly_sql
from incident_warroom.metrics import PROMETHEUS_CONTENT_TYPE

WARROOM_URL = os.environ.get("WARROOM_URL", "http://warroom:8000").rstrip("/")
DEMO_VCS_URL = os.environ.get("DEMO_VCS_URL", "http://demo-vcs-mcp:9101").rstrip("/")
DEMO_LOGS_URL = os.environ.get("DEMO_LOGS_URL", "http://demo-logs-mcp:9102").rstrip("/")
DEMO_POSTGRES_ADMIN_DSN = os.environ.get("DEMO_POSTGRES_ADMIN_DSN", "").strip() or None
DEMO_POSTGRES_READONLY_DSN = os.environ.get("DEMO_POSTGRES_READONLY_DSN", "").strip() or None
CHAT_WEBHOOK_SECRET = os.environ.get("CHAT_WEBHOOK_SECRET", "").strip() or None
API_AUTH_TOKEN = os.environ.get("API_AUTH_TOKEN", "").strip() or None
HTML_PATH = Path(__file__).with_name("chat_ui.html")

INSPECTED_RELATIONS: tuple[tuple[str, Literal["view", "table"], bool, str], ...] = (
    (
        "v_checkout_errors_summary",
        "view",
        True,
        "Curated PII-free error aggregation accessible to warroom_readonly.",
    ),
    (
        "v_active_promo_codes",
        "view",
        True,
        "Active promo configuration view accessible to warroom_readonly.",
    ),
    (
        "raw_checkout_events",
        "table",
        False,
        "Raw checkout event log referencing customer_id (blocked from warroom_readonly).",
    ),
    (
        "raw_promo_codes",
        "table",
        False,
        "Underlying promo codes table (blocked from warroom_readonly).",
    ),
    (
        "raw_customers",
        "table",
        False,
        "Sensitive PII table containing emails, card_last4, and phones (blocked by DB RBAC).",
    ),
)

PostgresQueryFn = Callable[[str, str], dict[str, Any]]


class SendMessageBody(BaseModel):
    """Browser request payload to trigger an investigation via Warroom chat webhook."""

    sender: str = "webhook:lead-dev"
    text: str
    repository: str | None = None


class DecisionBody(BaseModel):
    """Browser request payload to approve or dismiss a proposed PR action."""

    action_id: str
    actor: str = "webhook:lead-dev"
    decision: str


class SqlQueryBody(BaseModel):
    """Direct read-only SQL query executed against the demo PostgreSQL server."""

    query: str
    role: Literal["postgres", "warroom_readonly"] = "warroom_readonly"


def _json_safe(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value


def _execute_postgres_readonly(dsn: str, sql: str) -> dict[str, Any]:
    """Execute a validated single SELECT statement directly against PostgreSQL."""
    import psycopg  # type: ignore[import-not-found]

    with psycopg.connect(dsn, autocommit=True, connect_timeout=4) as conn, conn.cursor() as cur:
        cur.execute(sql)
        columns = [desc.name for desc in (cur.description or ())]
        raw_rows = cur.fetchmany(100)
        rows = [
            {col: _json_safe(val) for col, val in zip(columns, row, strict=True)}
            for row in raw_rows
        ]
        return {"columns": columns, "row_count": len(rows), "rows": rows}


def _sign_body(body: bytes, secret: str | None) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if secret:
        digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Warroom-Signature-256"] = f"sha256={digest}"
    return headers


def create_chat_ui_app(
    *,
    warroom_url: str | None = None,
    vcs_url: str | None = None,
    logs_url: str | None = None,
    postgres_admin_dsn: str | None = None,
    postgres_readonly_dsn: str | None = None,
    postgres_query_fn: PostgresQueryFn | None = None,
    webhook_secret: str | None = None,
    api_auth_token: str | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create the FastAPI app serving the demo chat UI and direct sandbox inspectors."""
    target_url = (warroom_url or WARROOM_URL).rstrip("/")
    target_vcs_url = (vcs_url or DEMO_VCS_URL).rstrip("/")
    target_logs_url = (logs_url or DEMO_LOGS_URL).rstrip("/")
    resolved_admin_dsn = (
        DEMO_POSTGRES_ADMIN_DSN if postgres_admin_dsn is None else postgres_admin_dsn
    )
    resolved_readonly_dsn = (
        DEMO_POSTGRES_READONLY_DSN if postgres_readonly_dsn is None else postgres_readonly_dsn
    )
    run_pg_query = postgres_query_fn or _execute_postgres_readonly
    secret = CHAT_WEBHOOK_SECRET if webhook_secret is None else webhook_secret
    auth_token = API_AUTH_TOKEN if api_auth_token is None else api_auth_token
    auth_headers = {"Authorization": f"Bearer {auth_token}"} if auth_token else {}
    outbound_events: list[dict[str, Any]] = []

    app = FastAPI(title="incident-warroom-demo-chat")
    app.state.outbound_events = outbound_events

    def _client(base: str = target_url) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=base,
            timeout=130.0,
            transport=http_transport,
        )

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return HTML_PATH.read_text(encoding="utf-8")

    @app.get("/api/health")
    async def proxy_health() -> dict[str, Any]:
        async with _client() as client:
            resp = await client.get("/health")
            resp.raise_for_status()
            return dict(resp.json())

    @app.post("/api/send")
    async def send_message(payload: SendMessageBody) -> dict[str, Any]:
        webhook_payload = {
            "message_id": f"ui-{uuid.uuid4().hex[:8]}",
            "channel_id": "demo-warroom",
            "sender": payload.sender,
            "text": payload.text,
            "repository": payload.repository,
        }
        body = json.dumps(webhook_payload, sort_keys=True).encode("utf-8")
        async with _client() as client:
            resp = await client.post(
                "/webhooks/chat/webhook",
                content=body,
                headers=_sign_body(body, secret),
            )
            if resp.status_code >= 400:
                raise HTTPException(status_code=resp.status_code, detail=resp.json())
            return dict(resp.json())

    @app.post("/api/decision")
    async def decide(payload: DecisionBody) -> dict[str, Any]:
        async with _client() as client:
            resp = await client.post(
                f"/actions/{payload.action_id}/decision",
                json={
                    "actor": payload.actor,
                    "decision": payload.decision,
                    "platform": "webhook",
                },
                headers=auth_headers,
            )
            if resp.status_code >= 400:
                detail = resp.json() if resp.content else {"detail": resp.text}
                raise HTTPException(
                    status_code=resp.status_code,
                    detail=detail.get("detail", detail),
                )
            return dict(resp.json())

    @app.post("/outbound")
    async def receive_outbound(request: Request) -> dict[str, Any]:
        """Receive outbound JSON reports and status updates from `WebhookAdapter`."""
        event = await request.json()
        outbound_events.append(event)
        return {"ok": True, "message_id": f"ui-out-{len(outbound_events)}"}

    @app.get("/api/outbound")
    async def list_outbound() -> dict[str, Any]:
        return {"events": outbound_events}

    @app.get("/api/prs")
    async def list_demo_prs() -> dict[str, Any]:
        try:
            async with _client(target_vcs_url) as client:
                resp = await client.get("/prs", timeout=5.0)
                resp.raise_for_status()
                return dict(resp.json())
        except Exception:
            return {"pull_requests": []}

    @app.get("/api/actions")
    async def proxy_actions(incident_id: str | None = None, limit: int = 50) -> list[Any]:
        params: dict[str, Any] = {"limit": limit}
        if incident_id:
            params["incident_id"] = incident_id
        try:
            async with _client() as client:
                resp = await client.get(
                    "/actions", params=params, headers=auth_headers, timeout=10.0
                )
                resp.raise_for_status()
                data = resp.json()
                return list(data) if isinstance(data, list) else []
        except Exception:
            return []

    @app.get("/api/audit")
    async def proxy_audit(incident_id: str | None = None, limit: int = 100) -> list[Any]:
        params: dict[str, Any] = {"limit": limit}
        if incident_id:
            params["incident_id"] = incident_id
        try:
            async with _client() as client:
                resp = await client.get("/audit", params=params, headers=auth_headers, timeout=10.0)
                resp.raise_for_status()
                data = resp.json()
                return list(data) if isinstance(data, list) else []
        except Exception:
            return []

    @app.get("/api/metrics", response_class=PlainTextResponse)
    async def proxy_metrics() -> PlainTextResponse:
        """Proxy Prometheus exposition metrics from Warroom's `GET /metrics` endpoint."""
        try:
            async with _client() as client:
                resp = await client.get("/metrics", headers=auth_headers, timeout=10.0)
                resp.raise_for_status()
                return PlainTextResponse(content=resp.text, media_type=PROMETHEUS_CONTENT_TYPE)
        except Exception as exc:
            return PlainTextResponse(
                content=f"# Unable to scrape Warroom /metrics: {exc}\n",
                media_type=PROMETHEUS_CONTENT_TYPE,
            )

    @app.get("/api/inspect/logs")
    async def inspect_logs() -> dict[str, Any]:
        """Return raw demo server logs directly (bypassing MCP)."""
        try:
            async with _client(target_logs_url) as client:
                resp = await client.get("/inspect/logs", timeout=5.0)
                resp.raise_for_status()
                data = dict(resp.json())
                data["source"] = "direct-http"
                return data
        except Exception:
            return {
                "service": "checkout-service",
                "source": "embedded-fallback",
                "logs": DEMO_LOGS,
            }

    @app.get("/api/inspect/repo")
    async def inspect_repo() -> dict[str, Any]:
        """Return raw demo repository files and commits directly (bypassing MCP)."""
        try:
            async with _client(target_vcs_url) as client:
                resp = await client.get("/inspect/repo", timeout=5.0)
                resp.raise_for_status()
                data = dict(resp.json())
                data["source"] = "direct-http"
                return data
        except Exception:
            return {
                "owner": REPO_OWNER,
                "repo": REPO_NAME,
                "default_branch": "main",
                "source": "embedded-fallback",
                "commits": COMMITS,
                "files": dict(INITIAL_FILES),
            }

    @app.get("/api/inspect/postgres")
    async def inspect_postgres() -> dict[str, Any]:
        """Inspect live PostgreSQL views and raw tables directly (bypassing DB MCP)."""
        dsn = resolved_admin_dsn or resolved_readonly_dsn
        if not dsn:
            return {
                "connected": False,
                "database": "warroom_demo",
                "error": "Direct PostgreSQL DSN is not configured.",
                "relations": [],
            }

        relations: list[dict[str, Any]] = []
        try:
            for name, kind, accessible, description in INSPECTED_RELATIONS:
                try:
                    result = run_pg_query(dsn, f"SELECT * FROM {name} LIMIT 50")
                    relations.append(
                        {
                            "name": name,
                            "kind": kind,
                            "warroom_accessible": accessible,
                            "description": description,
                            "columns": result["columns"],
                            "rows": result["rows"],
                            "row_count": result["row_count"],
                            "error": None,
                        }
                    )
                except Exception as exc:
                    relations.append(
                        {
                            "name": name,
                            "kind": kind,
                            "warroom_accessible": accessible,
                            "description": description,
                            "columns": [],
                            "rows": [],
                            "row_count": 0,
                            "error": str(exc),
                        }
                    )
            return {
                "connected": True,
                "database": "warroom_demo",
                "host": "postgres:5432",
                "roles": ["warroom_readonly", "postgres"],
                "relations": relations,
            }
        except Exception as exc:
            return {
                "connected": False,
                "database": "warroom_demo",
                "error": str(exc),
                "relations": [],
            }

    @app.post("/api/inspect/postgres/query")
    async def query_postgres(payload: SqlQueryBody) -> dict[str, Any]:
        """Run a direct read-only SELECT against PostgreSQL as `warroom_readonly` or `postgres`."""
        try:
            clean_sql = validate_readonly_sql(payload.query)
        except UnsafeQueryError as exc:
            return {
                "ok": False,
                "role": payload.role,
                "query": payload.query,
                "error": f"Blocked by read-only SQL guard: {exc}",
            }

        dsn = (
            resolved_readonly_dsn
            if payload.role == "warroom_readonly"
            else (resolved_admin_dsn or resolved_readonly_dsn)
        )
        if not dsn:
            return {
                "ok": False,
                "role": payload.role,
                "query": clean_sql,
                "error": "Direct PostgreSQL DSN is not configured.",
            }

        try:
            result = run_pg_query(dsn, clean_sql)
            return {
                "ok": True,
                "role": payload.role,
                "query": clean_sql,
                "columns": result["columns"],
                "row_count": result["row_count"],
                "rows": result["rows"],
            }
        except Exception as exc:
            return {
                "ok": False,
                "role": payload.role,
                "query": clean_sql,
                "error": str(exc),
            }

    return app


app = create_chat_ui_app()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
