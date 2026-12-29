"""Integration tests verifying the Docker Compose demo MCP servers and webhook chat UI."""

import sys
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from demo.chat_ui import create_chat_ui_app  # noqa: E402
from demo.db_mcp import build_db_mcp_server  # noqa: E402
from demo.logs_mcp import build_logs_mcp_server  # noqa: E402
from demo.vcs_mcp import build_vcs_mcp_server  # noqa: E402
from pydantic import SecretStr  # noqa: E402

from incident_warroom.api.app import build_default_container, create_app  # noqa: E402
from incident_warroom.config import RuntimeMode, Settings  # noqa: E402
from incident_warroom.domain.models import ActionRisk, McpToolDescriptor  # noqa: E402
from incident_warroom.domain.policy import AccessPolicy  # noqa: E402


async def test_demo_mcp_servers_expose_verified_readonly_and_blocked_write_tools() -> None:
    """All 3 demo MCP servers expose read-only tools and properly annotate write tools."""
    policy = AccessPolicy(authorized_approvers=frozenset())

    vcs_tools = await build_vcs_mcp_server().list_tools()
    logs_tools = await build_logs_mcp_server().list_tools()
    db_tools = await build_db_mcp_server().list_tools()

    def _classify(server: str, tools: list[object]) -> tuple[set[str], set[str]]:
        readonly: set[str] = set()
        writes: set[str] = set()
        for tool in tools:
            ann = getattr(tool, "annotations", None)
            descriptor = McpToolDescriptor(
                server=server,
                name=getattr(tool, "name", ""),
                description=getattr(tool, "description", "") or "",
                read_only_hint=None if ann is None else ann.read_only_hint,
                destructive_hint=None if ann is None else ann.destructive_hint,
            )
            if policy.classify_discovered_tool(descriptor) is ActionRisk.READ:
                readonly.add(descriptor.name)
            else:
                writes.add(descriptor.name)
        return readonly, writes

    vcs_ro, vcs_wr = _classify("github", list(vcs_tools))
    assert {"list_files", "get_file_contents", "list_commits", "list_branches"} <= vcs_ro
    assert {"create_branch", "push_files", "create_pull_request", "delete_branch"} <= vcs_wr

    logs_ro, logs_wr = _classify("server_logs", list(logs_tools))
    assert {"query_logs", "get_trace"} <= logs_ro
    assert "purge_logs" in logs_wr

    db_ro, db_wr = _classify("database", list(db_tools))
    assert {"list_views", "run_readonly_query"} <= db_ro
    assert "execute_sql" in db_wr


async def test_demo_chat_ui_end_to_end_webhook_and_rbac_flow(tmp_path: Path) -> None:
    """Demo chat UI signs webhooks, triggers investigation, and enforces RBAC on decisions."""
    secret = "demo-webhook-secret"
    api_token = "demo-api-token"
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "demo.db",
        authorized_approvers="webhook:lead-dev",
        chat_webhook_secret=SecretStr(secret),
        api_auth_token=SecretStr(api_token),
    )
    warroom_app = create_app(settings=settings, container=build_default_container(settings))
    chat_ui_app = create_chat_ui_app(
        warroom_url="http://warroom",
        webhook_secret=secret,
        api_auth_token=api_token,
        http_transport=httpx.ASGITransport(app=warroom_app),
    )

    async with (
        warroom_app.router.lifespan_context(warroom_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=chat_ui_app),
            base_url="http://chat-ui",
        ) as client,
    ):
        page = await client.get("/")
        assert page.status_code == 200
        assert "Incident Warroom" in page.text

        health = await client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        send_resp = await client.post(
            "/api/send",
            json={
                "sender": "webhook:lead-dev",
                "text": "Checkout 500 on SAVE20 promo in acme/checkout-service",
                "repository": "acme/checkout-service",
            },
        )
        assert send_resp.status_code == 200
        action_id = send_resp.json()["pending_action_ids"][0]

        # Unauthorized intern is denied (403)
        denied = await client.post(
            "/api/decision",
            json={"action_id": action_id, "actor": "webhook:intern", "decision": "approve"},
        )
        assert denied.status_code == 403

        # Authorized lead-dev succeeds (200 -> executed)
        approved = await client.post(
            "/api/decision",
            json={"action_id": action_id, "actor": "webhook:lead-dev", "decision": "approve"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "executed"

        # Demo UI proxies read-only /api/actions and /api/audit from Warroom
        actions_resp = await client.get("/api/actions")
        assert actions_resp.status_code == 200
        assert any(a["action_id"] == action_id for a in actions_resp.json())

        audit_resp = await client.get("/api/audit")
        assert audit_resp.status_code == 200
        audit_events = [e["event_type"] for e in audit_resp.json()]
        assert "approval_denied" in audit_events
        assert "action_executed" in audit_events

        metrics_resp = await client.get("/api/metrics")
        assert metrics_resp.status_code == 200
        assert "text/plain" in metrics_resp.headers["content-type"]
        assert (
            'warroom_investigations_total{outcome="completed",source="chat"} 1' in metrics_resp.text
        )
        assert 'warroom_actions_total{event="denied"} 1' in metrics_resp.text
        assert 'warroom_actions_total{event="executed"} 1' in metrics_resp.text


async def test_demo_chat_ui_direct_non_mcp_inspectors_and_sql_guard() -> None:
    """Direct UI inspectors expose raw logs, repo source, and Postgres RBAC without MCP."""

    def _fake_pg(dsn: str, sql: str) -> dict[str, object]:
        if "warroom_readonly" in dsn and "raw_customers" in sql:
            raise PermissionError("permission denied for table raw_customers")
        if "v_active_promo_codes" in sql:
            return {
                "columns": ["code", "discount_type", "percent", "fixed_cents"],
                "row_count": 1,
                "rows": [
                    {
                        "code": "SAVE20",
                        "discount_type": "fixed_amount",
                        "percent": None,
                        "fixed_cents": 2000,
                    }
                ],
            }
        return {
            "columns": ["promo_code", "http_status", "event_count"],
            "row_count": 1,
            "rows": [{"promo_code": "SAVE20", "http_status": 500, "event_count": 4}],
        }

    chat_ui_app = create_chat_ui_app(
        warroom_url="http://warroom",
        postgres_admin_dsn="postgresql://postgres@localhost/warroom_demo",
        postgres_readonly_dsn="postgresql://warroom_readonly@localhost/warroom_demo",
        postgres_query_fn=_fake_pg,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=chat_ui_app),
        base_url="http://chat-ui",
    ) as client:
        logs = await client.get("/api/inspect/logs")
        assert logs.status_code == 200
        assert any(entry["trace_id"] == "trace-checkout-9f41a" for entry in logs.json()["logs"])

        repo = await client.get("/api/inspect/repo")
        assert repo.status_code == 200
        assert "src/checkout/pricing.py" in repo.json()["files"]

        pg = await client.get("/api/inspect/postgres")
        assert pg.status_code == 200
        pg_body = pg.json()
        assert pg_body["connected"] is True
        rel_names = [r["name"] for r in pg_body["relations"]]
        assert "v_checkout_errors_summary" in rel_names
        assert "raw_customers" in rel_names

        # Bot role denied on raw_customers, allowed on curated view
        denied = await client.post(
            "/api/inspect/postgres/query",
            json={"query": "SELECT * FROM raw_customers", "role": "warroom_readonly"},
        )
        assert denied.status_code == 200
        assert denied.json()["ok"] is False
        assert "permission denied" in denied.json()["error"]

        allowed = await client.post(
            "/api/inspect/postgres/query",
            json={"query": "SELECT * FROM v_active_promo_codes", "role": "warroom_readonly"},
        )
        assert allowed.status_code == 200
        assert allowed.json()["ok"] is True
        assert allowed.json()["rows"][0]["code"] == "SAVE20"

        # Mutating SQL is always rejected by the read-only guard even as postgres observer
        blocked = await client.post(
            "/api/inspect/postgres/query",
            json={"query": "DROP TABLE raw_customers", "role": "postgres"},
        )
        assert blocked.status_code == 200
        assert blocked.json()["ok"] is False
        assert "Blocked by read-only SQL guard" in blocked.json()["error"]
