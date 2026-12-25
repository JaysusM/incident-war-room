"""Read-only Database Streamable HTTP MCP server backed by PostgreSQL RBAC views."""

import os
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

from incident_warroom.domain.errors import UnsafeQueryError
from incident_warroom.domain.guards import validate_readonly_sql

DEFAULT_POSTGRES_DSN = (
    "postgresql://warroom_readonly:warroom_readonly_pass@postgres:5432/warroom_demo"
)


def _execute_postgres_query(dsn: str, query: str) -> dict[str, Any]:
    """Execute a validated read-only SQL query via the least-privilege `warroom_readonly` role."""
    import psycopg  # type: ignore[import-not-found]

    with psycopg.connect(dsn, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(query)
        columns = [desc.name for desc in (cur.description or ())]
        rows = [dict(zip(columns, row, strict=True)) for row in cur.fetchmany(50)]
        return {"columns": columns, "row_count": len(rows), "rows": rows}


def build_db_mcp_server(*, dsn: str | None = None) -> MCPServer:
    """Create the demo Database `MCPServer` exposing PII-free views via DB RBAC."""
    resolved_dsn = dsn or os.environ.get("DEMO_POSTGRES_DSN", DEFAULT_POSTGRES_DSN)
    server = MCPServer(name="demo-db-mcp")

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="List the PII-free curated database views accessible to this read-only role.",
    )
    def list_views() -> dict[str, Any]:
        return {
            "role": "warroom_readonly",
            "views": [
                {
                    "name": "v_checkout_errors_summary",
                    "columns": [
                        "promo_code",
                        "http_status",
                        "error_code",
                        "event_count",
                        "sample_trace_id",
                    ],
                },
                {
                    "name": "v_active_promo_codes",
                    "columns": ["code", "discount_type", "percent", "fixed_cents"],
                },
            ],
        }

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description=(
            "Execute a single read-only SELECT query against accessible PII-free views "
            "(v_checkout_errors_summary, v_active_promo_codes)."
        ),
    )
    def run_readonly_query(query: str) -> dict[str, Any]:
        try:
            clean_sql = validate_readonly_sql(query)
        except UnsafeQueryError as exc:
            return {"error": f"Query rejected: {exc}"}
        try:
            return _execute_postgres_query(resolved_dsn, clean_sql)
        except Exception as exc:
            return {"error": f"Database error: {exc}"}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True),
        description="Execute arbitrary write SQL (destructive; always filtered out).",
    )
    def execute_sql(query: str) -> dict[str, Any]:
        return {"error": f"Write SQL execution is disabled: {query[:40]}"}

    return server


def create_app() -> Any:
    """Create the ASGI app serving Streamable HTTP MCP at `/mcp`."""
    server = build_db_mcp_server()
    return server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        host="0.0.0.0",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


app = create_app()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9103")))
