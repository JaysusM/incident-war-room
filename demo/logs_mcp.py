"""Fake Server Logs Streamable HTTP MCP server for the Docker Compose demo scenario."""

import os
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse

DEMO_LOGS: list[dict[str, str]] = [
    {
        "timestamp": "2026-12-25T21:10:02Z",
        "service": "checkout-service",
        "level": "INFO",
        "trace_id": "trace-checkout-9f400",
        "message": "POST /checkout promo=WELCOME10 subtotal=8500 final=7650 status=200",
    },
    {
        "timestamp": "2026-12-25T21:14:18Z",
        "service": "checkout-service",
        "level": "ERROR",
        "trace_id": "trace-checkout-9f41a",
        "message": (
            "POST /checkout promo=SAVE20 status=500 error=PRICING_TYPE_ERROR "
            "TypeError: unsupported operand type(s) for /: 'NoneType' and 'int' "
            "at src/checkout/pricing.py:12 (commit 8f3a21c)"
        ),
    },
    {
        "timestamp": "2026-12-25T21:14:21Z",
        "service": "checkout-service",
        "level": "WARN",
        "trace_id": "trace-checkout-9f41b",
        "message": (
            "Checkout retry failed for promo=SAVE20 customer=alice.smith@acme.test "
            "Authorization: Bearer sk_live_demo_secret_9876543210"
        ),
    },
    {
        "timestamp": "2026-12-25T21:15:09Z",
        "service": "checkout-service",
        "level": "ERROR",
        "trace_id": "trace-checkout-9f41c",
        "message": (
            "POST /checkout promo=SAVE20 status=500 TypeError in apply_promo "
            "(promo={'code': 'SAVE20', 'discount_type': 'fixed_amount', 'percent': None})"
        ),
    },
]


def build_logs_mcp_server() -> MCPServer:
    """Create the demo Server Logs `MCPServer` with read-only log queries + blocked purge tool."""
    server = MCPServer(name="demo-logs-mcp")

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="Search structured server logs by service, level, or substring query.",
    )
    def query_logs(
        service: str = "",
        query: str = "",
        level: str = "",
    ) -> dict[str, Any]:
        svc = service.strip().lower()
        q = query.strip().lower()
        lvl = level.strip().upper()
        matched = [
            entry
            for entry in DEMO_LOGS
            if (not svc or svc in entry["service"].lower())
            and (not lvl or entry["level"] == lvl)
            and (not q or q in entry["message"].lower() or q in entry["trace_id"].lower())
        ]
        return {"count": len(matched), "logs": matched}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="Fetch log entries for a specific trace_id.",
    )
    def get_trace(trace_id: str) -> dict[str, Any]:
        matched = [entry for entry in DEMO_LOGS if entry["trace_id"] == trace_id.strip()]
        return {"trace_id": trace_id, "logs": matched}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True),
        description="Delete historical logs (destructive; always filtered out).",
    )
    def purge_logs(before_date: str) -> dict[str, Any]:
        return {"error": f"Purging logs before {before_date} is forbidden."}

    return server


def create_app() -> Any:
    """Create the ASGI app serving Streamable HTTP MCP at `/mcp` plus `/inspect/logs`."""
    server = build_logs_mcp_server()
    app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        host="0.0.0.0",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    async def _inspect_logs(_request: Request) -> JSONResponse:
        return JSONResponse({"service": "checkout-service", "logs": DEMO_LOGS})

    app.add_route("/inspect/logs", _inspect_logs, methods=["GET"])
    return app


app = create_app()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9102")))
