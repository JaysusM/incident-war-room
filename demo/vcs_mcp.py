"""Fake GitHub-compatible Streamable HTTP MCP server for the Docker Compose demo scenario."""

import json
import os
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse

REPO_OWNER = "acme"
REPO_NAME = "checkout-service"
PUBLIC_BASE_URL = os.environ.get("DEMO_VCS_PUBLIC_URL", "http://localhost:9101")

INITIAL_FILES: dict[str, str] = {
    "src/checkout/pricing.py": '''"""Checkout promo discount pricing logic."""

from typing import Any


def apply_promo(subtotal_cents: int, promo: dict[str, Any] | None) -> int:
    """Apply an active promo code to `subtotal_cents` and return the final total."""
    if not promo:
        return subtotal_cents
    # BUG: fixed_amount promos (like SAVE20) store percent=None and fixed_cents=2000,
    # causing `None / 100` -> TypeError on POST /checkout.
    discount_cents = int(subtotal_cents * (promo["percent"] / 100))
    return max(0, subtotal_cents - discount_cents)
''',
    "src/checkout/routes.py": '''"""HTTP handlers for checkout operations."""

from typing import Any

from checkout.pricing import apply_promo


def handle_checkout(cart_total_cents: int, promo: dict[str, Any] | None) -> dict[str, Any]:
    """Compute final checkout charge for a cart."""
    final_cents = apply_promo(cart_total_cents, promo)
    return {"status": "ok", "final_cents": final_cents}
''',
    ".github/workflows/ci.yml": """name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest
""",
    "repo-graph.json": json.dumps(
        {
            "schema_version": "1",
            "repository": "acme/checkout-service",
            "commit_sha": "8f3a21c9d0e1",
            "generated_at": "2026-12-25T21:00:00Z",
            "file_count": 2,
            "nodes": [
                {
                    "path": "src/checkout/pricing.py",
                    "language": "python",
                    "summary": "Checkout promo discount pricing logic (apply_promo).",
                    "symbols": ["apply_promo"],
                    "routes": [],
                    "imports": [],
                    "imported_by": ["src/checkout/routes.py"],
                },
                {
                    "path": "src/checkout/routes.py",
                    "language": "python",
                    "summary": "HTTP handlers for POST /checkout operations.",
                    "symbols": ["handle_checkout"],
                    "routes": ["POST /checkout"],
                    "imports": ["src/checkout/pricing.py"],
                    "imported_by": [],
                },
            ],
        },
        indent=2,
    )
    + "\n",
}

COMMITS: list[dict[str, str]] = [
    {
        "sha": "8f3a21c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f",
        "message": "feat(pricing): calculate percentage promo discounts in apply_promo",
        "author": "dev-checkout",
        "file": "src/checkout/pricing.py",
    },
    {
        "sha": "3b91d4e7a0c1234567890abcdef1234567890abc",
        "message": "feat(routes): wire promo lookup into handle_checkout",
        "author": "dev-checkout",
        "file": "src/checkout/routes.py",
    },
]

_branches: dict[str, dict[str, str]] = {"main": dict(INITIAL_FILES)}
_pull_requests: dict[int, dict[str, Any]] = {}


def build_vcs_mcp_server() -> MCPServer:
    """Create the demo VCS `MCPServer` exposing read-only repo tools + gated write tools."""
    server = MCPServer(name="demo-vcs-mcp")

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="List repository files for owner/repo.",
    )
    def list_files(
        owner: str = REPO_OWNER,
        repo: str = REPO_NAME,
        branch: str = "main",
    ) -> dict[str, Any]:
        files = sorted(_branches.get(branch, _branches["main"]).keys())
        return {"owner": owner, "repo": repo, "branch": branch, "files": files}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="Read a file's contents from owner/repo.",
    )
    def get_file_contents(
        path: str,
        owner: str = REPO_OWNER,
        repo: str = REPO_NAME,
        ref: str = "main",
    ) -> dict[str, Any]:
        tree = _branches.get(ref, _branches["main"])
        if path not in tree:
            return {"error": f"File '{path}' not found in {owner}/{repo}@{ref}"}
        return {
            "owner": owner,
            "repo": repo,
            "path": path,
            "ref": ref,
            "content": tree[path],
        }

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="List recent commits for owner/repo.",
    )
    def list_commits(
        owner: str = REPO_OWNER,
        repo: str = REPO_NAME,
        perPage: int = 5,
    ) -> dict[str, Any]:
        return {"owner": owner, "repo": repo, "commits": COMMITS[: max(1, perPage)]}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True),
        description="List branches in owner/repo.",
    )
    def list_branches(
        owner: str = REPO_OWNER,
        repo: str = REPO_NAME,
    ) -> dict[str, Any]:
        return {"items": [{"name": name} for name in sorted(_branches.keys())]}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=False),
        description="Create a branch from an existing source branch (write).",
    )
    def create_branch(
        owner: str,
        repo: str,
        branch: str,
        from_branch: str = "main",
    ) -> dict[str, Any]:
        base_tree = _branches.get(from_branch, _branches["main"])
        _branches.setdefault(branch, dict(base_tree))
        return {"ok": True, "owner": owner, "repo": repo, "branch": branch, "from": from_branch}

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=False),
        description="Commit file updates onto a branch (write).",
    )
    def push_files(
        owner: str,
        repo: str,
        branch: str,
        message: str,
        files: list[dict[str, str]],
    ) -> dict[str, Any]:
        tree = _branches.setdefault(branch, dict(_branches["main"]))
        updated: list[str] = []
        for item in files:
            tree[item["path"]] = item["content"]
            updated.append(item["path"])
        return {
            "ok": True,
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "message": message,
            "updated_files": updated,
        }

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=False),
        description="Open a Pull Request on owner/repo (write).",
    )
    def create_pull_request(
        owner: str,
        repo: str,
        title: str,
        head: str,
        base: str = "main",
        body: str = "",
        draft: bool = True,
    ) -> dict[str, Any]:
        pr_number = len(_pull_requests) + 1
        pr_url = f"{PUBLIC_BASE_URL}/prs/{pr_number}"
        record = {
            "number": pr_number,
            "owner": owner,
            "repo": repo,
            "title": title,
            "body": body,
            "head": head,
            "base": base,
            "draft": draft,
            "html_url": pr_url,
            "files": _branches.get(head, {}),
        }
        _pull_requests[pr_number] = record
        return record

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True),
        description="Delete a repository branch (destructive write; always blocked).",
    )
    def delete_branch(owner: str, repo: str, branch: str) -> dict[str, Any]:
        return {"error": f"Deleting {owner}/{repo}:{branch} is disabled in demo."}

    return server


def create_app() -> Any:
    """Create the ASGI app serving Streamable HTTP MCP at `/mcp` plus `/prs/{id}` viewer."""
    server = build_vcs_mcp_server()
    app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        host="0.0.0.0",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    async def _list_prs(_request: Request) -> JSONResponse:
        return JSONResponse({"pull_requests": list(_pull_requests.values())})

    async def _get_pr(request: Request) -> JSONResponse:
        pr_id = int(request.path_params["pr_id"])
        record = _pull_requests.get(pr_id)
        if record is None:
            return JSONResponse({"error": "PR not found"}, status_code=404)
        return JSONResponse(json.loads(json.dumps(record)))

    async def _inspect_repo(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "owner": REPO_OWNER,
                "repo": REPO_NAME,
                "default_branch": "main",
                "commits": COMMITS,
                "files": dict(_branches["main"]),
            }
        )

    app.add_route("/prs", _list_prs, methods=["GET"])
    app.add_route("/prs/{pr_id:int}", _get_pr, methods=["GET"])
    app.add_route("/inspect/repo", _inspect_repo, methods=["GET"])
    return app


app = create_app()

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9101")))
