"""Unit tests for optional `repo-graph.json` pre-checking, slicing, caching, and CI generation."""

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from incident_warroom.agent.repo_graph import RepoGraphLoader, format_repo_graph_for_prompt
from incident_warroom.agent.schemas import AgentInvestigationDraft
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.domain.errors import ProtectedPathError
from incident_warroom.domain.guards import validate_pr_paths
from incident_warroom.domain.models import IncidentEvent, IncidentSource, McpToolDescriptor
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import McpServerName


def _sample_event(
    *,
    title: str = "Checkout 500 on SAVE20",
    summary: str = "POST /checkout fails in apply_promo when SAVE20 is used",
    repository: str | None = "acme/checkout-service",
) -> IncidentEvent:
    return IncidentEvent(
        event_id="inc-graph-1",
        source=IncidentSource.CHAT,
        title=title,
        summary=summary,
        service="checkout-service",
        repository=repository,
    )


def test_repo_graph_and_warroom_paths_are_protected_from_bot_prs() -> None:
    """Bot-proposed PRs must never modify `repo-graph.json` or `.warroom/*`."""
    with pytest.raises(ProtectedPathError):
        validate_pr_paths(["repo-graph.json"])
    with pytest.raises(ProtectedPathError):
        validate_pr_paths([".warroom/repo-graph.json"])


def test_format_repo_graph_ranks_relevant_nodes_with_neighbors_and_bounds_size() -> None:
    """Large graphs are ranked by incident keywords, include 1-hop imports, and stay bounded."""
    nodes: list[dict[str, Any]] = [
        {
            "path": f"src/unrelated/mod_{idx:02d}.py",
            "language": "python",
            "summary": f"Unrelated module {idx}",
            "symbols": [f"helper_{idx}"],
            "imports": [],
            "imported_by": [],
        }
        for idx in range(30)
    ]
    nodes.append(
        {
            "path": "src/checkout/pricing.py",
            "language": "python",
            "summary": "Promo discount calculator",
            "symbols": ["apply_promo"],
            "imports": ["src/checkout/promo_rules.py"],
            "imported_by": ["src/checkout/routes.py"],
        }
    )
    nodes.append(
        {
            "path": "src/checkout/promo_rules.py",
            "language": "python",
            "summary": "Promo rule lookup",
            "symbols": ["load_rule"],
            "imports": [],
            "imported_by": ["src/checkout/pricing.py"],
        }
    )
    nodes.append(
        {
            "path": "src/checkout/routes.py",
            "language": "python",
            "summary": "HTTP endpoints",
            "symbols": ["handle_checkout"],
            "routes": ["POST /checkout"],
            "imports": ["src/checkout/pricing.py"],
            "imported_by": [],
        }
    )
    raw = json.dumps(
        {
            "schema_version": "1",
            "repository": "acme/checkout-service",
            "commit_sha": "8f3a21c9d0e1",
            "nodes": nodes,
        }
    )

    formatted = format_repo_graph_for_prompt(
        raw,
        _sample_event(),
        max_chars=1_800,
        max_nodes=8,
    )
    assert formatted is not None
    assert "src/checkout/pricing.py" in formatted
    assert "src/checkout/promo_rules.py" in formatted
    assert "src/checkout/routes.py" in formatted
    assert len(formatted) <= 1_860

    # Custom non-node JSON formats also serialize and redact cleanly
    custom = format_repo_graph_for_prompt(
        json.dumps({"modules": ["pricing.py"], "note": "contact admin@acme.test"}),
        _sample_event(),
        max_chars=500,
    )
    assert custom is not None
    assert "pricing.py" in custom
    assert "admin@acme.test" not in custom


async def test_repo_graph_loader_prechecks_caches_and_injects_into_turn_1() -> None:
    """`TriageOrchestrator` pre-fetches `repo-graph.json`, caches it, and injects into Turn 1."""
    graph_json = json.dumps(
        {
            "schema_version": "1",
            "repository": "acme/checkout-service",
            "commit_sha": "8f3a21c",
            "nodes": [
                {
                    "path": "src/checkout/pricing.py",
                    "language": "python",
                    "summary": "Discount calculator",
                    "symbols": ["apply_promo"],
                    "imports": [],
                }
            ],
        }
    )
    github = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        tools=[
            McpToolDescriptor(
                server="github",
                name="get_file_contents",
                description="Read a repository file",
                input_schema={
                    "type": "object",
                    "properties": {
                        "owner": {"type": "string"},
                        "repo": {"type": "string"},
                        "path": {"type": "string"},
                    },
                    "required": ["owner", "repo", "path"],
                },
                read_only_hint=True,
            ),
        ],
        fixture_data={"tools": {"get_file_contents": {"content": graph_json}}},
    )
    registry = McpRegistry({McpServerName.GITHUB: github})

    now = [100.0]
    loader = RepoGraphLoader(
        graph_path="repo-graph.json",
        cache_ttl_seconds=60.0,
        clock=lambda: now[0],
    )

    seen_prompts: list[str] = []

    def _model_fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen_prompts.append(str(messages[0]))
        output_tool = info.output_tools[0].name
        draft = AgentInvestigationDraft(
            root_cause_summary="Located src/checkout/pricing.py via repo graph.",
            non_technical_summary="Found checkout discount issue quickly.",
            technical_report="Used repo-graph.json to target src/checkout/pricing.py.",
            confidence=0.85,
        )
        return ModelResponse(parts=[ToolCallPart(output_tool, draft.model_dump())])

    orchestrator = TriageOrchestrator(
        model=FunctionModel(_model_fn),
        repo_graph_loader=loader,
    )

    await orchestrator.investigate_with_discovery(_sample_event(), registry)
    assert len(github.tool_calls) == 1
    assert github.tool_calls[0].arguments == {
        "owner": "acme",
        "repo": "checkout-service",
        "path": "repo-graph.json",
    }
    assert '<untrusted_data source="repo_graph">' in seen_prompts[0]
    assert "src/checkout/pricing.py" in seen_prompts[0]

    # Second call within TTL hits in-memory cache (no additional MCP call)
    now[0] = 130.0
    await orchestrator.investigate_with_discovery(_sample_event(), registry)
    assert len(github.tool_calls) == 1

    # After TTL expires, loader re-fetches
    now[0] = 200.0
    await orchestrator.investigate_with_discovery(_sample_event(), registry)
    assert len(github.tool_calls) == 2


async def test_repo_graph_loader_degrades_silently_when_file_missing() -> None:
    """Missing `repo-graph.json` falls back silently without blocking investigation."""
    github = OfflineFakeMcpServer(
        McpServerName.GITHUB,
        tools=[
            McpToolDescriptor(
                server="github",
                name="get_file_contents",
                input_schema={
                    "type": "object",
                    "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}},
                },
                read_only_hint=True,
            )
        ],
        fixture_data={
            "tools": {"get_file_contents": {"error": "File 'repo-graph.json' not found"}}
        },
    )
    registry = McpRegistry({McpServerName.GITHUB: github})
    discovered = await registry.discover_readonly_tools(require_tools=True)

    loader = RepoGraphLoader()
    result = await loader.load_prompt_map(_sample_event(), registry, discovered)
    assert result is None


def test_ci_example_generator_script_builds_valid_graph(tmp_path: Path) -> None:
    """Standalone `scripts/generate_repo_graph.py` extracts Python, TS, and SQL graph nodes."""
    (tmp_path / "src" / "app").mkdir(parents=True)
    (tmp_path / "src" / "app" / "pricing.py").write_text(
        '"""Pricing logic."""\n\ndef apply_promo(x: int) -> int:\n    return x\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "routes.py").write_text(
        '"""HTTP routes."""\nfrom app.pricing import apply_promo\n\n'
        '@app.post("/checkout")\ndef checkout() -> int:\n    return apply_promo(1)\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "web.ts").write_text(
        "// Frontend helper\nexport function formatPrice(n: number) { return String(n); }\n",
        encoding="utf-8",
    )
    (tmp_path / "schema.sql").write_text(
        "CREATE VIEW v_checkout_errors AS SELECT 1;\n",
        encoding="utf-8",
    )

    script_path = Path(__file__).resolve().parents[2] / "scripts" / "generate_repo_graph.py"
    spec = importlib.util.spec_from_file_location("generate_repo_graph", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    graph: dict[str, Any] = module.build_repo_graph(tmp_path, repository="acme/test")
    assert graph["schema_version"] == "1"
    assert graph["repository"] == "acme/test"
    by_path = {n["path"]: n for n in graph["nodes"]}

    assert "apply_promo" in by_path["src/app/pricing.py"]["symbols"]
    assert "src/app/routes.py" in by_path["src/app/pricing.py"]["imported_by"]
    assert "src/app/pricing.py" in by_path["src/app/routes.py"]["imports"]
    assert "POST /checkout" in by_path["src/app/routes.py"]["routes"]
    assert "formatPrice" in by_path["src/web.ts"]["symbols"]
    assert "v_checkout_errors" in by_path["schema.sql"]["symbols"]
