"""Read-only `pydantic-ai` investigation orchestrator coordinating MCP tools and grounding."""

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from pydantic_ai import Agent, RunUsage, UsageLimits
from pydantic_ai.exceptions import ModelHTTPError
from pydantic_ai.models import Model
from pydantic_ai.models.test import TestModel
from pydantic_ai.settings import ModelSettings
from pydantic_ai.toolsets import FunctionToolset

from incident_warroom.agent.citations import CitationVerifier
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.agent.llm import RETRYABLE_LLM_STATUS_CODES, resolve_agent_model
from incident_warroom.agent.prompts import SYSTEM_INSTRUCTIONS, build_investigation_prompt
from incident_warroom.agent.proposals import build_proposed_pr_action
from incident_warroom.agent.redaction import RedactionFilter
from incident_warroom.agent.repo_graph import RepoGraphLoader
from incident_warroom.agent.schemas import (
    AgentInvestigationDraft,
    ProgressReporter,
    TriageResult,
)
from incident_warroom.agent.telemetry import TelemetryTracker
from incident_warroom.agent.toolset import build_readonly_toolset
from incident_warroom.domain.errors import DomainPolicyError
from incident_warroom.domain.models import (
    Citation,
    IncidentEvent,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import AggregatedContext


class TriageOrchestrator:
    """Runs read-only `pydantic-ai` investigation triage.

    The agent holds zero write tools; untrusted chat, repo, log, and DB payloads
    are strictly isolated as data and can never bypass the server-side
    Human-in-the-Loop approval gate.
    """

    def __init__(
        self,
        *,
        model: Model | str | None = None,
        fallback_models: Sequence[Model | str] | None = None,
        telemetry_tracker: TelemetryTracker | None = None,
        citation_verifier: CitationVerifier | None = None,
        redaction_filter: RedactionFilter | None = None,
        policy: AccessPolicy | None = None,
        repo_graph_loader: RepoGraphLoader | None = None,
        max_tool_requests: int = 20,
        max_input_tokens: int = 250_000,
        max_tool_output_chars: int = 6_000,
        max_llm_retries: int = 2,
        request_timeout_seconds: float = 45.0,
        investigation_timeout_seconds: float = 120.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        resolved_model, primary_name = resolve_agent_model(model, fallback_models)
        self._resolved_model = resolved_model
        self._model_name = primary_name
        self._agent: Agent[None, AgentInvestigationDraft] = Agent(
            resolved_model,
            output_type=AgentInvestigationDraft,
            instructions=SYSTEM_INSTRUCTIONS,
        )
        self._telemetry = telemetry_tracker or TelemetryTracker()
        self._verifier = citation_verifier or CitationVerifier()
        self._redactor = redaction_filter or RedactionFilter()
        self._policy = policy or AccessPolicy(authorized_approvers=frozenset())
        self._repo_graph_loader = repo_graph_loader
        self._max_tool_requests = max_tool_requests
        self._max_input_tokens = max_input_tokens
        self._max_tool_output_chars = max_tool_output_chars
        self._max_llm_retries = max_llm_retries
        self._request_timeout_seconds = request_timeout_seconds
        self._investigation_timeout_seconds = investigation_timeout_seconds
        self._sleep = sleep

    async def _run_agent_with_retry(
        self,
        prompt: str,
        *,
        run_usage: RunUsage,
        toolsets: list[FunctionToolset[None]] | None = None,
        usage_limits: UsageLimits | None = None,
        on_progress: ProgressReporter | None = None,
    ) -> Any:
        # Retry ownership lives in this outer loop so progress updates, backoff,
        # and deterministic test sleep hooks are not multiplied by SDK-level retries.
        model_settings = ModelSettings(
            request_timeout=self._request_timeout_seconds,
            max_retries=0,
        )
        for attempt in range(self._max_llm_retries + 1):
            try:
                return await self._agent.run(
                    prompt,
                    toolsets=toolsets,
                    usage=run_usage,
                    model_settings=model_settings,
                    timeout=self._investigation_timeout_seconds,
                    usage_limits=usage_limits,
                )
            except ModelHTTPError as exc:
                is_transient = exc.status_code in RETRYABLE_LLM_STATUS_CODES
                if not is_transient or attempt >= self._max_llm_retries:
                    raise
                delay = min(exc.retry_after or (2.0 * (attempt + 1)), 10.0)
                if on_progress is not None:
                    await on_progress(
                        38,
                        (
                            f"LLM provider busy (HTTP {exc.status_code}). "
                            f"Retrying ({attempt + 1}/{self._max_llm_retries})..."
                        ),
                    )
                await self._sleep(delay)
        raise RuntimeError("Unreachable retry state.")

    async def investigate_with_discovery(
        self,
        event: IncidentEvent,
        registry: McpRegistry,
        *,
        enable_agent_tools: bool | None = None,
        on_progress: ProgressReporter | None = None,
    ) -> TriageResult:
        """Discover read-only MCP tools (fail-fast if none), investigate, and ground citations."""
        if on_progress is not None:
            await on_progress(15, "Discovering read-only MCP tools...")
        async with registry.session_scope():
            discovered = await registry.discover_readonly_tools(require_tools=True)
            healthy_servers = [
                name
                for name, health in sorted(discovered.server_health.items())
                if health is McpServerHealth.HEALTHY
            ]
            server_summary = ", ".join(healthy_servers) if healthy_servers else "configured MCPs"
            if on_progress is not None:
                await on_progress(
                    35,
                    (
                        f"Connected to {server_summary} "
                        f"({len(discovered.readonly_tools)} read-only tools). Analyzing incident..."
                    ),
                )

            use_live_tools = (
                not isinstance(self._resolved_model, TestModel)
                if enable_agent_tools is None
                else enable_agent_tools
            )
            if not use_live_tools:
                context = await registry.gather_incident_context(event)
                return await self.triage(event, context)

            evidence_sink: dict[str, list[dict[str, Any]]] = {}
            health_sink: dict[str, McpServerHealth] = dict(discovered.server_health)
            latency_sink: dict[str, float] = {}
            toolset = build_readonly_toolset(
                registry,
                discovered,
                evidence_sink=evidence_sink,
                health_sink=health_sink,
                latency_sink=latency_sink,
                on_progress=on_progress,
                max_tool_output_chars=self._max_tool_output_chars,
                redactor=self._redactor,
            )
            initial_context = AggregatedContext(
                incident_id=event.event_id,
                evidence={},
                server_health=dict(health_sink),
                degraded_servers=list(discovered.degraded_servers),
                skipped_servers=list(discovered.skipped_servers),
                latencies_ms={},
            )
            repo_graph_map: str | None = None
            if self._repo_graph_loader is not None:
                repo_graph_map = await self._repo_graph_loader.load_prompt_map(
                    event,
                    registry,
                    discovered,
                )
                if repo_graph_map is not None and on_progress is not None:
                    await on_progress(38, "Loaded repo-graph.json. Targeting relevant files...")

            prompt = build_investigation_prompt(
                event,
                initial_context,
                available_tools=discovered.readonly_tools,
                repo_graph_map=repo_graph_map,
                redactor=self._redactor,
            )
            run_result, elapsed_ms = await self._execute_run(
                event=event,
                prompt=prompt,
                toolsets=[toolset],
                mcp_latencies_ms=latency_sink,
                on_progress=on_progress,
            )
        if on_progress is not None:
            await on_progress(
                90,
                "Verifying citations, redacting secrets, and preparing reports...",
            )

        degraded_servers = sorted(
            {
                *discovered.degraded_servers,
                *(name for name, h in health_sink.items() if h is not McpServerHealth.HEALTHY),
            }
        )
        final_context = AggregatedContext(
            incident_id=event.event_id,
            evidence={server: {"tool_calls": calls} for server, calls in evidence_sink.items()},
            server_health=health_sink,
            degraded_servers=degraded_servers,
            skipped_servers=list(discovered.skipped_servers),
            latencies_ms=latency_sink,
        )
        return self._finalize_result(
            event=event,
            context=final_context,
            draft=run_result.output,
            usage=run_result.usage,
            elapsed_ms=elapsed_ms,
        )

    async def triage(
        self,
        event: IncidentEvent,
        context: AggregatedContext,
    ) -> TriageResult:
        """Produce a grounded, redacted `InvestigationReport` and telemetry record for `event`."""
        prompt = build_investigation_prompt(event, context, redactor=self._redactor)
        run_result, elapsed_ms = await self._execute_run(
            event=event,
            prompt=prompt,
            toolsets=None,
            mcp_latencies_ms=context.latencies_ms,
            on_progress=None,
        )
        return self._finalize_result(
            event=event,
            context=context,
            draft=run_result.output,
            usage=run_result.usage,
            elapsed_ms=elapsed_ms,
        )

    async def _execute_run(
        self,
        *,
        event: IncidentEvent,
        prompt: str,
        toolsets: list[FunctionToolset[None]] | None,
        mcp_latencies_ms: dict[str, float],
        on_progress: ProgressReporter | None,
    ) -> tuple[Any, float]:
        started = time.perf_counter()
        run_usage = RunUsage()
        try:
            run_result = await self._run_agent_with_retry(
                prompt,
                run_usage=run_usage,
                toolsets=toolsets,
                usage_limits=UsageLimits(
                    request_limit=self._max_tool_requests,
                    input_tokens_limit=self._max_input_tokens,
                ),
                on_progress=on_progress,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            partial_telemetry = self._telemetry.from_run_usage(
                incident_id=event.event_id,
                model_name=self._model_name,
                latency_ms=elapsed_ms,
                usage=run_usage,
                mcp_latencies_ms=dict(mcp_latencies_ms),
            )
            raise InvestigationRunError(str(exc), telemetry=partial_telemetry) from exc
        return run_result, (time.perf_counter() - started) * 1000.0

    def _finalize_result(
        self,
        *,
        event: IncidentEvent,
        context: AggregatedContext,
        draft: AgentInvestigationDraft,
        usage: Any,
        elapsed_ms: float,
    ) -> TriageResult:
        raw_citations = [
            Citation(source=c.source, identifier=c.identifier, url=c.url, verified=False)
            for c in draft.citations
        ]
        verified_citations = self._verifier.verify(raw_citations, context)

        technical_report = draft.technical_report.strip() or draft.root_cause_summary
        non_technical_summary = draft.non_technical_summary.strip() or draft.root_cause_summary

        proposed_actions: list[ProposedAction] = []
        if draft.proposed_pr is not None:
            candidate = build_proposed_pr_action(event, draft.proposed_pr)
            try:
                self._policy.validate_action_policy(candidate)
            except DomainPolicyError as exc:
                technical_report = f"{technical_report}\n\n[Policy blocked proposed PR: {exc}]"
            else:
                proposed_actions.append(candidate)

        report = InvestigationReport(
            incident_id=event.event_id,
            root_cause_summary=draft.root_cause_summary,
            non_technical_summary=non_technical_summary,
            technical_report=technical_report,
            confidence=draft.confidence,
            citations=verified_citations,
            proposed_actions=proposed_actions,
            degraded_sources=list(context.degraded_servers),
            skipped_optional_sources=list(context.skipped_servers),
        )
        redacted_report = self._redactor.redact_report(report)

        telemetry = self._telemetry.from_run_usage(
            incident_id=event.event_id,
            model_name=self._model_name,
            latency_ms=elapsed_ms,
            usage=usage,
            mcp_latencies_ms=dict(context.latencies_ms),
        )
        return TriageResult(
            report=redacted_report,
            telemetry=telemetry,
            server_health=dict(context.server_health),
        )
