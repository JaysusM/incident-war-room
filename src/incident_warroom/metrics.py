"""Zero-dependency Prometheus metrics collector for investigations, LLM spend, and MCP health."""

from collections import Counter
from collections.abc import Mapping
from typing import Final

from incident_warroom.agent.schemas import TriageTelemetry
from incident_warroom.domain.models import McpServerHealth
from incident_warroom.mcp.schemas import CutoffState

PROMETHEUS_CONTENT_TYPE: Final[str] = "text/plain; version=0.0.4; charset=utf-8"

_CUTOFF_STATE_VALUE: Final[Mapping[CutoffState, int]] = {
    CutoffState.CLOSED: 0,
    CutoffState.OPEN: 1,
    CutoffState.HALF_OPEN: 2,
}


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: Mapping[str, str]) -> str:
    if not labels:
        return ""
    pairs = ",".join(f'{k}="{_escape_label(v)}"' for k, v in sorted(labels.items()))
    return f"{{{pairs}}}"


class MetricsCollector:
    """In-memory counter and gauge registry rendering standard Prometheus text exposition."""

    def __init__(self) -> None:
        self._investigations: Counter[tuple[str, str]] = Counter()
        self._investigation_duration_seconds_sum: float = 0.0
        self._investigation_duration_seconds_count: int = 0
        self._llm_tokens: Counter[tuple[str, str]] = Counter()
        self._llm_cost_usd: dict[str, float] = {}
        self._mcp_health_observations: Counter[tuple[str, str]] = Counter()
        self._action_events: Counter[str] = Counter()

    def record_investigation(
        self,
        *,
        source: str,
        outcome: str,
        telemetry: TriageTelemetry | None = None,
        server_health: Mapping[str, McpServerHealth] | None = None,
    ) -> None:
        """Record a completed or failed investigation along with LLM usage and MCP health."""
        self._investigations[(source, outcome)] += 1
        if telemetry is not None:
            self._investigation_duration_seconds_sum += max(0.0, telemetry.latency_ms / 1000.0)
            self._investigation_duration_seconds_count += 1
            if telemetry.input_tokens > 0:
                self._llm_tokens[(telemetry.model_name, "input")] += telemetry.input_tokens
            if telemetry.output_tokens > 0:
                self._llm_tokens[(telemetry.model_name, "output")] += telemetry.output_tokens
            if telemetry.estimated_cost_usd > 0.0:
                self._llm_cost_usd[telemetry.model_name] = (
                    self._llm_cost_usd.get(telemetry.model_name, 0.0) + telemetry.estimated_cost_usd
                )
        if server_health is not None:
            for server, health in server_health.items():
                self._mcp_health_observations[(server, health.value)] += 1

    def record_action_event(self, event: str) -> None:
        """Increment counter for an action lifecycle event (e.g. executed, denied, expired)."""
        self._action_events[event.strip().lower()] += 1

    def render_prometheus(
        self,
        *,
        cutoff_states: Mapping[str, CutoffState] | None = None,
        active_background_jobs: int = 0,
    ) -> str:
        """Render all collected metrics in Prometheus text exposition format (0.0.4)."""
        lines: list[str] = []

        lines.append(
            "# HELP warroom_investigations_total Total investigations by source and outcome."
        )
        lines.append("# TYPE warroom_investigations_total counter")
        for (source, outcome), count in sorted(self._investigations.items()):
            labels = _format_labels({"outcome": outcome, "source": source})
            lines.append(f"warroom_investigations_total{labels} {count}")

        lines.append(
            "# HELP warroom_investigation_duration_seconds "
            "Investigation duration summary in seconds."
        )
        lines.append("# TYPE warroom_investigation_duration_seconds summary")
        lines.append(
            f"warroom_investigation_duration_seconds_sum "
            f"{self._investigation_duration_seconds_sum:.6f}"
        )
        lines.append(
            f"warroom_investigation_duration_seconds_count "
            f"{self._investigation_duration_seconds_count}"
        )

        lines.append(
            "# HELP warroom_llm_tokens_total Cumulative LLM tokens by model and direction."
        )
        lines.append("# TYPE warroom_llm_tokens_total counter")
        for (model, direction), tokens in sorted(self._llm_tokens.items()):
            labels = _format_labels({"direction": direction, "model": model})
            lines.append(f"warroom_llm_tokens_total{labels} {tokens}")

        lines.append("# HELP warroom_llm_estimated_cost_usd_total Estimated LLM spend in USD.")
        lines.append("# TYPE warroom_llm_estimated_cost_usd_total counter")
        for model, cost in sorted(self._llm_cost_usd.items()):
            labels = _format_labels({"model": model})
            lines.append(f"warroom_llm_estimated_cost_usd_total{labels} {cost:.8f}")

        lines.append("# HELP warroom_mcp_health_observations_total Observed MCP health outcomes.")
        lines.append("# TYPE warroom_mcp_health_observations_total counter")
        for (server, health), count in sorted(self._mcp_health_observations.items()):
            labels = _format_labels({"health": health, "server": server})
            lines.append(f"warroom_mcp_health_observations_total{labels} {count}")

        lines.append(
            "# HELP warroom_mcp_cutoff_state Current MCP FailureCutoff state "
            "(0=closed, 1=open, 2=half_open)."
        )
        lines.append("# TYPE warroom_mcp_cutoff_state gauge")
        for server, state in sorted((cutoff_states or {}).items()):
            labels = _format_labels({"server": server})
            lines.append(f"warroom_mcp_cutoff_state{labels} {_CUTOFF_STATE_VALUE[state]}")

        lines.append("# HELP warroom_actions_total Proposed action lifecycle events by outcome.")
        lines.append("# TYPE warroom_actions_total counter")
        for event, count in sorted(self._action_events.items()):
            labels = _format_labels({"event": event})
            lines.append(f"warroom_actions_total{labels} {count}")

        lines.append(
            "# HELP warroom_active_background_jobs "
            "Currently running background investigation tasks."
        )
        lines.append("# TYPE warroom_active_background_jobs gauge")
        lines.append(f"warroom_active_background_jobs {max(0, active_background_jobs)}")

        return "\n".join(lines) + "\n"
