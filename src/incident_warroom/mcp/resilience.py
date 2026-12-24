"""Timeout, bounded retry, failure cutoff cooldown, and graceful degradation stubs."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import McpServerHealth


class CutoffState(StrEnum):
    """Failure cutoff state machine states (closed -> open cooldown -> half-open probe)."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ResilienceConfig(BaseModel):
    """Per-server timeout, retry, and failure cutoff cooldown configuration."""

    model_config = ConfigDict(frozen=True)

    timeout_seconds: float = Field(default=5.0, gt=0.0)
    max_retries: int = Field(default=2, ge=0)
    failure_threshold: int = Field(default=3, ge=1)
    reset_timeout_seconds: float = Field(default=30.0, gt=0.0)


@dataclass(frozen=True, slots=True)
class McpCallResult[T]:
    """Structured outcome of a resilience-wrapped MCP server call."""

    server: str
    ok: bool
    data: T | None
    health: McpServerHealth
    error: str | None = None
    latency_ms: float = 0.0


class FailureCutoff:
    """Tracks consecutive upstream failures and pauses calls during a cooldown window.

    When an MCP server fails `failure_threshold` times in a row, this guard opens
    and immediately fails fast for `reset_timeout_seconds` instead of stalling
    investigations against an unhealthy server.
    """

    def __init__(self, server: str, config: ResilienceConfig) -> None:
        self.server = server
        self.config = config
        self.state = CutoffState.CLOSED

    def allow_request(self) -> bool:
        """Return whether a request may proceed through the failure cutoff guard."""
        raise NotImplementedError

    def record_success(self) -> None:
        """Record a successful call and reset failure counters."""
        raise NotImplementedError

    def record_failure(self) -> None:
        """Record a failed call and open the cutoff if the failure threshold is reached."""
        raise NotImplementedError


async def execute_with_resilience[T](
    server: str,
    operation: Callable[[], Awaitable[T]],
    *,
    config: ResilienceConfig,
    cutoff: FailureCutoff,
) -> McpCallResult[T]:
    """Execute an async MCP operation with timeout, backoff retries, and failure cutoff."""
    raise NotImplementedError
