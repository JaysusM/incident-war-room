"""Timeout, bounded retry, circuit breaker, and graceful degradation stubs."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.models import McpServerHealth


class CircuitState(StrEnum):
    """Circuit breaker finite-state machine states."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ResilienceConfig(BaseModel):
    """Per-server timeout, retry, and circuit breaker configuration."""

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


class CircuitBreaker:
    """Tracks consecutive upstream failures and short-circuits calls while open.

    Full state-transition and half-open probe logic will be implemented in Phase 2.
    """

    def __init__(self, server: str, config: ResilienceConfig) -> None:
        self.server = server
        self.config = config
        self.state = CircuitState.CLOSED

    def allow_request(self) -> bool:
        """Return whether a request may proceed through the circuit breaker."""
        raise NotImplementedError("Implemented in Phase 2")

    def record_success(self) -> None:
        """Record a successful call and reset failure counters."""
        raise NotImplementedError("Implemented in Phase 2")

    def record_failure(self) -> None:
        """Record a failed call and open the circuit if threshold is exceeded."""
        raise NotImplementedError("Implemented in Phase 2")


async def execute_with_resilience[T](
    server: str,
    operation: Callable[[], Awaitable[T]],
    *,
    config: ResilienceConfig,
    breaker: CircuitBreaker,
) -> McpCallResult[T]:
    """Execute an async MCP operation with timeout, backoff retries, and breaker protection."""
    raise NotImplementedError("Implemented in Phase 2")
