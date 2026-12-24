"""Timeout, bounded retry, failure cutoff cooldown, and graceful degradation."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from incident_warroom.domain.errors import DomainPolicyError
from incident_warroom.domain.models import McpServerHealth


class McpUpstreamError(Exception):
    """Base exception for upstream MCP server transport or protocol failures."""

    def __init__(
        self,
        server: str,
        message: str,
        *,
        retryable: bool,
        status_code: int | None = None,
    ) -> None:
        self.server = server
        self.retryable = retryable
        self.status_code = status_code
        super().__init__(f"[{server}] {message}")


class McpTimeoutError(McpUpstreamError):
    """Raised when an MCP server call exceeds its configured timeout."""

    def __init__(self, server: str, message: str = "Request timed out.") -> None:
        super().__init__(server, message, retryable=True)


class McpRateLimitError(McpUpstreamError):
    """Raised when an upstream MCP server responds with HTTP 429."""

    def __init__(self, server: str, message: str = "Rate limit exceeded (HTTP 429).") -> None:
        super().__init__(server, message, retryable=True, status_code=429)


class McpServerError(McpUpstreamError):
    """Raised when an upstream MCP server responds with a 5xx error."""

    def __init__(
        self,
        server: str,
        message: str = "Upstream server error (HTTP 500).",
        *,
        status_code: int = 500,
    ) -> None:
        super().__init__(server, message, retryable=True, status_code=status_code)


class McpClientError(McpUpstreamError):
    """Raised on non-retryable 4xx upstream errors (excluding HTTP 429)."""

    def __init__(
        self,
        server: str,
        message: str = "Upstream client error (HTTP 400).",
        *,
        status_code: int = 400,
    ) -> None:
        super().__init__(server, message, retryable=False, status_code=status_code)


class McpMalformedPayloadError(McpUpstreamError):
    """Raised when an upstream MCP server returns an unparseable or invalid payload."""

    def __init__(self, server: str, message: str = "Malformed response payload.") -> None:
        super().__init__(server, message, retryable=False)


def is_retryable_error(exc: BaseException) -> bool:
    """Return whether `exc` is safe to retry (timeouts, HTTP 429, 5xx)."""
    if isinstance(exc, DomainPolicyError):
        return False
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, McpUpstreamError):
        return exc.retryable
    return False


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
    base_backoff_seconds: float = Field(default=0.01, ge=0.0)


@dataclass(frozen=True, slots=True)
class McpCallResult[T]:
    """Structured outcome of a resilience-wrapped MCP server call."""

    server: str
    ok: bool
    data: T | None
    health: McpServerHealth
    error: str | None = None
    latency_ms: float = 0.0
    attempts: int = 0


class FailureCutoff:
    """Tracks consecutive upstream failures and pauses calls during a cooldown window.

    When an MCP server fails `failure_threshold` times in a row, this guard opens
    and immediately fails fast for `reset_timeout_seconds` instead of stalling
    investigations against an unhealthy server.
    """

    def __init__(
        self,
        server: str,
        config: ResilienceConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.server = server
        self.config = config
        self.state = CutoffState.CLOSED
        self.consecutive_failures = 0
        self._clock = clock
        self._opened_at: float | None = None
        self._half_open_probe_in_flight = False

    def allow_request(self) -> bool:
        """Return whether a request may proceed through the failure cutoff guard."""
        if self.state is CutoffState.CLOSED:
            return True

        if self.state is CutoffState.OPEN:
            if (
                self._opened_at is not None
                and (self._clock() - self._opened_at) >= self.config.reset_timeout_seconds
            ):
                self.state = CutoffState.HALF_OPEN
                self._half_open_probe_in_flight = True
                return True
            return False

        if self._half_open_probe_in_flight:
            return False
        self._half_open_probe_in_flight = True
        return True

    def record_success(self) -> None:
        """Record a successful call and reset failure counters."""
        self.state = CutoffState.CLOSED
        self.consecutive_failures = 0
        self._opened_at = None
        self._half_open_probe_in_flight = False

    def record_failure(self) -> None:
        """Record a failed call and open the cutoff if the failure threshold is reached."""
        self.consecutive_failures += 1
        self._half_open_probe_in_flight = False

        if (
            self.state is CutoffState.HALF_OPEN
            or self.consecutive_failures >= self.config.failure_threshold
        ):
            self.state = CutoffState.OPEN
            self._opened_at = self._clock()


async def execute_with_resilience[T](
    server: str,
    operation: Callable[[], Awaitable[T]],
    *,
    config: ResilienceConfig,
    cutoff: FailureCutoff,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> McpCallResult[T]:
    """Execute an async MCP operation with timeout, backoff retries, and failure cutoff."""
    if not cutoff.allow_request():
        return McpCallResult(
            server=server,
            ok=False,
            data=None,
            health=McpServerHealth.CUTOFF_OPEN,
            error=f"[{server}] Failure cutoff is open; skipping call during cooldown.",
            latency_ms=0.0,
            attempts=0,
        )

    started = time.perf_counter()
    last_error: BaseException | None = None
    attempts = 0

    for attempt in range(config.max_retries + 1):
        attempts = attempt + 1
        try:
            result = await asyncio.wait_for(operation(), timeout=config.timeout_seconds)
        except TimeoutError:
            exc: BaseException = McpTimeoutError(
                server, f"Timed out after {config.timeout_seconds:.2f}s."
            )
        except BaseException as raw_exc:
            if isinstance(raw_exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                raise
            exc = raw_exc
        else:
            cutoff.record_success()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            health = McpServerHealth.HEALTHY if attempt == 0 else McpServerHealth.DEGRADED
            return McpCallResult(
                server=server,
                ok=True,
                data=result,
                health=health,
                latency_ms=elapsed_ms,
                attempts=attempts,
            )

        last_error = exc
        if is_retryable_error(exc) and attempt < config.max_retries:
            backoff = config.base_backoff_seconds * (2**attempt)
            if backoff > 0.0:
                await sleep(backoff)
            continue
        break

    if last_error is not None and not isinstance(last_error, DomainPolicyError):
        cutoff.record_failure()

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return McpCallResult(
        server=server,
        ok=False,
        data=None,
        health=McpServerHealth.UNAVAILABLE,
        error=str(last_error) if last_error is not None else "Unknown MCP error.",
        latency_ms=elapsed_ms,
        attempts=attempts,
    )
