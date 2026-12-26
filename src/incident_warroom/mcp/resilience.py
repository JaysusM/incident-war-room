"""Timeout, bounded retry, failure cutoff cooldown, and graceful degradation."""

import asyncio
import time
from collections.abc import Awaitable, Callable

from incident_warroom.domain.errors import DomainPolicyError
from incident_warroom.domain.models import McpServerHealth
from incident_warroom.mcp.errors import McpTimeoutError, McpToolError, is_retryable_error
from incident_warroom.mcp.schemas import CutoffState, McpCallResult, ResilienceConfig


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

    def release_probe(self) -> None:
        """Release an in-flight half-open probe when cancelled before completion."""
        if self.state is CutoffState.HALF_OPEN:
            self._half_open_probe_in_flight = False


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

    try:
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
    except (asyncio.CancelledError, KeyboardInterrupt, SystemExit):
        cutoff.release_probe()
        raise

    if isinstance(last_error, McpToolError):
        # The MCP server responded cleanly with a tool-level error (e.g. 404 missing file);
        # do not treat it as an upstream server outage or trip FailureCutoff.
        if cutoff.state is CutoffState.HALF_OPEN:
            cutoff.record_success()
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return McpCallResult(
            server=server,
            ok=False,
            data=None,
            health=McpServerHealth.HEALTHY,
            error=str(last_error),
            latency_ms=elapsed_ms,
            attempts=attempts,
        )

    if last_error is not None and not isinstance(last_error, DomainPolicyError):
        cutoff.record_failure()
    elif isinstance(last_error, DomainPolicyError):
        cutoff.release_probe()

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
