"""Unit tests for timeout, bounded retry, `FailureCutoff`, and error classification."""

import asyncio

import pytest

from incident_warroom.domain.errors import ProtectedPathError, UnsafeQueryError
from incident_warroom.domain.models import McpServerHealth
from incident_warroom.mcp.errors import (
    McpClientError,
    McpMalformedPayloadError,
    McpRateLimitError,
    McpServerError,
    McpTimeoutError,
    McpToolError,
)
from incident_warroom.mcp.resilience import FailureCutoff, execute_with_resilience
from incident_warroom.mcp.schemas import CutoffState, ResilienceConfig


async def test_transient_429_and_500_succeed_on_retry_with_backoff() -> None:
    """Retryable 429/500 faults recover within `max_retries` and record backoff delays."""
    config = ResilienceConfig(max_retries=2, base_backoff_seconds=0.05)
    cutoff = FailureCutoff("sentry", config)
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    calls = 0

    async def flaky_op() -> dict[str, str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise McpRateLimitError("sentry")
        if calls == 2:
            raise McpServerError("sentry")
        return {"issue": "SENTRY-42"}

    result = await execute_with_resilience(
        "sentry",
        flaky_op,
        config=config,
        cutoff=cutoff,
        sleep=fake_sleep,
    )

    assert result.ok is True
    assert result.data == {"issue": "SENTRY-42"}
    assert result.health is McpServerHealth.DEGRADED
    assert result.attempts == 3
    assert sleeps == [0.05, 0.10]
    assert cutoff.state is CutoffState.CLOSED
    assert cutoff.consecutive_failures == 0


async def test_persistent_timeout_exhausts_retries_and_returns_unavailable() -> None:
    """Operations exceeding `timeout_seconds` exhaust retries and return `UNAVAILABLE`."""
    config = ResilienceConfig(timeout_seconds=0.02, max_retries=2, base_backoff_seconds=0.0)
    cutoff = FailureCutoff("database", config)
    attempts = 0

    async def hanging_op() -> dict[str, str]:
        nonlocal attempts
        attempts += 1
        await asyncio.sleep(0.2)
        return {"rows": "never"}

    result = await execute_with_resilience("database", hanging_op, config=config, cutoff=cutoff)

    assert result.ok is False
    assert result.data is None
    assert result.health is McpServerHealth.UNAVAILABLE
    assert result.attempts == 3
    assert attempts == 3
    assert result.error is not None and "Timed out" in result.error


async def test_failure_cutoff_opens_short_circuits_and_probes_half_open() -> None:
    """Failure cutoff opens at threshold, skips during cooldown, and recovers on half-open probe."""
    now = 100.0

    def clock() -> float:
        return now

    config = ResilienceConfig(
        max_retries=0,
        failure_threshold=2,
        reset_timeout_seconds=30.0,
        base_backoff_seconds=0.0,
    )
    cutoff = FailureCutoff("github", config, clock=clock)
    calls = 0

    async def failing_op() -> dict[str, str]:
        nonlocal calls
        calls += 1
        raise McpTimeoutError("github")

    first = await execute_with_resilience("github", failing_op, config=config, cutoff=cutoff)
    assert first.ok is False
    assert first.health is McpServerHealth.UNAVAILABLE
    assert cutoff.state is CutoffState.CLOSED

    second = await execute_with_resilience("github", failing_op, config=config, cutoff=cutoff)
    assert second.ok is False
    assert cutoff.state is CutoffState.OPEN
    assert calls == 2

    # Short-circuited during cooldown without calling `failing_op`.
    now = 115.0
    blocked = await execute_with_resilience("github", failing_op, config=config, cutoff=cutoff)
    assert blocked.ok is False
    assert blocked.health is McpServerHealth.CUTOFF_OPEN
    assert blocked.attempts == 0
    assert calls == 2

    # Advance past cooldown -> HALF_OPEN probe fails -> immediately re-opens.
    now = 131.0
    probe_fail = await execute_with_resilience("github", failing_op, config=config, cutoff=cutoff)
    assert probe_fail.ok is False
    assert cutoff.state is CutoffState.OPEN
    assert calls == 3

    # Advance past cooldown again -> HALF_OPEN probe succeeds -> closes cutoff.
    now = 165.0

    async def healthy_op() -> dict[str, str]:
        return {"commit": "abc1234"}

    probe_ok = await execute_with_resilience("github", healthy_op, config=config, cutoff=cutoff)
    assert probe_ok.ok is True
    assert probe_ok.health is McpServerHealth.HEALTHY
    assert cutoff.state is CutoffState.CLOSED
    assert cutoff.consecutive_failures == 0


@pytest.mark.parametrize(
    ("error", "should_count_as_server_failure"),
    [
        (UnsafeQueryError("DROP is forbidden"), False),
        (ProtectedPathError(".gitlab-ci.yml"), False),
        (McpClientError("github", "HTTP 404", status_code=404), True),
        (McpMalformedPayloadError("sentry", "Invalid JSON"), True),
    ],
)
async def test_non_retryable_errors_fail_fast(
    error: Exception,
    should_count_as_server_failure: bool,
) -> None:
    """Non-retryable policy and 4xx/malformed errors fail in 1 attempt without retrying."""
    config = ResilienceConfig(max_retries=3, failure_threshold=2, base_backoff_seconds=0.0)
    cutoff = FailureCutoff("server", config)
    calls = 0

    async def op() -> dict[str, str]:
        nonlocal calls
        calls += 1
        raise error

    result = await execute_with_resilience("server", op, config=config, cutoff=cutoff)

    assert result.ok is False
    assert result.attempts == 1
    assert calls == 1
    assert cutoff.consecutive_failures == (1 if should_count_as_server_failure else 0)


async def test_mcp_tool_error_fails_fast_keeps_server_healthy_and_never_trips_cutoff() -> None:
    """Tool-level `McpToolError` (e.g. 404 missing file) does not retry or trip `FailureCutoff`."""
    config = ResilienceConfig(max_retries=3, failure_threshold=2, base_backoff_seconds=0.0)
    cutoff = FailureCutoff("github", config)
    calls = 0

    async def missing_file_op() -> dict[str, str]:
        nonlocal calls
        calls += 1
        raise McpToolError("github", "404 Not Found: repo-graph.json")

    for _ in range(4):
        result = await execute_with_resilience(
            "github",
            missing_file_op,
            config=config,
            cutoff=cutoff,
        )
        assert result.ok is False
        assert result.health is McpServerHealth.HEALTHY
        assert result.attempts == 1

    assert calls == 4
    assert cutoff.state is CutoffState.CLOSED
    assert cutoff.consecutive_failures == 0


async def test_cancelled_half_open_probe_releases_slot_for_next_probe() -> None:
    """Cancelling a `HALF_OPEN` probe releases the probe slot instead of wedging the cutoff."""
    now = 100.0
    config = ResilienceConfig(
        max_retries=0,
        failure_threshold=1,
        reset_timeout_seconds=10.0,
        base_backoff_seconds=0.0,
    )
    cutoff = FailureCutoff("github", config, clock=lambda: now)

    async def fail_once() -> dict[str, str]:
        raise McpTimeoutError("github")

    first = await execute_with_resilience("github", fail_once, config=config, cutoff=cutoff)
    assert first.ok is False
    assert cutoff.state is CutoffState.OPEN

    now = 115.0
    probe_started = asyncio.Event()

    async def slow_probe() -> dict[str, str]:
        probe_started.set()
        await asyncio.sleep(5.0)
        return {"ok": "never"}

    task = asyncio.create_task(
        execute_with_resilience("github", slow_probe, config=config, cutoff=cutoff)
    )
    await probe_started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert cutoff.state is CutoffState.HALF_OPEN

    async def recovered_probe() -> dict[str, str]:
        return {"ok": "recovered"}

    recovered = await execute_with_resilience(
        "github", recovered_probe, config=config, cutoff=cutoff
    )
    assert recovered.ok is True
    assert recovered.health is McpServerHealth.HEALTHY
    assert cutoff.state is CutoffState.CLOSED
