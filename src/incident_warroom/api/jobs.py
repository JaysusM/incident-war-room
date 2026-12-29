"""Bounded asynchronous background investigation job tracker."""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from incident_warroom.api.schemas import (
    InvestigationJobResponse,
    InvestigationJobStatus,
    InvestigationResponse,
)

type JobRunner = Callable[[], Awaitable[InvestigationResponse]]


class InvestigationJobTracker:
    """Manages idempotent background investigation tasks and bounded status history."""

    def __init__(self, *, max_entries: int = 1_000) -> None:
        self._max_entries = max(1, max_entries)
        self._jobs: dict[str, InvestigationJobResponse] = {}
        self._background_tasks: set[asyncio.Task[None]] = set()

    @property
    def active_count(self) -> int:
        """Return the number of currently executing background investigation tasks."""
        return len(self._background_tasks)

    def _record(self, job: InvestigationJobResponse) -> None:
        if job.incident_id not in self._jobs and len(self._jobs) >= self._max_entries:
            oldest_id = next(iter(self._jobs))
            del self._jobs[oldest_id]
        self._jobs[job.incident_id] = job

    def get(self, incident_id: str) -> InvestigationJobResponse | None:
        """Return the latest recorded status/result for `incident_id`, if known."""
        return self._jobs.get(incident_id)

    def record_completed(self, response: InvestigationResponse) -> None:
        """Record a synchronous investigation completion unless a background worker owns it."""
        now = datetime.now(UTC)
        existing = self._jobs.get(response.incident_id)
        if existing is not None and existing.status is InvestigationJobStatus.RUNNING:
            return
        self._record(
            InvestigationJobResponse(
                incident_id=response.incident_id,
                status=InvestigationJobStatus.COMPLETED,
                poll_url=f"/investigations/{response.incident_id}",
                created_at=existing.created_at if existing is not None else now,
                completed_at=now,
                result=response,
            )
        )

    def submit(self, incident_id: str, runner: JobRunner) -> InvestigationJobResponse:
        """Queue an asynchronous investigation job idempotently by `incident_id`."""
        existing = self._jobs.get(incident_id)
        if existing is not None and existing.status in {
            InvestigationJobStatus.QUEUED,
            InvestigationJobStatus.RUNNING,
            InvestigationJobStatus.COMPLETED,
        }:
            return existing

        queued = InvestigationJobResponse(
            incident_id=incident_id,
            status=InvestigationJobStatus.QUEUED,
            poll_url=f"/investigations/{incident_id}",
            created_at=datetime.now(UTC),
        )
        self._record(queued)

        async def _worker() -> None:
            running = queued.model_copy(update={"status": InvestigationJobStatus.RUNNING})
            self._record(running)
            try:
                response = await runner()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._record(
                    running.model_copy(
                        update={
                            "status": InvestigationJobStatus.FAILED,
                            "completed_at": datetime.now(UTC),
                            "error": str(exc),
                        }
                    )
                )
            else:
                self._record(
                    running.model_copy(
                        update={
                            "status": InvestigationJobStatus.COMPLETED,
                            "completed_at": datetime.now(UTC),
                            "result": response,
                        }
                    )
                )

        task = asyncio.create_task(_worker(), name=f"investigation-{incident_id}")
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        return queued

    async def cancel_all(self) -> None:
        """Cancel and await all running background investigation tasks cleanly."""
        if not self._background_tasks:
            return
        tasks = list(self._background_tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._background_tasks.clear()
