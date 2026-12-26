"""Runtime dependency container coordinating investigations, approvals, and ChatOps."""

import asyncio
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from incident_warroom.adapters.base import ChatAdapter
from incident_warroom.adapters.discord import DiscordAdapter
from incident_warroom.adapters.formatting import format_telemetry_footer
from incident_warroom.adapters.telegram import TelegramAdapter
from incident_warroom.adapters.webhook import WebhookAdapter
from incident_warroom.agent.errors import InvestigationRunError
from incident_warroom.agent.triage import TriageOrchestrator
from incident_warroom.api.schemas import InvestigationResponse
from incident_warroom.config import RuntimeMode, Settings
from incident_warroom.domain.approval_service import ApprovalGateService
from incident_warroom.domain.models import (
    ApprovalCallback,
    ApprovalStatus,
    InboundMessage,
    IncidentEvent,
    IncidentSource,
    InvestigationReport,
    McpServerHealth,
    ProposedAction,
)
from incident_warroom.domain.policy import AccessPolicy
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.storage.store import SqliteApprovalStore

logger = logging.getLogger(__name__)

ASK_REPOSITORY_PROMPT: Final[str] = (
    "Which repository should I investigate? Reply with `owner/repo` "
    "(for example: `acme/checkout-service`) and I'll investigate your previous message."
)

_REPO_URL_RE = re.compile(
    r"https?://(?:github\.com|gitlab\.com)/([A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*)",
    re.IGNORECASE,
)
_BARE_REPO_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*)$")
_EXPLICIT_REPO_RE = re.compile(
    r"\b(?:repo|repository)\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*)",
    re.IGNORECASE,
)
_PROSE_REPO_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])"
    r"([A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*)"
    r"(?![A-Za-z0-9_./-])"
)
_NON_REPO_OWNERS: Final[frozenset[str]] = frozenset(
    {
        "src",
        "app",
        "lib",
        "bin",
        "api",
        "web",
        "docs",
        "doc",
        "test",
        "tests",
        "demo",
        "config",
        "etc",
        "var",
        "usr",
        "tmp",
        "ci",
        "pr",
        "mr",
        "ui",
        "ux",
        "db",
        "io",
        "bot",
        "http",
        "https",
        "read",
        "write",
        "and",
        "or",
        "in",
        "on",
        "for",
        "emails",
        "cards",
        "non",
        "pre",
        "post",
        "get",
        "put",
        "patch",
        "delete",
        "v1",
        "v2",
        "v3",
    }
)
_FILE_SUFFIXES: Final[tuple[str, ...]] = (
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".json",
    ".yml",
    ".yaml",
    ".sql",
    ".md",
    ".toml",
    ".env",
    ".txt",
    ".sh",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".rb",
    ".astro",
    ".css",
    ".html",
    ".tf",
    ".tfvars",
)


def _normalize_repo_candidate(candidate: str) -> str | None:
    cleaned = candidate.strip().rstrip(".,;:!?)").removesuffix(".git")
    if "/" not in cleaned:
        return None
    owner, repo = cleaned.split("/", 1)
    if not owner or not repo:
        return None
    if owner.lower() in _NON_REPO_OWNERS:
        return None
    if repo.lower().endswith(_FILE_SUFFIXES):
        return None
    if owner.isupper() and repo.isupper():
        return None
    return f"{owner}/{repo}"


def extract_repository_from_text(text: str) -> str | None:
    """Extract an `owner/repo` reference from chat text while ignoring paths and acronyms."""
    stripped = text.strip()
    if not stripped:
        return None

    if (url_match := _REPO_URL_RE.search(stripped)) is not None:
        return _normalize_repo_candidate(url_match.group(1))

    if (bare_match := _BARE_REPO_RE.match(stripped)) is not None:
        return _normalize_repo_candidate(bare_match.group(1))

    if (explicit_match := _EXPLICIT_REPO_RE.search(stripped)) is not None:
        return _normalize_repo_candidate(explicit_match.group(1))

    for match in _PROSE_REPO_RE.finditer(stripped):
        normalized = _normalize_repo_candidate(match.group(1))
        if normalized is not None:
            return normalized
    return None


_REPO_REPLY_FILLER: Final[frozenset[str]] = frozenset(
    {
        "in",
        "on",
        "for",
        "the",
        "a",
        "an",
        "repo",
        "repository",
        "project",
        "use",
        "try",
        "check",
        "please",
        "pls",
        "it",
        "its",
        "this",
        "is",
        "my",
        "our",
        "target",
        "yes",
        "yeah",
        "sure",
        "ok",
        "okay",
    }
)


def _is_repository_reply(text: str, repo: str) -> bool:
    """Return True when `text` is a short answer supplying `repo` rather than a new question."""
    stripped = text.strip()
    if _BARE_REPO_RE.match(stripped) is not None or _REPO_URL_RE.fullmatch(stripped) is not None:
        return True
    without_repo = _REPO_URL_RE.sub(" ", stripped)
    without_repo = re.sub(re.escape(repo), " ", without_repo, flags=re.IGNORECASE)
    remaining_words = [
        w.lower()
        for w in re.findall(r"[A-Za-z0-9]+", without_repo)
        if w.lower() not in _REPO_REPLY_FILLER
    ]
    return len(remaining_words) <= 3


def inbound_message_to_event(
    message: InboundMessage,
    *,
    event_id_prefix: str = "",
    service: str | None = None,
    requested_by: str | None = None,
) -> IncidentEvent:
    """Convert a normalized `InboundMessage` into an `IncidentEvent`."""
    lines = [line.strip() for line in message.text.splitlines() if line.strip()]
    title = (lines[0] if lines else "Reported incident")[:160]
    event_id = (
        f"{event_id_prefix}{message.platform}-{message.message_id}"
        if event_id_prefix
        else f"{message.platform}-{message.message_id}"
    )
    resolved_service = (
        service.strip()
        if service and service.strip()
        else (message.repository or "unspecified-service")
    )
    return IncidentEvent(
        event_id=event_id,
        source=IncidentSource.CHAT,
        title=title,
        summary=message.text,
        service=resolved_service,
        repository=message.repository,
        channel_id=message.channel_id,
        requested_by=requested_by if requested_by is not None else message.sender,
        raw_payload=message.model_dump(mode="json"),
        received_at=message.received_at,
    )


_TERMINAL_APPROVAL_STATUSES: Final[frozenset[ApprovalStatus]] = frozenset(
    {ApprovalStatus.DISMISSED, ApprovalStatus.EXECUTED, ApprovalStatus.FAILED}
)
_MAX_TRACKED_ENTRIES: Final[int] = 1_000


@dataclass
class AppContainer:
    """Application dependency container shared across FastAPI routes and ChatOps adapter."""

    settings: Settings
    store: SqliteApprovalStore
    policy: AccessPolicy
    registry: McpRegistry
    orchestrator: TriageOrchestrator
    approval_gate: ApprovalGateService
    adapter: ChatAdapter | None = None
    pending_repo_ttl_seconds: float = 900.0
    clock: Callable[[], float] = time.monotonic
    _initialized: bool = field(default=False, init=False, repr=False)
    _init_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _pending_messages: dict[tuple[str, str, str], tuple[float, InboundMessage]] = field(
        default_factory=dict[tuple[str, str, str], tuple[float, InboundMessage]],
        init=False,
        repr=False,
    )
    _action_messages: dict[str, tuple[ChatAdapter, str]] = field(
        default_factory=dict[str, tuple[ChatAdapter, str]],
        init=False,
        repr=False,
    )

    def bind_adapter_handlers(self) -> None:
        """Bind inbound message and approval handlers onto the configured live adapter."""
        adapter = self.adapter
        if not isinstance(adapter, (TelegramAdapter, DiscordAdapter, WebhookAdapter)):
            return

        async def _on_message(
            msg: InboundMessage,
            *,
            bound_adapter: ChatAdapter = adapter,
        ) -> InvestigationReport | None:
            return await self.handle_inbound_message(msg, source_adapter=bound_adapter)

        skip_self = adapter if isinstance(adapter, (TelegramAdapter, DiscordAdapter)) else None

        async def _on_approval(
            callback: ApprovalCallback,
            *,
            skip_adapter: ChatAdapter | None = skip_self,
        ) -> ProposedAction:
            return await self.handle_approval_callback(
                callback,
                skip_adapter=skip_adapter,
            )

        adapter.set_handlers(
            on_message=_on_message,
            on_approval=_on_approval,
        )

    async def ensure_initialized(self) -> None:
        """Idempotently initialize SQLite storage via Alembic migrations."""
        if self._initialized:
            return
        async with self._init_lock:
            if not self._initialized:
                await self.store.initialize()
                self._initialized = True

    async def startup(self) -> None:
        """Initialize persistence, check for stale approved actions, and start adapter."""
        await self.ensure_initialized()
        stale_approved = await self.store.list_actions(
            status=ApprovalStatus.APPROVED,
            limit=50,
        )
        if stale_approved:
            logger.warning(
                "Detected %d action(s) left in APPROVED state from a prior run: %s",
                len(stale_approved),
                ", ".join(a.action_id for a in stale_approved),
            )
        self.bind_adapter_handlers()
        if self.adapter is not None:
            await self.adapter.start()
        adapter_name = self.adapter.platform if self.adapter is not None else "none"
        logger.info(
            "Incident Warroom ready (mode=%s, model=%s, adapter=%s)",
            self.settings.warroom_mode.value,
            self.settings.llm_model,
            adapter_name,
        )

    async def shutdown(self) -> None:
        """Gracefully stop the ChatOps adapter and close MCP client transports."""
        if self.adapter is not None:
            await self.adapter.stop()
        await self.registry.close()
        logger.info("Incident Warroom stopped.")

    def _sweep_pending_messages(self, now: float) -> None:
        expired = [
            key
            for key, (saved_at, _) in self._pending_messages.items()
            if (now - saved_at) > self.pending_repo_ttl_seconds
        ]
        for key in expired:
            del self._pending_messages[key]
        while len(self._pending_messages) >= _MAX_TRACKED_ENTRIES:
            oldest = next(iter(self._pending_messages))
            del self._pending_messages[oldest]

    def resolve_message_repository(
        self,
        message: InboundMessage,
    ) -> tuple[InboundMessage | None, str | None]:
        """Require a repository before investigating; remember the prompt until replied.

        - If no repository is named, saves the message (replacing any older pending prompt)
          and asks the user which repository to investigate.
        - If the user replies with a short repository answer within `pending_repo_ttl_seconds`,
          combines their saved message with that repository.
        - If the user instead sends a brand-new substantive question that names a repository
          (or the saved prompt expired), discards the old prompt and investigates the new message.
        """
        key = (message.platform, message.channel_id, message.sender)
        now = self.clock()
        repo = (message.repository or "").strip() or extract_repository_from_text(message.text)

        if not repo:
            self._sweep_pending_messages(now)
            self._pending_messages[key] = (now, message)
            logger.info(
                "[%s-%s] Missing repository name; saved message and waiting for user reply",
                message.platform,
                message.message_id,
            )
            return None, ASK_REPOSITORY_PROMPT

        saved = self._pending_messages.pop(key, None)
        if saved is not None:
            saved_at, previous = saved
            is_fresh = (now - saved_at) <= self.pending_repo_ttl_seconds
            if is_fresh and _is_repository_reply(message.text, repo):
                reply_text = message.text.strip()
                bare_reply = _BARE_REPO_RE.match(reply_text) is not None or (
                    _REPO_URL_RE.fullmatch(reply_text) is not None
                )
                combined_text = previous.text if bare_reply else f"{previous.text}\n\n{reply_text}"
                resolved = previous.model_copy(
                    update={
                        "message_id": message.message_id,
                        "text": combined_text,
                        "repository": repo,
                        "received_at": message.received_at,
                    }
                )
                return resolved, None

        if message.repository != repo:
            return message.model_copy(update={"repository": repo}), None
        return message, None

    async def handle_inbound_message(
        self,
        message: InboundMessage,
        *,
        source_adapter: ChatAdapter | None = None,
    ) -> InvestigationReport | None:
        """Ask for repository first when missing; otherwise investigate and publish report."""
        resolved, prompt = self.resolve_message_repository(message)
        if resolved is None:
            if source_adapter is not None and prompt is not None:
                await source_adapter.post_notice(prompt)
            return None
        event = inbound_message_to_event(resolved)
        response = await self.run_investigation(event, target_adapter=source_adapter)
        return response.report

    async def handle_approval_callback(
        self,
        callback: ApprovalCallback,
        *,
        skip_adapter: ChatAdapter | None = None,
    ) -> ProposedAction:
        """Route an approval decision through `ApprovalGateService` and update tracked message."""
        await self.ensure_initialized()
        logger.info(
            "Approval decision received: action=%s actor=%s decision=%s platform=%s",
            callback.action_id,
            callback.actor,
            callback.decision,
            callback.platform,
        )
        resolved = await self.approval_gate.handle_callback(callback)
        logger.info(
            "Approval resolved: action=%s status=%s",
            resolved.action_id,
            resolved.status.value,
        )
        tracked = (
            self._action_messages.pop(resolved.action_id, None)
            if resolved.status in _TERMINAL_APPROVAL_STATUSES
            else self._action_messages.get(resolved.action_id)
        )
        if tracked is not None:
            adapter, message_id = tracked
            if adapter is not skip_adapter:
                await adapter.update_action_status(message_id, resolved)
        return resolved

    async def run_investigation(
        self,
        event: IncidentEvent,
        *,
        target_adapter: ChatAdapter | None = None,
    ) -> InvestigationResponse:
        """Execute read-only MCP investigation -> enqueue pending PRs -> publish report."""
        await self.ensure_initialized()
        logger.info(
            "[%s] 10%% - Starting investigation (source=%s, title=%r)",
            event.event_id,
            event.source.value,
            event.title,
        )

        active_adapter = target_adapter if target_adapter is not None else self.adapter
        progress_message_id: str | None = None
        if isinstance(active_adapter, (TelegramAdapter, DiscordAdapter)):
            try:
                progress_message_id = await active_adapter.start_progress_message(event.title)
            except Exception:
                logger.debug(
                    "[%s] Could not send initial progress message on %s",
                    event.event_id,
                    active_adapter.platform,
                )

        async def _report_progress(percent: int, stage: str) -> None:
            logger.info("[%s] %d%% - %s", event.event_id, percent, stage)
            if progress_message_id is not None and isinstance(
                active_adapter, (TelegramAdapter, DiscordAdapter)
            ):
                await active_adapter.update_progress_message(
                    progress_message_id,
                    percent,
                    stage,
                    title=event.title,
                )

        try:
            if self.settings.warroom_mode is RuntimeMode.LIVE:
                result = await self.orchestrator.investigate_with_discovery(
                    event,
                    self.registry,
                    on_progress=_report_progress,
                )
                server_health: dict[str, McpServerHealth] = dict(result.server_health)
            else:
                await _report_progress(35, "Gathering offline read-only MCP context...")
                context = await self.registry.gather_incident_context(event)
                await _report_progress(75, "Running offline triage...")
                result = await self.orchestrator.triage(event, context)
                server_health = dict(context.server_health)
        except Exception as exc:
            if isinstance(exc, InvestigationRunError):
                telem = exc.telemetry
                footer = format_telemetry_footer(telem)
                logger.error(
                    "[%s] Investigation failed after %.0fms (%d in / %d out, $%.4f): %s",
                    event.event_id,
                    telem.latency_ms,
                    telem.input_tokens,
                    telem.output_tokens,
                    telem.estimated_cost_usd,
                    exc,
                )
                error_text = f"{exc}\n\n{footer}"
            else:
                logger.error("[%s] Investigation failed: %s", event.event_id, exc)
                error_text = str(exc)
            if progress_message_id is not None and isinstance(
                active_adapter, (TelegramAdapter, DiscordAdapter)
            ):
                await active_adapter.fail_progress_message(progress_message_id, error_text)
                exc.add_note("progress_notified")
            raise

        persisted_actions: list[ProposedAction] = []
        for action in result.report.proposed_actions:
            persisted = await self.approval_gate.propose_action(action)
            persisted_actions.append(persisted)

        pending_ids = [action.action_id for action in persisted_actions]
        published_report = result.report.model_copy(update={"proposed_actions": persisted_actions})

        logger.info(
            "[%s] 100%% - Completed in %.0fms (%d in / %d out, $%.4f, %d proposed action(s))",
            event.event_id,
            result.telemetry.latency_ms,
            result.telemetry.input_tokens,
            result.telemetry.output_tokens,
            result.telemetry.estimated_cost_usd,
            len(pending_ids),
        )

        if active_adapter is not None:
            if isinstance(active_adapter, (TelegramAdapter, DiscordAdapter)):
                message_id = await active_adapter.post_report(
                    published_report,
                    server_health=server_health,
                    telemetry=result.telemetry,
                    replace_message_id=progress_message_id,
                )
            else:
                message_id = await active_adapter.post_report(
                    published_report,
                    server_health=server_health,
                    telemetry=result.telemetry,
                )
            for persisted in persisted_actions:
                if persisted.status is ApprovalStatus.PENDING:
                    while len(self._action_messages) >= _MAX_TRACKED_ENTRIES:
                        oldest_id = next(iter(self._action_messages))
                        del self._action_messages[oldest_id]
                    self._action_messages[persisted.action_id] = (active_adapter, message_id)

        return InvestigationResponse(
            incident_id=event.event_id,
            report=published_report,
            server_health=server_health,
            pending_action_ids=pending_ids,
            telemetry=result.telemetry,
        )
