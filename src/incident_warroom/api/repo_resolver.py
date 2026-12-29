"""Repository slug extraction, inbound event conversion, and pending-reply state."""

import logging
import re
import time
from collections.abc import Callable
from typing import Final

from incident_warroom.domain.models import InboundMessage, IncidentEvent, IncidentSource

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


class RepositoryResolver:
    """Tracks per-sender messages awaiting a target `owner/repo` reply with TTL expiration."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 900.0,
        max_entries: int = 1_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max(1, max_entries)
        self._clock = clock
        self._pending: dict[tuple[str, str, str], tuple[float, InboundMessage]] = {}

    def _sweep(self, now: float, ttl_seconds: float) -> None:
        expired = [
            key for key, (saved_at, _) in self._pending.items() if (now - saved_at) > ttl_seconds
        ]
        for key in expired:
            del self._pending[key]
        while len(self._pending) >= self._max_entries:
            oldest = next(iter(self._pending))
            del self._pending[oldest]

    def resolve(
        self,
        message: InboundMessage,
        *,
        now: float | None = None,
        ttl_seconds: float | None = None,
    ) -> tuple[InboundMessage | None, str | None]:
        """Require a repository before investigating; remember the prompt until replied.

        - If no repository is named, saves the message (replacing any older pending prompt)
          and returns `(None, ASK_REPOSITORY_PROMPT)`.
        - If the user replies with a short repository answer within TTL, merges their saved
          message with that repository.
        - If the user instead sends a brand-new substantive question that names a repository
          (or the saved prompt expired), discards the old prompt and investigates the new message.
        """
        key = (message.platform, message.channel_id, message.sender)
        current_time = self._clock() if now is None else now
        effective_ttl = self._ttl_seconds if ttl_seconds is None else ttl_seconds
        repo = (message.repository or "").strip() or extract_repository_from_text(message.text)

        if not repo:
            self._sweep(current_time, effective_ttl)
            self._pending[key] = (current_time, message)
            logger.info(
                "[%s-%s] Missing repository name; saved message and waiting for user reply",
                message.platform,
                message.message_id,
            )
            return None, ASK_REPOSITORY_PROMPT

        saved = self._pending.pop(key, None)
        if saved is not None:
            saved_at, previous = saved
            is_fresh = (current_time - saved_at) <= effective_ttl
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
