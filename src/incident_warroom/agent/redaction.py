"""Deterministic secret and PII redaction filter for LLM inputs, reports, and PRs."""

import re
from typing import Any, Final, cast

from incident_warroom.domain.models import Citation, InvestigationReport, ProposedAction

# Patterns safe to apply everywhere, including source code in `file_changes[*].content`.
_CORE_SECRET_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    # PEM-encoded private keys
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Authorization Bearer tokens
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    # Standalone JSON Web Tokens (header.payload.signature)
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    # Database / broker connection strings with embedded credentials
    (
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)"
            r"(?:\+[a-z0-9_]+)?://[^\s'\"<>]+",
            re.IGNORECASE,
        ),
        "[REDACTED_CONNECTION_STRING]",
    ),
    # GitHub / GitLab / Slack / OpenAI / Anthropic / AWS access tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_GITLAB_TOKEN]"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # Hardcoded quoted secret literals (preserves code expressions like `api_key = os.getenv(...)`)
    (
        re.compile(
            r"\b((?:[a-z0-9]+_)*"
            r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|private[_-]?key))"
            r"(\s*[:=]\s*)(['\"])([^'\"\n]{6,})\3",
            re.IGNORECASE,
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    # Email addresses (PII)
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
)

# Extra patterns for prose, logs, and URLs (not applied to code in `file_changes[*].content`).
_NARRATIVE_EXTRA_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    # Generic unquoted key=value secret assignments and URL query tokens
    (
        re.compile(
            r"\b((?:[a-z0-9]+_)*"
            r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|private[_-]?key))"
            r"(\s*[:=]\s*['\"]?)([^\s'\",;&}{]{6,})",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED]",
    ),
)

_REDACTION_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    *_CORE_SECRET_PATTERNS,
    *_NARRATIVE_EXTRA_PATTERNS,
)

_SENSITIVE_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "api_key",
        "authorization",
        "credit_card",
        "email",
        "passwd",
        "password",
        "phone",
        "private_key",
        "secret",
        "ssn",
        "token",
    }
)


class RedactionFilter:
    """Scrubs credentials, connection strings, tokens, and PII before LLM or chat output."""

    def redact_text(self, text: str) -> str:
        """Replace known secret and PII patterns in prose, logs, or URLs."""
        scrubbed = text
        for pattern, replacement in _REDACTION_PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)
        return scrubbed

    def redact_code(self, code: str) -> str:
        """Scrub literal tokens, private keys, DSNs, and emails without corrupting code syntax."""
        scrubbed = code
        for pattern, replacement in _CORE_SECRET_PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)
        return scrubbed

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively scrub secret fields and string values in a dictionary."""
        return {key: self._redact_entry(key, value) for key, value in data.items()}

    def redact_citation(self, citation: Citation) -> Citation:
        """Return a copy of `citation` with identifier and URL scrubbed."""
        return citation.model_copy(
            update={
                "identifier": self.redact_text(citation.identifier),
                "url": None if citation.url is None else self.redact_text(citation.url),
            }
        )

    def redact_action(self, action: ProposedAction) -> ProposedAction:
        """Return a copy of `action` with description and arguments scrubbed safely."""
        scrubbed_args: dict[str, Any] = {}
        for key, value in action.arguments.items():
            if key == "file_changes" and isinstance(value, list):
                scrubbed_args[key] = self._redact_file_changes(cast(list[Any], value))
            else:
                scrubbed_args[key] = self._redact_entry(key, value)
        return action.model_copy(
            update={
                "description": self.redact_text(action.description),
                "arguments": scrubbed_args,
            }
        )

    def redact_report(self, report: InvestigationReport) -> InvestigationReport:
        """Return a copy of `report` with narratives, citations, and proposed actions scrubbed."""
        return report.model_copy(
            update={
                "root_cause_summary": self.redact_text(report.root_cause_summary),
                "non_technical_summary": self.redact_text(report.non_technical_summary),
                "technical_report": self.redact_text(report.technical_report),
                "citations": [self.redact_citation(citation) for citation in report.citations],
                "proposed_actions": [
                    self.redact_action(action) for action in report.proposed_actions
                ],
            }
        )

    def _redact_file_changes(self, changes: list[Any]) -> list[Any]:
        scrubbed: list[Any] = []
        for item in changes:
            if isinstance(item, dict):
                typed = cast(dict[object, Any], item)
                clean_item: dict[str, Any] = {}
                for k, v in typed.items():
                    key_str = str(k)
                    if key_str == "content" and isinstance(v, str):
                        clean_item[key_str] = self.redact_code(v)
                    else:
                        clean_item[key_str] = self._redact_entry(key_str, v)
                scrubbed.append(clean_item)
            else:
                scrubbed.append(self._redact_value(item))
        return scrubbed

    def _redact_entry(self, key: str, value: Any) -> Any:
        normalized_key = key.strip().lower()
        if any(sensitive in normalized_key for sensitive in _SENSITIVE_FIELD_NAMES):
            return "[REDACTED]"
        return self._redact_value(value)

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            typed_dict = cast(dict[object, Any], value)
            return {str(k): self._redact_entry(str(k), v) for k, v in typed_dict.items()}
        if isinstance(value, list):
            typed_list = cast(list[Any], value)
            return [self._redact_value(item) for item in typed_list]
        return value
