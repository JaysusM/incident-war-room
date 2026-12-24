"""Deterministic secret and PII redaction filter for reports and PR descriptions."""

import re
from typing import Any, Final, cast

from incident_warroom.domain.models import InvestigationReport, ProposedAction

_REDACTION_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    # Authorization Bearer tokens
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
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
    # Generic secret key=value assignments (preserving key name for debugging)
    (
        re.compile(
            r"\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|private[_-]?key)"
            r"(\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED]",
    ),
    # Email addresses (PII)
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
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
    """Scrubs credentials, connection strings, tokens, and PII before external output."""

    def redact_text(self, text: str) -> str:
        """Replace known secret and PII patterns in `text` with safe placeholders."""
        scrubbed = text
        for pattern, replacement in _REDACTION_PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)
        return scrubbed

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        """Recursively scrub secret fields and string values in a dictionary."""
        return {key: self._redact_entry(key, value) for key, value in data.items()}

    def redact_action(self, action: ProposedAction) -> ProposedAction:
        """Return a copy of `action` with description and arguments scrubbed."""
        return action.model_copy(
            update={
                "description": self.redact_text(action.description),
                "arguments": self.redact_mapping(action.arguments),
            }
        )

    def redact_report(self, report: InvestigationReport) -> InvestigationReport:
        """Return a copy of `report` with all narrative fields and proposed actions scrubbed."""
        return report.model_copy(
            update={
                "root_cause_summary": self.redact_text(report.root_cause_summary),
                "non_technical_summary": self.redact_text(report.non_technical_summary),
                "technical_report": self.redact_text(report.technical_report),
                "proposed_actions": [
                    self.redact_action(action) for action in report.proposed_actions
                ],
            }
        )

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
