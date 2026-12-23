"""Server-side READ vs. WRITE policy, read-only SQL guard, and RBAC allowlist enforcement."""

import re
from collections.abc import Iterable
from typing import Final

from pydantic import BaseModel, ConfigDict

from incident_warroom.domain.models import ActionRisk, ApprovalStatus, ProposedAction

DEFAULT_READ_ONLY_TOOLS: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        # GitHub read-only repository & commit inspection
        ("github", "get_commit"),
        ("github", "list_commits"),
        ("github", "get_pull_request"),
        ("github", "list_recent_prs"),
        ("github", "get_workflow_run"),
        ("github", "get_file_contents"),
        ("github", "get_repository_tree"),
        ("github", "get_diff"),
        ("github", "search_code"),
        # GitLab read-only repository & merge request inspection
        ("gitlab", "get_commit"),
        ("gitlab", "list_commits"),
        ("gitlab", "get_merge_request"),
        ("gitlab", "list_recent_mrs"),
        ("gitlab", "get_file_contents"),
        ("gitlab", "get_repository_tree"),
        ("gitlab", "get_diff"),
        ("gitlab", "search_code"),
        # Generic server log MCP (read-only)
        ("server_logs", "query_logs"),
        ("server_logs", "search_logs"),
        ("server_logs", "get_error_traces"),
        ("server_logs", "tail_service_logs"),
        # Sentry observability & error logs (read-only)
        ("sentry", "get_issue"),
        ("sentry", "list_issues"),
        ("sentry", "get_issue_events"),
        ("sentry", "get_release"),
        # Linear issue tracking context (read-only)
        ("linear", "search_issues"),
        ("linear", "get_issue"),
        ("linear", "list_issues"),
        ("linear", "get_team"),
        # Internal Database MCP (strictly read-only inspection)
        ("database", "list_tables"),
        ("database", "describe_table"),
        ("database", "describe_schema"),
        ("database", "run_readonly_query"),
        ("database", "explain_query"),
    }
)

# Internal infrastructure servers where WRITE actions are unconditionally forbidden,
# even with human approval (only PR/MR/issue creation on VCS/tracker servers is permitted).
FORBIDDEN_WRITE_SERVERS: Final[frozenset[str]] = frozenset({"database", "server_logs"})

_SQL_ALLOWED_START = re.compile(r"^\s*(SELECT|WITH|EXPLAIN|SHOW|DESCRIBE)\b", re.IGNORECASE)
_SQL_FORBIDDEN_KEYWORDS = re.compile(
    r"\b("
    r"INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|MERGE|"
    r"GRANT|REVOKE|COPY|CALL|EXEC|EXECUTE|ATTACH|DETACH|VACUUM|PRAGMA|SET"
    r")\b",
    re.IGNORECASE,
)
_SQL_LINE_COMMENT = re.compile(r"--[^\n]*")
_SQL_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_STRING_LITERAL = re.compile(r"'(?:''|[^'])*'")


class DomainPolicyError(Exception):
    """Base error for server-side domain policy and HITL gate violations."""


class UnsafeQueryError(DomainPolicyError):
    """Raised when a SQL statement violates the strict read-only database guard."""


class UnauthorizedApproverError(DomainPolicyError):
    """Raised when an actor outside `AUTHORIZED_APPROVERS` attempts a HITL action."""

    def __init__(self, *, actor: str, action_id: str | None = None, reason: str = "") -> None:
        self.actor = actor
        self.action_id = action_id
        self.reason = reason or f"Actor '{actor}' is not authorized to approve or dismiss actions."
        super().__init__(self.reason)


class ActionNotFoundError(DomainPolicyError):
    """Raised when a referenced `ProposedAction` does not exist in the store."""

    def __init__(self, action_id: str) -> None:
        self.action_id = action_id
        super().__init__(f"Proposed action '{action_id}' was not found.")


class InvalidStateTransitionError(DomainPolicyError):
    """Raised when an action state transition violates the FSM or fails CAS."""

    def __init__(
        self,
        *,
        action_id: str,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        current_status: ApprovalStatus | None = None,
    ) -> None:
        self.action_id = action_id
        self.expected_status = expected_status
        self.new_status = new_status
        self.current_status = current_status
        actual = current_status.value if current_status is not None else "unknown"
        super().__init__(
            f"Cannot transition action '{action_id}' from {expected_status.value} "
            f"to {new_status.value} (current status: {actual})."
        )


def validate_readonly_sql(query: str) -> str:
    """Validate that `query` is a single, strictly read-only SQL statement.

    Rejects empty queries, stacked/multi-statement queries (`;`), and any DDL/DML
    or privilege-escalation keywords.
    """
    stripped = query.strip()
    if not stripped:
        raise UnsafeQueryError("SQL query must not be empty.")

    without_comments = _SQL_BLOCK_COMMENT.sub(" ", stripped)
    without_comments = _SQL_LINE_COMMENT.sub(" ", without_comments).strip()
    without_literals = _SQL_STRING_LITERAL.sub("''", without_comments)

    # Allow at most one optional trailing semicolon; reject stacked statements.
    body = without_literals[:-1] if without_literals.endswith(";") else without_literals
    if ";" in body:
        raise UnsafeQueryError("Multi-statement SQL queries are forbidden in read-only mode.")

    if not _SQL_ALLOWED_START.match(body):
        raise UnsafeQueryError(
            "Read-only SQL guard only permits SELECT, WITH, EXPLAIN, SHOW, or DESCRIBE statements."
        )

    forbidden_match = _SQL_FORBIDDEN_KEYWORDS.search(body)
    if forbidden_match is not None:
        keyword = forbidden_match.group(1).upper()
        raise UnsafeQueryError(f"SQL keyword '{keyword}' is forbidden in read-only mode.")

    return stripped


class PolicyDecision(BaseModel):
    """Outcome of evaluating an action or actor against server-side policy."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    requires_hitl: bool
    reason: str


class AccessPolicy:
    """Enforces the READ/WRITE execution boundary and `AUTHORIZED_APPROVERS` RBAC.

    Uses a strict deny-by-default model:
    - Only tools explicitly registered in `read_only_tools` classify as `READ`.
    - Any unknown, unregistered, or mutating tool classifies as `WRITE`.
    - Write actions targeting internal read-only infrastructure (`database`,
      `server_logs`) are unconditionally denied even with an authorized actor.
    - An empty `AUTHORIZED_APPROVERS` allowlist fails closed for all actors.
    """

    def __init__(
        self,
        authorized_approvers: Iterable[str],
        *,
        read_only_tools: Iterable[tuple[str, str]] | None = None,
        forbidden_write_servers: Iterable[str] | None = None,
    ) -> None:
        self._authorized_approvers: frozenset[str] = frozenset(
            actor.strip() for actor in authorized_approvers if actor.strip()
        )
        source_tools = DEFAULT_READ_ONLY_TOOLS if read_only_tools is None else read_only_tools
        self._read_only_tools: frozenset[tuple[str, str]] = frozenset(
            (server.strip().lower(), tool.strip().lower())
            for server, tool in source_tools
            if server.strip() and tool.strip()
        )
        source_forbidden = (
            FORBIDDEN_WRITE_SERVERS if forbidden_write_servers is None else forbidden_write_servers
        )
        self._forbidden_write_servers: frozenset[str] = frozenset(
            server.strip().lower() for server in source_forbidden if server.strip()
        )

    @property
    def authorized_approvers(self) -> frozenset[str]:
        """Return the configured allowlist of authorized human approvers."""
        return self._authorized_approvers

    @property
    def read_only_tools(self) -> frozenset[tuple[str, str]]:
        """Return the normalized `(server, tool_name)` read-only allowlist."""
        return self._read_only_tools

    @property
    def forbidden_write_servers(self) -> frozenset[str]:
        """Return servers where write operations are unconditionally prohibited."""
        return self._forbidden_write_servers

    def classify_tool(self, server: str, tool_name: str) -> ActionRisk:
        """Classify a `(server, tool_name)` pair as READ or WRITE (deny-by-default)."""
        normalized_server = server.strip().lower()
        normalized_tool = tool_name.strip().lower()
        if not normalized_server or not normalized_tool:
            return ActionRisk.WRITE
        if (normalized_server, normalized_tool) in self._read_only_tools:
            return ActionRisk.READ
        return ActionRisk.WRITE

    def is_authorized_approver(self, actor: str) -> bool:
        """Return whether `actor` belongs to the `AUTHORIZED_APPROVERS` allowlist.

        Matching is fail-closed and exact (case-sensitive, no untrusted whitespace
        stripping on incoming actor tokens).
        """
        if not actor or actor != actor.strip():
            return False
        return actor in self._authorized_approvers

    def evaluate_action(self, action: ProposedAction, actor: str | None = None) -> PolicyDecision:
        """Evaluate whether an action may execute directly or requires HITL approval.

        Server-side classification always overrides any untrusted `action.risk`
        claim attempting to downgrade a write tool to `READ`. Write actions against
        read-only internal infrastructure (`database`, `server_logs`) are always denied.
        """
        normalized_server = action.target_server.strip().lower()
        server_risk = self.classify_tool(normalized_server, action.tool_name)
        effective_risk = (
            ActionRisk.WRITE
            if server_risk is ActionRisk.WRITE or action.risk is ActionRisk.WRITE
            else ActionRisk.READ
        )

        if effective_risk is ActionRisk.READ:
            if normalized_server == "database" and "query" in action.arguments:
                try:
                    validate_readonly_sql(str(action.arguments["query"]))
                except UnsafeQueryError as exc:
                    return PolicyDecision(
                        allowed=False,
                        requires_hitl=False,
                        reason=f"Blocked unsafe database query: {exc}",
                    )
            return PolicyDecision(
                allowed=True,
                requires_hitl=False,
                reason="Read-only tool permitted without HITL approval.",
            )

        if normalized_server in self._forbidden_write_servers:
            return PolicyDecision(
                allowed=False,
                requires_hitl=True,
                reason=(
                    f"Write actions are unconditionally forbidden on server '{normalized_server}'."
                ),
            )

        if actor is None:
            return PolicyDecision(
                allowed=False,
                requires_hitl=True,
                reason="Write action requires an authorized human approver.",
            )

        if not self.is_authorized_approver(actor):
            return PolicyDecision(
                allowed=False,
                requires_hitl=True,
                reason=f"Actor '{actor}' is not in AUTHORIZED_APPROVERS.",
            )

        return PolicyDecision(
            allowed=True,
            requires_hitl=True,
            reason=f"Write action authorized by '{actor}'.",
        )
