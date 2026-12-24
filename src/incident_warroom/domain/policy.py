"""Server-side READ/WRITE allowlists and RBAC policy evaluation."""

from collections.abc import Iterable
from typing import Final

from pydantic import BaseModel, ConfigDict

from incident_warroom.domain.errors import (
    ActionNotFoundError,
    ActionNotPermittedError,
    DomainPolicyError,
    InvalidStateTransitionError,
    ProtectedPathError,
    UnauthorizedApproverError,
    UnsafeQueryError,
)
from incident_warroom.domain.guards import (
    PROTECTED_PATH_PATTERNS,
    extract_action_paths,
    validate_pr_paths,
    validate_readonly_sql,
)
from incident_warroom.domain.models import ActionRisk, ProposedAction

DEFAULT_READ_ONLY_TOOLS: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        # GitHub read-only inspection
        ("github", "get_commit"),
        ("github", "list_commits"),
        ("github", "get_pull_request"),
        ("github", "list_recent_prs"),
        ("github", "get_workflow_run"),
        ("github", "get_file_contents"),
        ("github", "get_repository_tree"),
        ("github", "get_diff"),
        ("github", "search_code"),
        # GitLab read-only inspection
        ("gitlab", "get_commit"),
        ("gitlab", "list_commits"),
        ("gitlab", "get_merge_request"),
        ("gitlab", "list_recent_mrs"),
        ("gitlab", "get_file_contents"),
        ("gitlab", "get_repository_tree"),
        ("gitlab", "get_diff"),
        ("gitlab", "search_code"),
        # Optional server logs, Sentry, and Linear (read-only)
        ("server_logs", "query_logs"),
        ("server_logs", "search_logs"),
        ("server_logs", "get_error_traces"),
        ("server_logs", "tail_service_logs"),
        ("sentry", "get_issue"),
        ("sentry", "list_issues"),
        ("sentry", "get_issue_events"),
        ("sentry", "get_release"),
        ("linear", "search_issues"),
        ("linear", "get_issue"),
        ("linear", "list_issues"),
        ("linear", "get_team"),
        # Optional internal Database MCP (read-only inspection)
        ("database", "list_tables"),
        ("database", "describe_table"),
        ("database", "describe_schema"),
        ("database", "run_readonly_query"),
        ("database", "explain_query"),
    }
)

# Deny-by-default write allowlist: EVERY server/tool is non-writable except
# opening Pull Requests / Merge Requests on Git repositories after human approval.
DEFAULT_ALLOWED_WRITE_TOOLS: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        ("github", "create_pull_request"),
        ("gitlab", "create_merge_request"),
    }
)


class PolicyDecision(BaseModel):
    """Outcome of evaluating an action or actor against server-side policy."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    requires_human_approval: bool
    reason: str


class AccessPolicy:
    """Enforces deny-by-default READ/WRITE allowlists, protected PR paths, and RBAC.

    Everything is non-writable except Pull Request / Merge Request creation on
    Git repositories (`DEFAULT_ALLOWED_WRITE_TOOLS`), which still requires an
    approver in `AUTHORIZED_APPROVERS` and safe repository paths.
    """

    def __init__(
        self,
        authorized_approvers: Iterable[str],
        *,
        read_only_tools: Iterable[tuple[str, str]] | None = None,
        allowed_write_tools: Iterable[tuple[str, str]] | None = None,
        protected_path_patterns: Iterable[str] | None = None,
    ) -> None:
        self.authorized_approvers: Final[frozenset[str]] = frozenset(
            actor.strip() for actor in authorized_approvers if actor.strip()
        )
        source_reads = DEFAULT_READ_ONLY_TOOLS if read_only_tools is None else read_only_tools
        self.read_only_tools: Final[frozenset[tuple[str, str]]] = frozenset(
            (server.strip().lower(), tool.strip().lower())
            for server, tool in source_reads
            if server.strip() and tool.strip()
        )
        source_writes = (
            DEFAULT_ALLOWED_WRITE_TOOLS if allowed_write_tools is None else allowed_write_tools
        )
        self.allowed_write_tools: Final[frozenset[tuple[str, str]]] = frozenset(
            (server.strip().lower(), tool.strip().lower())
            for server, tool in source_writes
            if server.strip() and tool.strip()
        )
        self.protected_path_patterns: Final[tuple[str, ...]] = (
            PROTECTED_PATH_PATTERNS
            if protected_path_patterns is None
            else tuple(protected_path_patterns)
        )

    def classify_tool(self, server: str, tool_name: str) -> ActionRisk:
        """Classify a `(server, tool_name)` pair as READ or WRITE (deny-by-default)."""
        pair = (server.strip().lower(), tool_name.strip().lower())
        if pair[0] and pair[1] and pair in self.read_only_tools:
            return ActionRisk.READ
        return ActionRisk.WRITE

    def is_authorized_approver(self, actor: str) -> bool:
        """Return whether `actor` matches `AUTHORIZED_APPROVERS` (exact, fail-closed)."""
        return bool(actor) and actor == actor.strip() and actor in self.authorized_approvers

    def validate_action_policy(self, action: ProposedAction) -> None:
        """Validate tool allowlists, SQL safety, and protected paths independent of actor RBAC."""
        normalized_server = action.target_server.strip().lower()
        normalized_tool = action.tool_name.strip().lower()
        server_risk = self.classify_tool(normalized_server, normalized_tool)
        effective_risk = (
            ActionRisk.WRITE
            if server_risk is ActionRisk.WRITE or action.risk is ActionRisk.WRITE
            else ActionRisk.READ
        )

        if effective_risk is ActionRisk.READ:
            if normalized_server == "database" and "query" in action.arguments:
                validate_readonly_sql(str(action.arguments["query"]))
            return

        if (normalized_server, normalized_tool) not in self.allowed_write_tools:
            raise ActionNotPermittedError(
                action_id=action.action_id,
                reason=(
                    f"Write tool '{normalized_server}:{normalized_tool}' is not permitted; "
                    "only PR/MR creation on Git repositories is allowed."
                ),
            )

        if candidate_paths := extract_action_paths(action.arguments):
            validate_pr_paths(
                candidate_paths,
                protected_patterns=self.protected_path_patterns,
            )

    def evaluate_action(self, action: ProposedAction, actor: str | None = None) -> PolicyDecision:
        """Evaluate whether an action may execute directly or requires human approval."""
        normalized_server = action.target_server.strip().lower()
        normalized_tool = action.tool_name.strip().lower()
        server_risk = self.classify_tool(normalized_server, normalized_tool)
        effective_risk = (
            ActionRisk.WRITE
            if server_risk is ActionRisk.WRITE or action.risk is ActionRisk.WRITE
            else ActionRisk.READ
        )

        try:
            self.validate_action_policy(action)
        except UnsafeQueryError as exc:
            return PolicyDecision(
                allowed=False,
                requires_human_approval=False,
                reason=f"Blocked unsafe database query: {exc}",
            )
        except ProtectedPathError as exc:
            return PolicyDecision(
                allowed=False,
                requires_human_approval=True,
                reason=f"Blocked protected repository path: {exc}",
            )
        except ActionNotPermittedError as exc:
            return PolicyDecision(
                allowed=False,
                requires_human_approval=True,
                reason=exc.reason,
            )

        if effective_risk is ActionRisk.READ:
            return PolicyDecision(
                allowed=True,
                requires_human_approval=False,
                reason="Read-only tool permitted without human approval.",
            )

        if actor is None:
            return PolicyDecision(
                allowed=False,
                requires_human_approval=True,
                reason="Write action requires an authorized human approver.",
            )
        if not self.is_authorized_approver(actor):
            return PolicyDecision(
                allowed=False,
                requires_human_approval=True,
                reason=f"Actor '{actor}' is not in AUTHORIZED_APPROVERS.",
            )

        return PolicyDecision(
            allowed=True,
            requires_human_approval=True,
            reason=f"Write action authorized by '{actor}'.",
        )


__all__ = [
    "DEFAULT_ALLOWED_WRITE_TOOLS",
    "DEFAULT_READ_ONLY_TOOLS",
    "PROTECTED_PATH_PATTERNS",
    "AccessPolicy",
    "ActionNotFoundError",
    "ActionNotPermittedError",
    "DomainPolicyError",
    "InvalidStateTransitionError",
    "PolicyDecision",
    "ProtectedPathError",
    "UnauthorizedApproverError",
    "UnsafeQueryError",
    "validate_pr_paths",
    "validate_readonly_sql",
]
