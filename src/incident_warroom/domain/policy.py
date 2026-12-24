"""Server-side dynamic READ/WRITE classification, write allowlists, and RBAC."""

import re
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
from incident_warroom.domain.models import ActionRisk, McpToolDescriptor, ProposedAction

# Safe read-only tool-name prefixes used ONLY as fallback when a legacy MCP server
# omits `ToolAnnotations.read_only_hint` (`None`).
READ_ONLY_TOOL_PREFIXES: Final[tuple[str, ...]] = (
    "get_",
    "list_",
    "search_",
    "read_",
    "describe_",
    "fetch_",
    "show_",
    "explain_",
    "query_",
    "find_",
    "inspect_",
    "tail_",
)

# Mutating verb tokens that always disqualify an unannotated tool from read-only access.
MUTATING_TOOL_TOKENS: Final[frozenset[str]] = frozenset(
    {
        "alter",
        "approve",
        "close",
        "create",
        "delete",
        "drop",
        "exec",
        "execute",
        "force",
        "grant",
        "insert",
        "merge",
        "patch",
        "post",
        "purge",
        "push",
        "put",
        "remove",
        "reopen",
        "resolve",
        "revert",
        "revoke",
        "set",
        "truncate",
        "update",
        "write",
    }
)

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_SAFE_NOUN_PHRASES = re.compile(r"(?<![a-z0-9])merge_requests?(?![a-z0-9])")

# Deny-by-default write allowlist: EVERY server/tool is non-writable except
# opening Pull Requests / Merge Requests on Git repositories after human approval.
DEFAULT_ALLOWED_WRITE_TOOLS: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        ("github", "create_pull_request"),
        ("gitlab", "create_merge_request"),
    }
)


def _matches_safe_readonly_name(tool_name: str) -> bool:
    normalized = tool_name.strip().lower()
    if not normalized or not normalized.startswith(READ_ONLY_TOOL_PREFIXES):
        return False
    scrubbed = _SAFE_NOUN_PHRASES.sub("mr", normalized)
    tokens = {tok for tok in _TOKEN_SPLIT.split(scrubbed) if tok}
    return tokens.isdisjoint(MUTATING_TOOL_TOKENS)


class PolicyDecision(BaseModel):
    """Outcome of evaluating an action or actor against server-side policy."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    requires_human_approval: bool
    reason: str


class AccessPolicy:
    """Enforces dynamic READ filtering, strict WRITE allowlists, protected PR paths, and RBAC.

    Read-only classification (annotation-first, fail-closed):
    1. Explicit `destructive_hint=True` or `read_only_hint=False` -> `WRITE`.
    2. Explicit `read_only_hint=True` -> `READ`.
    3. Explicit `extra_read_only_tools` override -> `READ`.
    4. Unannotated legacy tools (`read_only_hint=None`): `READ` only if starting with
       a safe read-only prefix and containing no mutating verb tokens; else `WRITE`.

    Write execution is unconditionally denied for every server/tool EXCEPT Git PR/MR
    creation (`DEFAULT_ALLOWED_WRITE_TOOLS`) with safe paths and `AUTHORIZED_APPROVERS`.
    """

    def __init__(
        self,
        authorized_approvers: Iterable[str],
        *,
        extra_read_only_tools: Iterable[tuple[str, str]] | None = None,
        allowed_write_tools: Iterable[tuple[str, str]] | None = None,
        protected_path_patterns: Iterable[str] | None = None,
    ) -> None:
        self.authorized_approvers: Final[frozenset[str]] = frozenset(
            actor.strip() for actor in authorized_approvers if actor.strip()
        )
        self.extra_read_only_tools: Final[frozenset[tuple[str, str]]] = frozenset(
            (server.strip().lower(), tool.strip().lower())
            for server, tool in (extra_read_only_tools or ())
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

    def classify_discovered_tool(self, tool: McpToolDescriptor) -> ActionRisk:
        """Classify a dynamically discovered MCP tool using annotations first, then safe prefix."""
        if tool.destructive_hint is True or tool.read_only_hint is False:
            return ActionRisk.WRITE
        if tool.read_only_hint is True:
            return ActionRisk.READ
        return self.classify_tool(tool.server, tool.name)

    def classify_tool(
        self,
        server: str,
        tool_name: str,
        *,
        descriptor: McpToolDescriptor | None = None,
    ) -> ActionRisk:
        """Classify a `(server, tool_name)` pair as READ or WRITE (deny-by-default)."""
        if descriptor is not None:
            return self.classify_discovered_tool(descriptor)

        pair = (server.strip().lower(), tool_name.strip().lower())
        if not pair[0] or not pair[1]:
            return ActionRisk.WRITE
        if pair in self.extra_read_only_tools:
            return ActionRisk.READ
        if _matches_safe_readonly_name(pair[1]):
            return ActionRisk.READ
        return ActionRisk.WRITE

    def is_authorized_approver(self, actor: str) -> bool:
        """Return whether `actor` matches `AUTHORIZED_APPROVERS` (exact, fail-closed)."""
        return bool(actor) and actor == actor.strip() and actor in self.authorized_approvers

    def validate_action_policy(
        self,
        action: ProposedAction,
        *,
        descriptor: McpToolDescriptor | None = None,
    ) -> None:
        """Validate tool allowlists, SQL safety, and protected paths independent of actor RBAC."""
        normalized_server = action.target_server.strip().lower()
        normalized_tool = action.tool_name.strip().lower()
        server_risk = self.classify_tool(normalized_server, normalized_tool, descriptor=descriptor)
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

    def evaluate_action(
        self,
        action: ProposedAction,
        actor: str | None = None,
        *,
        descriptor: McpToolDescriptor | None = None,
    ) -> PolicyDecision:
        """Evaluate whether an action may execute directly or requires human approval."""
        normalized_server = action.target_server.strip().lower()
        normalized_tool = action.tool_name.strip().lower()
        server_risk = self.classify_tool(normalized_server, normalized_tool, descriptor=descriptor)
        effective_risk = (
            ActionRisk.WRITE
            if server_risk is ActionRisk.WRITE or action.risk is ActionRisk.WRITE
            else ActionRisk.READ
        )

        try:
            self.validate_action_policy(action, descriptor=descriptor)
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
    "MUTATING_TOOL_TOKENS",
    "PROTECTED_PATH_PATTERNS",
    "READ_ONLY_TOOL_PREFIXES",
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
