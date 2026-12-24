"""Unit tests for domain models, READ/WRITE classification, and RBAC allowlist policy."""

from datetime import UTC, datetime

import pytest

from incident_warroom.domain.models import (
    ActionRisk,
    ApprovalStatus,
    IncidentEvent,
    IncidentSource,
    McpToolDescriptor,
    ProposedAction,
    build_idempotency_key,
    is_valid_transition,
)
from incident_warroom.domain.policy import (
    AccessPolicy,
    ProtectedPathError,
    UnsafeQueryError,
    validate_pr_paths,
    validate_readonly_sql,
)


def _make_action(
    *,
    target_server: str = "github",
    tool_name: str = "create_revert_pr",
    risk: ActionRisk = ActionRisk.WRITE,
) -> ProposedAction:
    return ProposedAction(
        action_id="act-1",
        incident_id="inc-1",
        tool_name=tool_name,
        target_server=target_server,
        risk=risk,
        description="Test action",
        arguments={"sha": "abc1234"},
        idempotency_key=build_idempotency_key(
            incident_id="inc-1",
            target_server=target_server,
            tool_name=tool_name,
            arguments={"sha": "abc1234"},
        ),
    )


@pytest.mark.parametrize(
    ("server", "tool_name"),
    [
        ("github", "get_commit"),
        ("github", "list_recent_prs"),
        ("github", "get_repository_tree"),
        ("GITHUB", "  Get_Commit  "),
        ("gitlab", "get_merge_request"),
        ("server_logs", "query_logs"),
        ("sentry", "get_issue"),
        ("linear", "search_issues"),
        ("database", "describe_schema"),
        ("loki", "tail_service_logs"),
    ],
)
def test_classify_unannotated_safe_read_prefix_tools(server: str, tool_name: str) -> None:
    """Unannotated tools with safe read-only prefixes and no mutating verbs classify as READ."""
    policy = AccessPolicy(authorized_approvers=frozenset())
    assert policy.classify_tool(server, tool_name) is ActionRisk.READ


@pytest.mark.parametrize(
    ("server", "tool_name"),
    [
        ("github", "create_pull_request"),
        ("github", "revert_commit"),
        ("linear", "create_issue"),
        ("sentry", "resolve_issue"),
        ("github", "unregistered_tool"),
        ("github", "get_or_create_branch"),
        ("server_logs", "list_and_delete_logs"),
        ("database", "run_readonly_query"),
        ("", "get_commit"),
        ("github", "   "),
    ],
)
def test_classify_write_and_unknown_tools_deny_by_default(server: str, tool_name: str) -> None:
    """Mutating, ambiguous, and non-read-prefixed unannotated tools default to WRITE."""
    policy = AccessPolicy(authorized_approvers=frozenset())
    assert policy.classify_tool(server, tool_name) is ActionRisk.WRITE


def test_classify_discovered_tool_uses_mcp_annotations_first_and_overrides() -> None:
    """Explicit MCP `ToolAnnotations` take precedence over tool naming heuristics."""
    policy = AccessPolicy(
        authorized_approvers=frozenset(),
        extra_read_only_tools=[("database", "query")],
    )

    # Explicit read_only_hint=True allows non-prefixed names like `run_readonly_query`.
    annotated_read = McpToolDescriptor(
        server="database",
        name="run_readonly_query",
        read_only_hint=True,
        destructive_hint=False,
    )
    assert policy.classify_discovered_tool(annotated_read) is ActionRisk.READ

    # Explicit read_only_hint=False or destructive_hint=True overrides innocent `get_` prefix!
    misleading_write = McpToolDescriptor(
        server="github",
        name="get_commit",
        read_only_hint=False,
    )
    assert policy.classify_discovered_tool(misleading_write) is ActionRisk.WRITE

    destructive_read_name = McpToolDescriptor(
        server="database",
        name="list_tables",
        read_only_hint=True,
        destructive_hint=True,
    )
    assert policy.classify_discovered_tool(destructive_read_name) is ActionRisk.WRITE

    # Explicit operator override handles legacy unannotated bare names like Postgres `query`.
    legacy_query = McpToolDescriptor(server="database", name="query")
    assert policy.classify_discovered_tool(legacy_query) is ActionRisk.READ


def test_empty_approver_allowlist_fails_closed() -> None:
    """An empty or whitespace-only AUTHORIZED_APPROVERS rejects every actor."""
    empty_policy = AccessPolicy(authorized_approvers=frozenset())
    blank_policy = AccessPolicy(authorized_approvers=["", "   "])

    assert empty_policy.authorized_approvers == frozenset()
    assert blank_policy.authorized_approvers == frozenset()
    assert empty_policy.is_authorized_approver("discord:12345") is False
    assert blank_policy.is_authorized_approver("") is False


def test_actor_rbac_whitespace_and_case_edge_cases() -> None:
    """Allowlist strips config entries while matching incoming actors strictly."""
    policy = AccessPolicy(authorized_approvers=["  discord:12345  ", "telegram:67890"])

    assert policy.is_authorized_approver("discord:12345") is True
    assert policy.is_authorized_approver("telegram:67890") is True
    assert policy.is_authorized_approver("DISCORD:12345") is False
    assert policy.is_authorized_approver(" discord:12345 ") is False
    assert policy.is_authorized_approver("discord:99999") is False
    assert policy.is_authorized_approver("") is False


def test_evaluate_action_decisions_and_server_side_risk_override() -> None:
    """Evaluate READ vs WRITE actions and block client-spoofed READ claims on write tools."""
    policy = AccessPolicy(authorized_approvers=["discord:oncall-1"])

    read_action = _make_action(
        target_server="github",
        tool_name="get_commit",
        risk=ActionRisk.READ,
    )
    read_decision = policy.evaluate_action(read_action)
    assert read_decision.allowed is True
    assert read_decision.requires_human_approval is False

    write_action = _make_action(
        target_server="github",
        tool_name="create_pull_request",
        risk=ActionRisk.WRITE,
    )
    no_actor = policy.evaluate_action(write_action)
    assert no_actor.allowed is False
    assert no_actor.requires_human_approval is True

    unauthorized = policy.evaluate_action(write_action, actor="discord:intruder")
    assert unauthorized.allowed is False
    assert unauthorized.requires_human_approval is True

    authorized = policy.evaluate_action(write_action, actor="discord:oncall-1")
    assert authorized.allowed is True
    assert authorized.requires_human_approval is True

    spoofed_read = _make_action(
        target_server="github",
        tool_name="create_pull_request",
        risk=ActionRisk.READ,
    )
    spoofed_decision = policy.evaluate_action(spoofed_read, actor=None)
    assert spoofed_decision.allowed is False
    assert spoofed_decision.requires_human_approval is True


def test_domain_helpers_idempotency_fsm_and_utc_normalization() -> None:
    """Verify deterministic idempotency keys, FSM transition rules, and UTC normalization."""
    key_a = build_idempotency_key(
        incident_id="inc-42",
        target_server="GitHub",
        tool_name="Revert_Commit",
        arguments={"b": 2, "a": 1},
    )
    key_b = build_idempotency_key(
        incident_id="inc-42",
        target_server="github",
        tool_name="revert_commit",
        arguments={"a": 1, "b": 2},
    )
    key_c = build_idempotency_key(
        incident_id="inc-42",
        target_server="github",
        tool_name="revert_commit",
        arguments={"a": 1, "b": 3},
    )
    assert key_a == key_b
    assert key_a != key_c

    assert is_valid_transition(ApprovalStatus.PENDING, ApprovalStatus.APPROVED) is True
    assert is_valid_transition(ApprovalStatus.PENDING, ApprovalStatus.DISMISSED) is True
    assert is_valid_transition(ApprovalStatus.APPROVED, ApprovalStatus.EXECUTED) is True
    assert is_valid_transition(ApprovalStatus.APPROVED, ApprovalStatus.FAILED) is True
    assert is_valid_transition(ApprovalStatus.DISMISSED, ApprovalStatus.APPROVED) is False
    assert is_valid_transition(ApprovalStatus.EXECUTED, ApprovalStatus.APPROVED) is False
    assert is_valid_transition(ApprovalStatus.PENDING, ApprovalStatus.EXECUTED) is False

    naive_dt = datetime(2026, 12, 23, 12, 0, 0)
    event = IncidentEvent(
        event_id="evt-1",
        source=IncidentSource.SENTRY,
        title="Spike in 500s",
        summary="NullPointerError",
        service="checkout",
        received_at=naive_dt,
    )
    assert event.received_at.tzinfo is UTC


@pytest.mark.parametrize(
    "query",
    [
        "SELECT id, status FROM orders WHERE id = 42",
        "SELECT EXTRACT(EPOCH FROM created_at) AS age_s FROM v_order_diagnostics",
        "SELECT 'DELETE FROM users' AS note FROM audit_items;",
        "WITH recent AS (SELECT * FROM events LIMIT 10) SELECT * FROM recent",
        "EXPLAIN SELECT * FROM payments WHERE created_at > '2026-01-01'",
        "DESCRIBE orders",
        "SHOW TABLES",
    ],
)
def test_readonly_sql_guard_allows_safe_queries(query: str) -> None:
    """Valid single-statement read-only SQL passes validation."""
    assert validate_readonly_sql(query) == query.strip()


@pytest.mark.parametrize(
    "query",
    [
        "",
        "   ",
        "DELETE FROM users WHERE id = 1",
        "UPDATE orders SET status = 'paid'",
        "INSERT INTO users (name) VALUES ('mallory')",
        "DROP TABLE orders",
        "SELECT * FROM users; DROP TABLE users",
        "WITH x AS (SELECT 1) DELETE FROM orders",
        "/* safe? */ SELECT 1; UPDATE accounts SET balance = 0",
        "PRAGMA writable_schema = ON",
    ],
)
def test_readonly_sql_guard_rejects_mutating_or_stacked_queries(query: str) -> None:
    """Any DDL/DML, pragma, or multi-statement SQL raises `UnsafeQueryError`."""
    with pytest.raises(UnsafeQueryError):
        validate_readonly_sql(query)


@pytest.mark.parametrize(
    ("server", "tool_name"),
    [
        ("database", "execute_sql"),
        ("server_logs", "purge_logs"),
        ("sentry", "resolve_issue"),
        ("linear", "create_issue"),
        ("github", "merge_pull_request"),
        ("github", "delete_branch"),
        ("gitlab", "merge_merge_request"),
        ("unknown_server", "anything"),
    ],
)
def test_all_writes_except_git_pr_mr_creation_are_unconditionally_denied(
    server: str,
    tool_name: str,
) -> None:
    """Every write tool outside Git PR/MR creation is denied even for authorized approvers."""
    policy = AccessPolicy(authorized_approvers=["discord:oncall-1"])
    action = _make_action(target_server=server, tool_name=tool_name, risk=ActionRisk.WRITE)
    decision = policy.evaluate_action(action, actor="discord:oncall-1")
    assert decision.allowed is False
    assert "only PR/MR creation" in decision.reason


def test_unsafe_db_query_is_blocked_even_on_readonly_tool() -> None:
    """Mutating or stacked SQL is blocked by the read-only SQL sanity guard."""
    policy = AccessPolicy(authorized_approvers=["discord:oncall-1"])
    descriptor = McpToolDescriptor(
        server="database",
        name="run_readonly_query",
        read_only_hint=True,
    )
    unsafe_readonly_call = ProposedAction(
        action_id="act-db-sql",
        incident_id="inc-1",
        tool_name="run_readonly_query",
        target_server="database",
        risk=ActionRisk.READ,
        description="Inspect orders",
        arguments={"query": "SELECT * FROM orders; DROP TABLE orders"},
        idempotency_key=build_idempotency_key(
            incident_id="inc-1",
            target_server="database",
            tool_name="run_readonly_query",
            arguments={"query": "SELECT * FROM orders; DROP TABLE orders"},
        ),
    )
    unsafe_decision = policy.evaluate_action(
        unsafe_readonly_call,
        actor="discord:oncall-1",
        descriptor=descriptor,
    )
    assert unsafe_decision.allowed is False
    assert "unsafe database query" in unsafe_decision.reason.lower()


@pytest.mark.parametrize(
    "path",
    [
        ".gitlab-ci.yml",
        ".gitlab/ci/deploy.yml",
        ".github/workflows/release.yml",
        "Dockerfile",
        "Dockerfile.prod",
        "docker-compose.yml",
        "infra/main.tf",
        "k8s/deployment.yaml",
        ".env",
        ".env.production",
        "/etc/passwd",
        "src/../../.gitlab-ci.yml",
    ],
)
def test_protected_pr_path_guard_blocks_ci_infra_and_secrets(path: str) -> None:
    """Bot-proposed PRs/MRs cannot modify CI/CD, container, infra, or secret files."""
    with pytest.raises(ProtectedPathError):
        validate_pr_paths([path])


def test_protected_pr_path_guard_allows_app_code_and_blocks_in_policy() -> None:
    """Normal source/test files pass, while protected paths are denied even for approvers."""
    safe_paths = validate_pr_paths(
        ["src/checkout/pricing.py", "tests/test_pricing.py", ".env.example"]
    )
    assert safe_paths == ["src/checkout/pricing.py", "tests/test_pricing.py", ".env.example"]

    policy = AccessPolicy(authorized_approvers=["telegram:dev-1"])

    safe_mr = ProposedAction(
        action_id="act-mr-safe",
        incident_id="inc-9",
        tool_name="create_merge_request",
        target_server="gitlab",
        risk=ActionRisk.WRITE,
        description="Fix null dereference in pricing",
        arguments={"files": ["src/checkout/pricing.py", "tests/test_pricing.py"]},
        idempotency_key=build_idempotency_key(
            incident_id="inc-9",
            target_server="gitlab",
            tool_name="create_merge_request",
            arguments={"files": ["src/checkout/pricing.py", "tests/test_pricing.py"]},
        ),
    )
    assert policy.evaluate_action(safe_mr, actor="telegram:dev-1").allowed is True

    unsafe_mr = ProposedAction(
        action_id="act-mr-ci",
        incident_id="inc-9",
        tool_name="create_merge_request",
        target_server="gitlab",
        risk=ActionRisk.WRITE,
        description="Tweak pipeline and pricing",
        arguments={"files": ["src/checkout/pricing.py", ".gitlab-ci.yml"]},
        idempotency_key=build_idempotency_key(
            incident_id="inc-9",
            target_server="gitlab",
            tool_name="create_merge_request",
            arguments={"files": ["src/checkout/pricing.py", ".gitlab-ci.yml"]},
        ),
    )
    blocked = policy.evaluate_action(unsafe_mr, actor="telegram:dev-1")
    assert blocked.allowed is False
    assert "protected repository path" in blocked.reason.lower()
