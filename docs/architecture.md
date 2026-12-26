# Architecture & Domain Model

This document covers the internal contracts, Human-in-the-Loop approval sequence, action state machine, and engineering trade-offs behind `incident-warroom`. For the high-level system overview, see [README.md](../README.md).

## Full Domain & Contract Class Model

```mermaid
classDiagram
    direction LR

    class ChatAdapter {
        <<Protocol>>
        +platform: str
        +post_report(report, server_health, telemetry) str
        +post_notice(text) None
        +update_action_status(message_id, action) None
        +start() None
        +stop() None
    }

    class TelegramAdapter
    class DiscordAdapter
    class WebhookAdapter
    class MemoryAdapter

    ChatAdapter <|.. TelegramAdapter
    ChatAdapter <|.. DiscordAdapter
    ChatAdapter <|.. WebhookAdapter
    ChatAdapter <|.. MemoryAdapter

    class InboundMessage {
        +message_id: str
        +platform: str
        +channel_id: str
        +sender: str
        +text: str
        +repository: Optional~str~
        +received_at: datetime
    }

    class ApprovalCallback {
        +action_id: str
        +actor: str
        +decision: str
        +platform: str
        +callback_id: str
    }

    class IncidentEvent {
        +event_id: str
        +source: IncidentSource
        +title: str
        +summary: str
        +service: str
        +repository: Optional~str~
        +channel_id: Optional~str~
        +requested_by: Optional~str~
        +raw_payload: dict
        +received_at: datetime
    }

    class AggregatedContext {
        +incident_id: str
        +evidence: dict
        +server_health: dict~str, McpServerHealth~
        +degraded_servers: list~str~
        +skipped_servers: list~str~
        +latencies_ms: dict~str, float~
    }

    class InvestigationReport {
        +incident_id: str
        +root_cause_summary: str
        +non_technical_summary: str
        +technical_report: str
        +confidence: float
        +citations: list~Citation~
        +proposed_actions: list~ProposedAction~
        +degraded_sources: list~str~
        +skipped_optional_sources: list~str~
    }

    class Citation {
        +source: str
        +identifier: str
        +url: Optional~str~
        +verified: bool
    }

    class ProposedAction {
        +action_id: str
        +incident_id: str
        +tool_name: str
        +target_server: str
        +risk: ActionRisk
        +description: str
        +arguments: dict
        +idempotency_key: str
        +status: ApprovalStatus
    }

    class AuditEntry {
        +entry_id: str
        +incident_id: str
        +action_id: Optional~str~
        +actor: str
        +event_type: str
        +detail: dict
        +recorded_at: datetime
    }

    class TriageResult {
        +report: InvestigationReport
        +telemetry: TriageTelemetry
    }

    class TriageTelemetry {
        +incident_id: str
        +model_name: str
        +latency_ms: float
        +input_tokens: int
        +output_tokens: int
        +estimated_cost_usd: float
        +mcp_latencies_ms: dict
    }

    class AccessPolicy {
        +authorized_approvers: frozenset~str~
        +extra_read_only_tools: frozenset
        +allowed_write_tools: frozenset
        +classify_discovered_tool(tool) ActionRisk
        +classify_tool(server, tool_name) ActionRisk
        +is_authorized_approver(actor) bool
        +evaluate_action(action, actor) PolicyDecision
    }

    class PolicyDecision {
        +allowed: bool
        +requires_human_approval: bool
        +reason: str
    }

    class ApprovalStore {
        <<Protocol>>
        +initialize() None
        +enqueue_action(action) ProposedAction
        +get_action(action_id) Optional~ProposedAction~
        +transition_action(action_id, expected, new, actor) ProposedAction
        +append_audit(entry) None
        +list_audit_entries(incident_id) list~AuditEntry~
    }

    class SqliteApprovalStore {
        +db_path: Path
    }

    class ApprovalGateService {
        +propose_action(action) ProposedAction
        +approve(action_id, actor) ProposedAction
        +dismiss(action_id, actor) ProposedAction
        +handle_callback(callback) ProposedAction
    }

    class McpProvider {
        <<Protocol>>
        +server_name: McpServerName
        +list_tools() list~McpToolDescriptor~
        +fetch_context(event) dict
        +execute_tool(tool_name, arguments) dict
    }

    class OfflineFakeMcpServer {
        +server_name: McpServerName
    }

    class McpRegistry {
        +discover_readonly_tools() DiscoveredToolset
        +gather_incident_context(event) AggregatedContext
        +execute_approved_action(action) dict
    }

    InvestigationReport *-- Citation
    InvestigationReport *-- ProposedAction
    TriageResult *-- InvestigationReport
    TriageResult *-- TriageTelemetry
    ApprovalStore <|.. SqliteApprovalStore
    McpProvider <|.. OfflineFakeMcpServer
    McpRegistry o-- McpProvider
    McpRegistry --> AggregatedContext
    AccessPolicy --> PolicyDecision
    ApprovalGateService --> AccessPolicy
    ApprovalGateService --> ApprovalStore
    ApprovalGateService ..> ApprovalCallback : handles
    SqliteApprovalStore --> ProposedAction
    SqliteApprovalStore --> AuditEntry
    ChatAdapter ..> InboundMessage
    ChatAdapter ..> ApprovalCallback
    ChatAdapter ..> InvestigationReport
    IncidentEvent ..> AggregatedContext
```

## Human-in-the-Loop End-to-End Sequence

```mermaid
sequenceDiagram
    actor Reporter as Team Member (Chat)
    participant Adapter as ChatAdapter (Telegram/Discord/Webhook)
    participant App as AppContainer (api/container.py)
    participant Registry as McpRegistry (Read-Only Discovery)
    participant Agent as TriageOrchestrator (Zero Write Tools)
    participant Gate as ApprovalGateService + SQLite
    actor Approver as Authorized Approver (RBAC)
    participant VCS as GitHub / GitLab MCP

    Reporter->>Adapter: Bug report in channel
    Adapter->>App: InboundMessage -> IncidentEvent (asks for repo first if omitted)
    App->>Registry: discover_readonly_tools() (fail-closed)
    Registry-->>App: Verified read-only FunctionToolset (writes stripped)
    App->>Agent: investigate_with_discovery(event, toolset) (Turn-0 repo-graph.json pre-check)
    Agent->>Registry: Read-only repo / log / DB-view calls
    Registry-->>Agent: Bounded read-only evidence + MCP health
    Agent-->>App: InvestigationReport (CitationVerifier + RedactionFilter + validate_pr_paths)
    App->>Gate: propose_action(PENDING, idempotency_key)
    Gate-->>App: Persisted ProposedAction + audit_log entry
    App->>Adapter: post_report(Non-Technical + Technical + Approve/Dismiss)

    Approver->>Adapter: Click [Approve Create PR]
    Adapter->>Gate: ApprovalCallback(actor, decision="approve")
    Gate->>Gate: Check AUTHORIZED_APPROVERS + policy + validate_pr_paths
    Gate->>Gate: Atomic SQLite CAS (PENDING -> APPROVED)
    Gate->>VCS: create_branch(bot/fix-*) -> push_files -> create_pull_request(draft=True)
    VCS-->>Gate: Draft PR/MR URL
    Gate->>Gate: Atomic SQLite CAS (APPROVED -> EXECUTED) + audit_log
    Gate-->>Adapter: update_action_status(EXECUTED + PR link)
```

## Human-in-the-Loop Action State Machine (`ApprovalStatus`)

Enforced atomically by `VALID_APPROVAL_TRANSITIONS` and SQLite CAS (`BEGIN IMMEDIATE`) in `SqliteApprovalStore`:

```mermaid
stateDiagram-v2
    [*] --> PENDING : propose_action() / enqueue_action()
    PENDING --> APPROVED : authorized approve()
    PENDING --> DISMISSED : authorized dismiss()
    APPROVED --> EXECUTED : executor succeeds (PR/MR created)
    APPROVED --> FAILED : executor raises error
    DISMISSED --> [*]
    EXECUTED --> [*]
    FAILED --> [*]
```

## Engineering Trade-Offs

- **SQLite WAL + Alembic vs. External Postgres for Approval Queue:** SQLite in WAL mode with `BEGIN IMMEDIATE` compare-and-swap gives zero-ops single-node atomic idempotency and trigger-enforced immutable auditing, ideal for an internal ChatOps service. For multi-replica horizontal scaling, swap `SqliteApprovalStore` behind the `ApprovalStore` protocol for a PostgreSQL implementation using the same Alembic migrations.
- **Single Active `CHAT_ADAPTER` per Deployment:** Enforcing one active adapter prevents accidental cross-posting (e.g., demo webhook traffic leaking into a live Telegram bot) and keeps operator mental models simple. Teams needing multiple chat platforms simultaneously can run separate container instances sharing a database or extend `AppContainer` intentionally.
- **Database/MCP RBAC vs. Client-Side SQL View Allowlists:** Parsing SQL table/view names via regex in the bot is brittle (CTEs, aliases, schema qualifiers, subqueries). Treating Database/MCP RBAC as the authoritative PII boundary while keeping `validate_readonly_sql()` as a fast-fail read-only sanity guard avoids false security.
- **Dynamic MCP Tool Discovery vs. Hardcoded Tool Lists:** Discovering tools dynamically via `list_tools()` lets `incident-warroom` work across GitHub, GitLab, self-hosted MCPs, and custom log/DB servers without code changes, while `AccessPolicy.classify_discovered_tool()` + fail-closed `McpToolDiscoveryError` guarantees write tools are never exposed to the LLM.
- **Offline-First Deterministic Eval Harness:** Running the 25-case scorecard against `OfflineFakeMcpServer` and deterministic `pydantic-ai` test models keeps CI fast (~2s), reproducible, and zero-cost while validating all structural security boundaries (policy, redaction, citations, SQL guard, protected paths, RBAC, idempotency, and `FailureCutoff`). Live model quality benchmarks can be layered periodically on top of these structural invariants.
