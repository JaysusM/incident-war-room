"""Declarative SQLAlchemy Core table definitions used by Alembic migrations."""

from sqlalchemy import Column, Index, Integer, MetaData, String, Table, Text

metadata = MetaData()

proposed_actions = Table(
    "proposed_actions",
    metadata,
    Column("action_id", String(128), primary_key=True),
    Column("incident_id", String(128), nullable=False),
    Column("tool_name", String(128), nullable=False),
    Column("target_server", String(64), nullable=False),
    Column("risk", String(32), nullable=False),
    Column("description", Text, nullable=False),
    Column("arguments_json", Text, nullable=False),
    Column("idempotency_key", String(128), nullable=False, unique=True),
    Column("status", String(32), nullable=False),
    Column("result_url", Text, nullable=True),
    Column("error_message", Text, nullable=True),
    Column("expires_at", String(64), nullable=True),
    Column("created_at", String(64), nullable=False),
    Column("updated_at", String(64), nullable=False),
)

Index("idx_proposed_actions_incident", proposed_actions.c.incident_id)

audit_log = Table(
    "audit_log",
    metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True),
    Column("entry_id", String(128), nullable=False, unique=True),
    Column("incident_id", String(128), nullable=False),
    Column("action_id", String(128), nullable=True),
    Column("actor", String(128), nullable=False),
    Column("event_type", String(64), nullable=False),
    Column("detail_json", Text, nullable=False),
    Column("recorded_at", String(64), nullable=False),
)

Index("idx_audit_log_incident_seq", audit_log.c.incident_id, audit_log.c.seq)
