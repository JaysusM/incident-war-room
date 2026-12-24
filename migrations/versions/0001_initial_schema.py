"""Initial schema for proposed_actions and immutable audit_log.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-24 19:58:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create `proposed_actions`, `audit_log`, indexes, and immutability triggers."""
    op.create_table(
        "proposed_actions",
        sa.Column("action_id", sa.String(length=128), primary_key=True),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("target_server", sa.String(length=64), nullable=False),
        sa.Column("risk", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("arguments_json", sa.Text(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False, unique=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.String(length=64), nullable=False),
    )
    op.create_index("idx_proposed_actions_incident", "proposed_actions", ["incident_id"])

    op.create_table(
        "audit_log",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("entry_id", sa.String(length=128), nullable=False, unique=True),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("action_id", sa.String(length=128), nullable=True),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("detail_json", sa.Text(), nullable=False),
        sa.Column("recorded_at", sa.String(length=64), nullable=False),
    )
    op.create_index("idx_audit_log_incident_seq", "audit_log", ["incident_id", "seq"])

    if op.get_bind().dialect.name == "sqlite":
        op.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
            BEFORE UPDATE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log is immutable');
            END
            """
        )
        op.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
            BEFORE DELETE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log is immutable');
            END
            """
        )


def downgrade() -> None:
    """Drop immutability triggers, indexes, and tables cleanly."""
    if op.get_bind().dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_log_no_delete")
        op.execute("DROP TRIGGER IF EXISTS trg_audit_log_no_update")

    op.drop_index("idx_audit_log_incident_seq", table_name="audit_log")
    op.drop_table("audit_log")
    op.drop_index("idx_proposed_actions_incident", table_name="proposed_actions")
    op.drop_table("proposed_actions")
