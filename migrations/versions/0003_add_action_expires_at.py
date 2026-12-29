"""Add expires_at column to proposed_actions for pending action TTL.

Revision ID: 0003_add_action_expires_at
Revises: 0002_add_action_outcome_columns
Create Date: 2026-12-29 17:46:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_add_action_expires_at"
down_revision: str | Sequence[str] | None = "0002_add_action_outcome_columns"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable UTC ISO timestamp `expires_at` on `proposed_actions`."""
    op.add_column("proposed_actions", sa.Column("expires_at", sa.String(length=64), nullable=True))


def downgrade() -> None:
    """Drop `expires_at` using SQLite-safe batch mode."""
    with op.batch_alter_table("proposed_actions") as batch_op:
        batch_op.drop_column("expires_at")
