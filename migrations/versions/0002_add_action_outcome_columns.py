"""Add result_url and error_message columns to proposed_actions.

Revision ID: 0002_add_action_outcome_columns
Revises: 0001_initial_schema
Create Date: 2026-12-26 15:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_add_action_outcome_columns"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Persist execution PR/MR URL and failure error message on `proposed_actions`."""
    op.add_column("proposed_actions", sa.Column("result_url", sa.Text(), nullable=True))
    op.add_column("proposed_actions", sa.Column("error_message", sa.Text(), nullable=True))


def downgrade() -> None:
    """Remove `result_url` and `error_message` columns using SQLite-safe batch mode."""
    with op.batch_alter_table("proposed_actions") as batch_op:
        batch_op.drop_column("error_message")
        batch_op.drop_column("result_url")
