"""Threema channels (0.1.62): notify_threema_recipients gets `failures` and `failing_since` – a recipient the sending
keeps failing for, alone, is paused instead of holding up the channel – and `code_gateway`, the Gateway ID a waiting code
came from (a code of the old sender is void even when the ID changed while it was on its way).

Existing data: no failures counted yet; a code that is out just now has no Gateway ID noted and counts as before (codes
live ten minutes). The downgrade drops the columns; recipients paused for "failing" – a reason the version before does
not know – are verified again there: their key and Gateway ID are the confirmed ones.

Revision ID: 0053
Revises: 0052
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0053"
down_revision: str | None = "0052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "notify_threema_recipients"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("code_gateway", sa.Text(), nullable=True))
    op.add_column(TABLE, sa.Column("failures", sa.Integer(), nullable=False, server_default="0"))
    op.add_column(TABLE, sa.Column("failing_since", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.execute(f"UPDATE {TABLE} SET state = 'verified', pause_reason = NULL WHERE state = 'paused' AND pause_reason = 'failing'")
    op.drop_column(TABLE, "failing_since")
    op.drop_column(TABLE, "failures")
    op.drop_column(TABLE, "code_gateway")
