"""Whose filter decides for a deputy, and what waits when a personal filter is widened (0.1.63).

- person_absences.ignore_deputy_filter: on (the default, also for every absence there is) – the absent person's filter
  decides what the deputy gets for them; off – the deputy's own, and what it refuses stays with the person.
- person_news.earlier: the filters before each widening (as notify_rules.earlier) – what already waited is still sent.
- person_deliveries gets the status "deputy" (a text column, nothing to change): an absent person's event their deputy
  takes, settled by the deputy's rows. What deputies got so far has no such row – the rounds would look at it as new
  for the absent person; it is written down here as settled ("skipped" / "deputy") for every way, so the update sends
  nobody anything again.

The downgrade drops both columns and settles the open "deputy" rows (the version before does not know the status).

Revision ID: 0051
Revises: 0050
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0051"
down_revision: str | None = "0050"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("person_absences", sa.Column("ignore_deputy_filter", sa.Boolean(), nullable=False, server_default=sa.text("true")))
    op.add_column("person_news", sa.Column("earlier", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.execute(
        "INSERT INTO person_deliveries (event_id, user_id, way, status, error, tries, created_at, marks) "
        "SELECT DISTINCT e.id, a.user_id, w.way, 'skipped', 'deputy', 0, now(), 0 "
        "FROM person_absences a "
        "JOIN vendor_events e ON e.created_at >= a.starts_at AND e.created_at < a.ends_at AND e.created_at > now() - interval '8 days' AND e.kind <> 'watch' "
        "JOIN person_deliveries d ON d.event_id = e.id AND d.user_id = a.deputy_id AND d.status IN ('pending', 'sending', 'sent', 'failed') "
        "CROSS JOIN (VALUES ('email'), ('desktop'), ('teams'), ('threema')) AS w(way) "
        "WHERE NOT a.also_me ON CONFLICT DO NOTHING"
    )


def downgrade() -> None:
    op.execute("UPDATE person_deliveries SET status = 'skipped', error = 'deputy' WHERE status = 'deputy'")
    op.drop_column("person_news", "earlier")
    op.drop_column("person_absences", "ignore_deputy_filter")
