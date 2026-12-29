"""Threema (0.1.61): the channel type "threema" (Threema Gateway, end-to-end) gets its recipient list –
notify_threema_recipients: each Threema ID with its verification (a one-time code, only its hash), the public key pinned
when it was confirmed, the Gateway ID it was confirmed for, why it pauses and the last messages it got. The personal way
"threema": person_threema (a person's own linked Threema ID – one active link per ID), person_notify.threema_on /
threema_since / state_threema (the Vendor News of the own products, watched CVEs) and the nine threema_* columns of
person_news (the own security stories), like those of e-mail and Teams. The Gateway itself and the Threema Broadcast
channel ("threema_bc") need no table: a settings section and the channel's config / secrets.

Existing data: new, empty tables and columns that start off – nobody gets anything until an admin sets the Gateway up
and switches it on, adds a channel or allows the way. The downgrade drops them (and every Threema channel – its type
would be unknown to 0.1.60 – and the personal Threema rows of person_deliveries / person_news_sent). The Gateway's
settings stay (0.1.60 does not read them; an upgrade again finds them as they were).

Revision ID: 0050
Revises: 0049
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0050"
down_revision: str | None = "0049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)
NEWS = ("on", "on_seq", "claim_at", "sent_at", "next_at", "seen_at", "checked_seq", "checked_at")


def upgrade() -> None:
    op.create_table(
        "notify_threema_recipients",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("channel_id", sa.Uuid(), sa.ForeignKey("notify_channels.id", ondelete="CASCADE"), nullable=False),
        sa.Column("threema_id", sa.Text(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False, server_default=""),
        sa.Column("state", sa.Text(), nullable=False, server_default="new"),
        sa.Column("pause_reason", sa.Text(), nullable=True),
        sa.Column("public_key", sa.Text(), nullable=True),
        sa.Column("gateway_id", sa.Text(), nullable=True),
        sa.Column("code_hash", sa.Text(), nullable=True),
        sa.Column("code_key", sa.Text(), nullable=True),
        sa.Column("code_expires_at", TS, nullable=True),
        sa.Column("code_sent_at", TS, nullable=True),
        sa.Column("code_tries", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("verified_at", TS, nullable=True),
        sa.Column("verified_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("last_ok_at", TS, nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_error_at", TS, nullable=True),
        sa.Column("sent", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", TS, nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("uq_notify_threema_recipient", "notify_threema_recipients", ["channel_id", "threema_id"], unique=True)
    op.create_table(
        "person_threema",
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("threema_id", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default="waiting"),
        sa.Column("ended_reason", sa.Text(), nullable=True),
        sa.Column("public_key", sa.Text(), nullable=True),
        sa.Column("gateway_id", sa.Text(), nullable=True),
        sa.Column("code_hash", sa.Text(), nullable=True),
        sa.Column("code_expires_at", TS, nullable=True),
        sa.Column("code_sent_at", TS, nullable=True),
        sa.Column("code_tries", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("linked_at", TS, nullable=True),
        sa.Column("updated_at", TS, nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("uq_person_threema_active", "person_threema", ["threema_id"], unique=True, postgresql_where=sa.text("status = 'active'"))
    op.add_column("person_notify", sa.Column("threema_on", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("person_notify", sa.Column("threema_since", TS, nullable=True))
    op.add_column("person_notify", sa.Column("state_threema", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))
    op.add_column("person_news", sa.Column("threema_on", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("person_news", sa.Column("threema_on_seq", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("person_news", sa.Column("threema_claim_at", TS, nullable=True))
    op.add_column("person_news", sa.Column("threema_sent_at", TS, nullable=True))
    op.add_column("person_news", sa.Column("threema_next_at", TS, nullable=True))
    op.add_column("person_news", sa.Column("threema_seen_at", TS, nullable=True))
    op.add_column("person_news", sa.Column("threema_checked_seq", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("person_news", sa.Column("threema_checked_at", TS, nullable=True))
    op.add_column("person_news", sa.Column("state_threema", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))


def downgrade() -> None:
    # what 0.1.60 does not know: the personal Threema rows and the Threema channels (their rule links, sent marks and
    # recipients go with them – ON DELETE CASCADE)
    op.execute("DELETE FROM person_deliveries WHERE way = 'threema'")
    op.execute("DELETE FROM person_news_sent WHERE way = 'threema'")
    op.execute("DELETE FROM notify_channels WHERE type IN ('threema', 'threema_bc')")
    for col in ("state_threema", *(f"threema_{c}" for c in NEWS)):
        op.drop_column("person_news", col)
    for col in ("state_threema", "threema_since", "threema_on"):
        op.drop_column("person_notify", col)
    op.drop_index("uq_person_threema_active", table_name="person_threema")
    op.drop_table("person_threema")
    op.drop_index("uq_notify_threema_recipient", table_name="notify_threema_recipients")
    op.drop_table("notify_threema_recipients")
