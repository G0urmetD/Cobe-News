"""Versions no source names (0.1.62): `vendor_versions.unlisted_ok` – somebody said that this version exists although
neither the release data nor the vulnerability data name it ("trotzdem eintragen", or "Bestätigen" in "Versionen
prüfen"). Until then such a version is marked "Version unbekannt" (app/known_versions.py); another version text takes
the word back. Nothing is confirmed by the migration: what was typed wrong before shows up.

Revision ID: 0055
Revises: 0054
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0055"
down_revision: str | None = "0054"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("vendor_versions", sa.Column("unlisted_ok", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("vendor_versions", "unlisted_ok")
