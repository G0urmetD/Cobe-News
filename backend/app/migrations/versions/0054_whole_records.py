"""Whole CVE records (0.1.62): up to 0.1.61 a stored CVE record kept 200 versions per product, 60 products, 50 configurations
and 400 CPEs – Cisco lists every affected release (CVE-2024-20481: 8 200 rows), so an affected release behind the 200th was
"not affected: newer than every version listed" –, and 64 characters of a version text: Palo Alto writes the fixes of six
hotfix branches into one (CVE-2026-0257: the last one was "11.1.4-").

- The stored records of the NVD and of cvelistV5 that reach one of those limits (63 characters as well: a space at the
  end went), and CSAF documents with 400 ranges of one product, are marked `data["old_limit"]`: until they are read again,
  nothing is "not affected" only because they do not name it (vendor_match.evaluate: "list_cut", "möglicherweise"), and
  that interim verdict makes no event.
- NVD: every CPE query is marked for a full fetch and – when not pausing after errors – due at once, as 0036 and 0048 did:
  the newest 2000 records of the CPE, pages of 500, within the NVD's limit with or without an API key. The full fetch also
  stores the records of the CPEs the catalogue gained.
- cvelistV5: the marked records are asked again one by one, a few a round (cvelist.backfill); their note "asked in the last
  seven days" goes.
- The first evaluation of every product after the update takes the ratings and verdicts as they are then (the
  "vendor_rated_primed" marks go, vendor.unprime): no "jetzt höher eingestuft", and a confirmation ("Treffer bestätigen")
  does not lapse because the same record is read better – only when the CVE is actively exploited or the finding has a new CVE.

- Every followed product catches up from now on (settings "vendor_catch_up", app/catch_up.py): the findings it gains only
  because the matching got better – more names, whole records, corrected verdicts, an advisory of several CVEs no longer
  taken for a known one – are shown, not sent. `vendor_advisories.stored_at` (new; the records there are: now) tells the
  advisories that really are new from them, `vendor_fetch.first_ok_at` (new; the queries answered before: their last
  answer) the ones a new query brings with its first answer from those that come to a query asked all along.

Reads vendor_advisories once (60 000 records: a few seconds). The downgrade takes the marks and the columns away; the
records read again stay whole (0.1.61 reads them as well) and the fetch state needs none.

Revision ID: 0054
Revises: 0053
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0054"
down_revision: str | None = "0053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # the default fills the existing rows with this transaction's time – the same one the marks get below
    op.add_column("vendor_advisories", sa.Column("stored_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False))
    op.add_column("vendor_fetch", sa.Column("first_ok_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE vendor_fetch SET first_ok_at = LEAST(last_ok_at, now()) WHERE last_ok_at IS NOT NULL")
    op.execute(
        """
        INSERT INTO settings (key, value)
        SELECT 'vendor_catch_up', jsonb_object_agg(f.product, jsonb_build_object(
            'at', now(),
            'seen', LEAST(COALESCE((SELECT max(last_ok_at) FROM vendor_fetch WHERE key LIKE 'nvd%'), now()), now()) - interval '1 day'))
        FROM vendor_follows f WHERE f.enabled AND f.baseline_at IS NOT NULL
        HAVING count(*) > 0
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        """
    )
    op.execute(
        """
        UPDATE vendor_advisories SET data = data || '{"old_limit": true}'::jsonb
        WHERE jsonb_typeof(data) = 'object' AND (
            (source IN ('nvd', 'cvelist') AND (
                data @? '$.cna[*].affectedData[*].versions.size() ? (@ >= 200)'
                OR data @? '$.adp[*].affectedData[*].versions.size() ? (@ >= 200)'
                OR data @? '$.cna[*].affectedData.size() ? (@ >= 60)'
                OR data @? '$.adp[*].affectedData.size() ? (@ >= 60)'
                OR data @? '$.cna[*].affectedData[*].versions[*].* ? (@.type() == "string" && @ like_regex "^.{63,64}$")'
                OR data @? '$.adp[*].affectedData[*].versions[*].* ? (@.type() == "string" && @ like_regex "^.{63,64}$")'
                OR data @? '$.cna[*].affectedData[*].versions[*].changes[*].at ? (@ like_regex "^.{63,64}$")'
                OR data @? '$.adp[*].affectedData[*].versions[*].changes[*].at ? (@ like_regex "^.{63,64}$")'
            ))
            OR (source = 'nvd' AND (
                data @? '$.configs.size() ? (@ >= 50)'
                OR data @? '$.configs[*].nodes[*].cpeMatch.size() ? (@ >= 400)'
            ))
            OR (source = 'cvelist' AND jsonb_array_length(jsonb_path_query_array(data, '$.cna[*].affectedData[*].versions[*]')) >= 1900)
            OR (source = 'csaf' AND data @? '$.products[*].affected.size() ? (@ >= 400)')
        )
        """
    )
    op.execute(
        "DELETE FROM vendor_fetch WHERE key IN "
        "(SELECT 'cvelistcve:' || ident FROM vendor_advisories WHERE source = 'cvelist' AND data ? 'old_limit')"
    )
    op.execute(
        "UPDATE vendor_fetch SET full_at = NULL, "
        "next_fetch_at = CASE WHEN COALESCE(failures, 0) = 0 THEN NULL ELSE next_fetch_at END "
        "WHERE key LIKE 'nvd:%'"
    )
    op.execute("DELETE FROM counters WHERE name LIKE 'vendor_rated_primed:%'")


def downgrade() -> None:
    op.execute("UPDATE vendor_advisories SET data = data - 'old_limit' WHERE jsonb_typeof(data) = 'object' AND data ? 'old_limit'")
    op.execute("DELETE FROM settings WHERE key = 'vendor_catch_up'")
    op.drop_column("vendor_fetch", "first_ok_at")
    op.drop_column("vendor_advisories", "stored_at")
