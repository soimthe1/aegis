"""keep exposure rows narrow: evidence JSON goes to TOAST, hot columns stay in the heap

Counting and filtering exposures scans the heap; ~2 KB of inline evidence per row made that ~10x
more I/O than needed. Rows wider than 128 bytes now have their large values compressed/moved out
of line. Existing rows are rewritten by `VACUUM FULL exposure` (done by this migration when the
table is small enough to rewrite quickly; otherwise run it in a maintenance window).

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE exposure SET (toast_tuple_target = 128)")
    op.execute("ALTER TABLE exposure ALTER COLUMN evidence SET STORAGE EXTENDED")
    op.create_index("ix_exposure_open_band", "exposure", ["status", "risk_band", "software_version_id"])
    rows = op.get_bind().execute(sa.text("SELECT count(*) FROM exposure")).scalar()
    if rows < 2_000_000:
        # VACUUM cannot run inside a transaction block
        with op.get_context().autocommit_block():
            op.execute("VACUUM (FULL, ANALYZE) exposure")


def downgrade() -> None:
    op.drop_index("ix_exposure_open_band", table_name="exposure")
    op.execute("ALTER TABLE exposure RESET (toast_tuple_target)")
