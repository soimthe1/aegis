"""drop the columns of the former demo mode (user_account.is_demo, metric_snapshot.is_demo,
swip_sync_state.swip_is_mock): the application runs on real data only.

Revision ID: 0003
Revises: 0002
"""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("user_account", "is_demo")
    op.drop_column("metric_snapshot", "is_demo")
    op.drop_column("swip_sync_state", "swip_is_mock")


def downgrade() -> None:
    op.add_column("swip_sync_state", sa.Column("swip_is_mock", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("metric_snapshot", sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("user_account", sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()))
