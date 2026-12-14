"""provider_state.source: remember whether a provider's stored data is live or fixture

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("provider_state", sa.Column("source", sa.String(16), nullable=True))


def downgrade() -> None:
    op.drop_column("provider_state", "source")
