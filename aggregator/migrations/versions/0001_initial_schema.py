"""initial schema

Revision ID: 0001
Revises: 
Create Date: 2026-10-08 12:46:34.532846
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('bundles',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('producer_id', sa.String(length=64), nullable=False),
    sa.Column('sequence', sa.Integer(), nullable=True),
    sa.Column('previous_sequence', sa.Integer(), nullable=True),
    sa.Column('bundle_type', sa.String(length=16), nullable=False),
    sa.Column('is_recovery', sa.Boolean(), nullable=False),
    sa.Column('recovery_reason', sa.Text(), nullable=True),
    sa.Column('covers_sequences', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('baseline_id', sa.UUID(), nullable=True),
    sa.Column('baseline_sequence', sa.Integer(), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('file_name', sa.String(length=255), nullable=True),
    sa.Column('size', sa.BigInteger(), nullable=True),
    sa.Column('archive_sha256', sa.String(length=64), nullable=True),
    sa.Column('key_id', sa.String(length=64), nullable=True),
    sa.Column('providers', postgresql.JSON(astext_type=sa.Text()), nullable=True),
    sa.Column('files', postgresql.JSON(astext_type=sa.Text()), nullable=True),
    sa.Column('manifest', sa.Text(), nullable=True),
    sa.Column('data_snapshot_seq', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('dispatched_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('transferred_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('transferred_by', sa.String(length=64), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('job_id', sa.BigInteger(), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('producer_id', 'sequence')
    )
    op.create_table('jobs',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('payload', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('priority', sa.Integer(), nullable=False),
    sa.Column('attempts', sa.Integer(), nullable=False),
    sa.Column('max_attempts', sa.Integer(), nullable=False),
    sa.Column('run_after', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('idempotency_key', sa.String(length=200), nullable=False),
    sa.Column('locked_by', sa.String(length=128), nullable=True),
    sa.Column('lease_expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('heartbeat_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_error', sa.Text(), nullable=True),
    sa.Column('result', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('requested_by', sa.String(length=64), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('idempotency_key')
    )
    op.create_index('ix_jobs_claim', 'jobs', ['status', 'priority', 'run_after', 'id'], unique=False)
    op.create_table('producer_sequences',
    sa.Column('producer_id', sa.String(length=64), nullable=False),
    sa.Column('last_sequence', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('producer_id')
    )
    op.create_table('provider_state',
    sa.Column('provider', sa.String(length=32), nullable=False),
    sa.Column('last_attempt_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cursor', sa.DateTime(timezone=True), nullable=True),
    sa.Column('baseline_complete', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('dataset_version', sa.String(length=64), nullable=True),
    sa.Column('last_run_new', sa.Integer(), server_default='0', nullable=False),
    sa.Column('last_run_modified', sa.Integer(), server_default='0', nullable=False),
    sa.Column('last_run_retries', sa.Integer(), server_default='0', nullable=False),
    sa.Column('total_failures', sa.Integer(), server_default='0', nullable=False),
    sa.Column('consecutive_failures', sa.Integer(), server_default='0', nullable=False),
    sa.Column('validation_status', sa.String(length=16), server_default='unknown', nullable=False),
    sa.Column('last_error', sa.Text(), nullable=True),
    sa.Column('last_reconcile_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_reconcile_drift', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('provider')
    )
    op.create_table('sync_runs',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('provider', sa.String(length=32), nullable=False),
    sa.Column('mode', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cursor_from', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cursor_to', sa.DateTime(timezone=True), nullable=True),
    sa.Column('dataset_version', sa.String(length=64), nullable=True),
    sa.Column('fetched', sa.Integer(), nullable=False),
    sa.Column('new', sa.Integer(), nullable=False),
    sa.Column('modified', sa.Integer(), nullable=False),
    sa.Column('unchanged', sa.Integer(), nullable=False),
    sa.Column('drift', sa.Integer(), nullable=False),
    sa.Column('retries', sa.Integer(), nullable=False),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('job_id', sa.BigInteger(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_sync_runs_provider'), 'sync_runs', ['provider'], unique=False)
    op.create_table('web_sessions',
    sa.Column('token_sha256', sa.String(length=64), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=False),
    sa.Column('csrf_token', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('token_sha256')
    )
    op.create_table('workers',
    sa.Column('id', sa.String(length=128), nullable=False),
    sa.Column('hostname', sa.String(length=128), nullable=False),
    sa.Column('pid', sa.Integer(), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('heartbeat_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('current_job_id', sa.BigInteger(), nullable=True),
    sa.Column('is_scheduler', sa.Boolean(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('nvd_cve',
    sa.Column('cve_id', sa.String(length=32, collation='C'), nullable=False),
    sa.Column('last_modified', sa.DateTime(timezone=True), nullable=False),
    sa.Column('published', sa.DateTime(timezone=True), nullable=True),
    sa.Column('vuln_status', sa.String(length=64), nullable=True),
    sa.Column('raw', postgresql.JSON(astext_type=sa.Text()), nullable=False),
    sa.Column('content_sha256', sa.String(length=64), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('change_seq', sa.BigInteger(), nullable=False),
    sa.Column('first_seq', sa.BigInteger(), nullable=False),
    sa.Column('last_changed_run_id', sa.BigInteger(), nullable=True),
    sa.ForeignKeyConstraint(['last_changed_run_id'], ['sync_runs.id'], ),
    sa.PrimaryKeyConstraint('cve_id')
    )
    op.create_index('ix_nvd_cve_lastmod', 'nvd_cve', ['last_modified', 'cve_id'], unique=False)
    op.create_index('ix_nvd_cve_change_seq', 'nvd_cve', ['change_seq'], unique=False)
    op.execute('CREATE SEQUENCE nvd_change_seq')
    op.create_table('snapshots',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('provider', sa.String(length=32), nullable=False),
    sa.Column('dataset_version', sa.String(length=64), nullable=False),
    sa.Column('to_state', postgresql.JSON(astext_type=sa.Text()), nullable=False),
    sa.Column('file_name', sa.String(length=255), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('size', sa.BigInteger(), nullable=False),
    sa.Column('records', sa.Integer(), nullable=False),
    sa.Column('fetched_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('file_present', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('sync_run_id', sa.BigInteger(), nullable=True),
    sa.ForeignKeyConstraint(['sync_run_id'], ['sync_runs.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('provider', 'dataset_version')
    )


def downgrade() -> None:
    op.drop_table('snapshots')
    op.drop_index('ix_nvd_cve_change_seq', table_name='nvd_cve')
    op.drop_index('ix_nvd_cve_lastmod', table_name='nvd_cve')
    op.drop_table('nvd_cve')
    op.execute('DROP SEQUENCE nvd_change_seq')
    op.drop_table('workers')
    op.drop_table('web_sessions')
    op.drop_index(op.f('ix_sync_runs_provider'), table_name='sync_runs')
    op.drop_table('sync_runs')
    op.drop_table('provider_state')
    op.drop_table('producer_sequences')
    op.drop_index('ix_jobs_claim', table_name='jobs')
    op.drop_table('jobs')
    op.drop_table('bundles')
