"""S1b: one-use human-entered codes issued privately by the master bot."""
from alembic import op
import sqlalchemy as sa

revision = '0022_master_telegram_login'
down_revision = '0021_master_registration'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('master_accounts', sa.Column('session_revision', sa.Integer(),
                                               nullable=False, server_default='0'))
    op.create_table(
        'master_telegram_login_codes',
        sa.Column('code_hash', sa.String(64), primary_key=True),
        sa.Column('account_id', sa.Integer(),
                  sa.ForeignKey('master_accounts.id', ondelete='CASCADE'), nullable=False),
        # Exact verified-link snapshot; a later relink invalidates the proof.
        sa.Column('linked_chat_id', sa.String(64), nullable=False),
        sa.Column('linked_at', sa.DateTime(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('consumed_at', sa.DateTime()),
        sa.CheckConstraint('attempts >= 0 AND attempts <= 5',
                           name='ck_master_telegram_code_attempts'),
    )
    op.create_index('ix_master_telegram_code_account', 'master_telegram_login_codes', ['account_id'])


def downgrade():
    conn = op.get_bind()
    if conn.scalar(sa.text('SELECT count(*) FROM master_telegram_login_codes')):
        raise RuntimeError('Bot login codes exist; restore a reviewed backup instead of downgrading')
    if conn.scalar(sa.text('SELECT count(*) FROM master_accounts WHERE session_revision != 0')):
        raise RuntimeError('Live session revisions exist; restore a reviewed backup instead of downgrading')
    op.drop_index('ix_master_telegram_code_account', table_name='master_telegram_login_codes')
    op.drop_table('master_telegram_login_codes')
    op.drop_column('master_accounts', 'session_revision')
