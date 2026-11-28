"""S4b1: reply idempotency keys and the durable support delivery outbox.

The journal and its first messages (migration 0024) are untouched. Downgrading
refuses to discard any operator reply key or queued delivery: those rows carry
client-visible history and at-least-once delivery state.
"""
from alembic import op
import sqlalchemy as sa

revision = '0025_master_support_replies'
down_revision = '0024_master_support_journal'
branch_labels = None
depends_on = None


def upgrade():
    # SQLite cannot ALTER a constraint in place; batch rebuild keeps prior rows.
    with op.batch_alter_table('master_support_messages') as batch:
        batch.add_column(sa.Column('reply_key', sa.String(128), nullable=True))
        batch.create_unique_constraint('uq_master_support_reply_key', ['reply_key'])
    op.create_table(
        'master_support_deliveries',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('message_id', sa.Integer(),
                  sa.ForeignKey('master_support_messages.id', ondelete='CASCADE'),
                  nullable=False),
        sa.Column('channel', sa.String(8), nullable=False),
        sa.Column('status', sa.String(12), nullable=False, server_default='pending'),
        sa.Column('destination', sa.String(254), nullable=False),
        sa.Column('body_secret', sa.JSON(), nullable=True),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('claim_token', sa.String(64), nullable=True),
        sa.Column('lease_until', sa.DateTime(), nullable=True),
        sa.Column('ack_at', sa.DateTime(), nullable=True),
        sa.Column('next_attempt_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("channel IN ('email', 'telegram')",
                           name='ck_master_support_delivery_channel'),
        sa.CheckConstraint("status IN ('pending', 'delivered', 'failed')",
                           name='ck_master_support_delivery_status'),
        sa.CheckConstraint('attempts >= 0', name='ck_master_support_delivery_attempts'),
        sa.UniqueConstraint('message_id', 'channel',
                            name='uq_master_support_delivery_channel'),
    )
    op.create_index('ix_master_support_delivery_due', 'master_support_deliveries',
                    ['status', 'next_attempt_at'])


def downgrade():
    conn = op.get_bind()
    replies = conn.scalar(sa.text(
        'SELECT count(*) FROM master_support_messages WHERE reply_key IS NOT NULL'))
    deliveries = conn.scalar(sa.text('SELECT count(*) FROM master_support_deliveries'))
    if replies or deliveries:
        raise RuntimeError(
            'Support replies or queued deliveries exist; restore a reviewed backup '
            'instead of discarding delivery state by downgrading')
    op.drop_index('ix_master_support_delivery_due', table_name='master_support_deliveries')
    op.drop_table('master_support_deliveries')
    with op.batch_alter_table('master_support_messages') as batch:
        batch.drop_constraint('uq_master_support_reply_key', type_='unique')
        batch.drop_column('reply_key')
