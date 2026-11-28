"""S4a: one durable support journal for guest, cabinet and Telegram intake.

No delivery queue is created here: replies, email/Telegram outboxes and admin
notifications belong to S4b. Existing master rows are untouched. The downgrade
refuses to discard any conversation history.
"""
from alembic import op
import sqlalchemy as sa

revision = '0024_master_support_journal'
down_revision = '0023_master_content_lifecycle'
branch_labels = None
depends_on = None

JOURNAL = ('master_support_tickets', 'master_support_messages',
           'master_support_bot_updates', 'master_support_rate_limits')


def upgrade():
    op.create_table(
        'master_support_tickets',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('source', sa.String(8), nullable=False),
        sa.Column('status', sa.String(8), nullable=False, server_default='open'),
        sa.Column('summary', sa.String(200), nullable=True),
        sa.Column('account_id', sa.Integer(),
                  sa.ForeignKey('master_accounts.id', ondelete='SET NULL'), nullable=True),
        # Reply-channel snapshots for the future delivery worker, never audit fields.
        sa.Column('reply_email', sa.String(254), nullable=True),
        sa.Column('reply_chat_id', sa.String(64), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("source IN ('guest', 'portal', 'telegram')",
                           name='ck_master_support_source'),
        sa.CheckConstraint("status IN ('open', 'closed')", name='ck_master_support_status'),
        sa.CheckConstraint("summary IS NULL OR length(summary) <= 200",
                           name='ck_master_support_summary'),
    )
    op.create_index('ix_master_support_ticket_status', 'master_support_tickets',
                    ['status', 'id'])
    op.create_index('ix_master_support_ticket_account', 'master_support_tickets', ['account_id'])
    op.create_table(
        'master_support_messages',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('ticket_id', sa.Integer(),
                  sa.ForeignKey('master_support_tickets.id', ondelete='CASCADE'), nullable=False),
        sa.Column('author', sa.String(8), nullable=False, server_default='user'),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("author IN ('user', 'operator')", name='ck_master_support_author'),
    )
    op.create_index('ix_master_support_message_ticket', 'master_support_messages',
                    ['ticket_id', 'id'])
    # The unique composite key is the deduplication contract: a replayed Telegram
    # update cannot open a second ticket even after a worker restart.
    op.create_table(
        'master_support_bot_updates',
        sa.Column('bot_id', sa.String(64), nullable=False),
        sa.Column('update_id', sa.BigInteger(), nullable=False),
        sa.Column('ticket_id', sa.Integer(),
                  sa.ForeignKey('master_support_tickets.id', ondelete='CASCADE'), nullable=False),
        sa.Column('received_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('bot_id', 'update_id', name='pk_master_support_bot_update'),
    )
    op.create_table(
        'master_support_rate_limits',
        sa.Column('key', sa.String(64), primary_key=True),
        sa.Column('count', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
    )


def downgrade():
    conn = op.get_bind()
    for table in JOURNAL:
        if conn.scalar(sa.text(f'SELECT count(*) FROM {table}')):
            raise RuntimeError(
                'Support journal rows exist; restore a reviewed backup instead of '
                'dropping conversations by downgrading')
    op.drop_table('master_support_rate_limits')
    op.drop_table('master_support_bot_updates')
    op.drop_index('ix_master_support_message_ticket', table_name='master_support_messages')
    op.drop_table('master_support_messages')
    op.drop_index('ix_master_support_ticket_account', table_name='master_support_tickets')
    op.drop_index('ix_master_support_ticket_status', table_name='master_support_tickets')
    op.drop_table('master_support_tickets')
