"""S4/D10: durable admin signal queue for newly opened support tickets.

One row per ticket: the Telegram signal is a notification about an existing
conversation, never a second place to keep the dialogue. Historical tickets are
deliberately not backfilled. The downgrade refuses to discard any alert history.
"""
from alembic import op
import sqlalchemy as sa

revision = '0034_support_alerts'
down_revision = '0033_oneplat_releases'
branch_labels = None
depends_on = None

TABLE = 'master_support_alerts'


def upgrade():
    op.create_table(
        TABLE,
        sa.Column('ticket_id', sa.Integer(),
                  sa.ForeignKey('master_support_tickets.id'), primary_key=True),
        sa.Column('route_hash', sa.String(64), nullable=False),
        sa.Column('status', sa.String(12), nullable=False, server_default='pending'),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('next_attempt_at', sa.DateTime(), nullable=False),
        sa.Column('claim_token', sa.String(32), nullable=True),
        sa.Column('ack_at', sa.DateTime(), nullable=True),
        sa.CheckConstraint("status IN ('pending', 'delivered', 'failed', 'suppressed')",
                           name='ck_master_support_alert_status'),
        sa.CheckConstraint('attempts BETWEEN 0 AND 5',
                           name='ck_master_support_alert_attempts'),
    )
    op.create_index('ix_master_support_alert_due', TABLE,
                    ['status', 'next_attempt_at', 'ticket_id'])


def downgrade():
    if op.get_bind().scalar(sa.text(f'SELECT 1 FROM {TABLE} LIMIT 1')):
        raise RuntimeError(
            'Support alert rows exist; restore a reviewed backup instead of '
            'discarding delivery history by downgrading')
    op.drop_index('ix_master_support_alert_due', table_name=TABLE)
    op.drop_table(TABLE)
