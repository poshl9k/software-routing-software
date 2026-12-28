"""E1-E3: ExpressOplata reservations, bindings, durable inbox and GET leases.

No existing ledger row is rewritten. Downgrade refuses to discard payment
history; a reviewed backup is required once any Express row exists.
"""
from alembic import op
import sqlalchemy as sa

revision = '0035_expressoplata'
down_revision = '0034_support_alerts'
branch_labels = None
depends_on = None

TABLES = ('master_express_attempts', 'master_express_bindings',
          'master_express_checks', 'master_express_events')


def upgrade():
    op.create_table(
        'master_express_attempts',
        sa.Column('order_ref', sa.String(32), sa.ForeignKey('master_billing_orders.ref'),
                  primary_key=True),
        sa.Column('test', sa.Boolean(), nullable=False),
        sa.Column('order_id', sa.String(64), nullable=False),
        sa.Column('reason', sa.String(32), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("reason IS NULL OR reason IN ('invoice_timeout','invoice_invalid',"
                           "'invoice_uncertain','sbp_unavailable','ttl_short')",
                           name='ck_express_attempt_reason'),
    )
    op.create_table(
        'master_express_bindings',
        sa.Column('order_ref', sa.String(32), sa.ForeignKey('master_billing_orders.ref'),
                  primary_key=True),
        sa.Column('invoice_id', sa.String(64), nullable=False),
        sa.Column('test', sa.Boolean(), nullable=False),
        sa.Column('pay_url', sa.String(500), nullable=False),
        sa.UniqueConstraint('invoice_id', name='uq_express_invoice'),
    )
    op.create_table(
        'master_express_checks',
        sa.Column('order_ref', sa.String(32), sa.ForeignKey('master_billing_orders.ref'),
                  primary_key=True),
        sa.Column('test', sa.Boolean(), nullable=False),
        sa.Column('state', sa.String(12), nullable=False, server_default='pending'),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('next_attempt_at', sa.DateTime(), nullable=False),
        sa.Column('reason', sa.String(64), nullable=True),
        sa.CheckConstraint("state IN ('pending','done','review')", name='ck_express_check_state'),
    )
    op.create_index('ix_express_check_due', 'master_express_checks',
                    ['state', 'next_attempt_at'])
    op.create_table(
        'master_express_events',
        sa.Column('event_id', sa.String(64), primary_key=True),
        sa.Column('type', sa.String(32), nullable=False),
        sa.Column('test', sa.Boolean(), nullable=False),
        sa.Column('created', sa.Integer(), nullable=False),
        sa.Column('received_at', sa.DateTime(), nullable=False),
        sa.Column('order_ref', sa.String(64), nullable=True),
        sa.Column('invoice_id', sa.String(64), nullable=True),
        sa.Column('outcome', sa.String(16), nullable=False),
        sa.Column('reason', sa.String(64), nullable=True),
        sa.Column('status', sa.String(12), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('next_attempt_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("outcome IN ('pending','granted','confirmed','ignored','review')",
                           name='ck_express_outcome'),
        sa.CheckConstraint("status IN ('pending','done')", name='ck_express_event_status'),
    )
    op.create_index('ix_express_event_due', 'master_express_events',
                    ['status', 'next_attempt_at'])
    op.create_index('ix_express_event_order', 'master_express_events',
                    ['order_ref', 'outcome', 'received_at'])


def downgrade():
    bind = op.get_bind()
    for table in TABLES:
        if bind.scalar(sa.text(f'SELECT 1 FROM {table} LIMIT 1')):
            raise RuntimeError(
                'Express payment history exists; restore a reviewed backup instead of '
                'discarding invoices, events or reconciliation leases by downgrading')
    op.drop_index('ix_express_event_order', table_name='master_express_events')
    op.drop_index('ix_express_event_due', table_name='master_express_events')
    op.drop_table('master_express_events')
    op.drop_index('ix_express_check_due', table_name='master_express_checks')
    op.drop_table('master_express_checks')
    op.drop_table('master_express_bindings')
    op.drop_table('master_express_attempts')
