"""Standalone RUB order snapshots, paid periods and manual refund records."""
from alembic import op
import sqlalchemy as sa

revision = '0030_master_billing'
down_revision = '0029_master_ru_domain_source'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('master_billing_orders',
        sa.Column('ref', sa.String(length=32), nullable=False),
        sa.Column('account_id', sa.Integer(), nullable=False),
        sa.Column('request_key', sa.String(length=64), nullable=False),
        sa.Column('tariff_id', sa.Integer(), nullable=False),
        sa.Column('code', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('device_limit', sa.Integer(), nullable=False),
        sa.Column('days', sa.Integer(), nullable=False),
        sa.Column('currency', sa.String(length=3), nullable=False),
        sa.Column('price', sa.Integer(), nullable=False),
        sa.Column('credit', sa.Integer(), nullable=False),
        sa.Column('due', sa.Integer(), nullable=False),
        sa.Column('action', sa.String(length=12), nullable=False),
        sa.Column('basis', sa.String(length=64), nullable=False),
        sa.Column('state', sa.String(length=12), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('valid_until', sa.DateTime(), nullable=False),
        sa.CheckConstraint("action IN ('purchase','renew','upgrade')", name='ck_billing_action'),
        sa.CheckConstraint("currency = 'RUB' AND price = credit + due AND credit >= 0 AND due > 0", name='ck_billing_amount'),
        sa.CheckConstraint("state IN ('pending','expired','paid')", name='ck_billing_state'),
        sa.CheckConstraint('days > 0 AND device_limit > 0 AND valid_until > created_at', name='ck_billing_terms'),
        sa.ForeignKeyConstraint(['account_id'], ['master_accounts.id']),
        sa.ForeignKeyConstraint(['tariff_id'], ['master_tariffs.id']),
        sa.PrimaryKeyConstraint('ref'),
        sa.UniqueConstraint('account_id', 'request_key', name='uq_billing_request')
    )
    op.create_index('uq_billing_pending', 'master_billing_orders', ['account_id'], unique=True, sqlite_where=sa.text("state = 'pending'"))
    op.create_table('master_billing_fulfillments',
        sa.Column('order_ref', sa.String(length=32), nullable=False),
        sa.Column('charge_id', sa.String(length=128), nullable=False),
        sa.Column('subscription_id', sa.Integer(), nullable=False),
        sa.Column('paid_at', sa.DateTime(), nullable=False),
        sa.Column('start', sa.DateTime(), nullable=False),
        sa.Column('end', sa.DateTime(), nullable=False),
        sa.Column('transferred_to', sa.String(length=32), nullable=True),
        sa.CheckConstraint('end > start AND start >= paid_at', name='ck_billing_period'),
        sa.ForeignKeyConstraint(['order_ref'], ['master_billing_orders.ref']),
        sa.ForeignKeyConstraint(['subscription_id'], ['master_subscriptions.id']),
        sa.ForeignKeyConstraint(['transferred_to'], ['master_billing_orders.ref']),
        sa.PrimaryKeyConstraint('order_ref'),
        sa.UniqueConstraint('charge_id')
    )
    op.create_index('ix_billing_periods', 'master_billing_fulfillments', ['subscription_id', 'end'], unique=False)
    op.create_table('master_billing_refunds',
        sa.Column('reference', sa.String(length=128), nullable=False),
        sa.Column('order_ref', sa.String(length=32), nullable=False),
        sa.Column('amount', sa.Integer(), nullable=False),
        sa.Column('actor', sa.String(length=64), nullable=False),
        sa.Column('recorded_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint('amount > 0', name='ck_billing_refund'),
        sa.ForeignKeyConstraint(['order_ref'], ['master_billing_fulfillments.order_ref']),
        sa.PrimaryKeyConstraint('reference')
    )
    op.create_index('ix_billing_refunds_order', 'master_billing_refunds', ['order_ref'], unique=False)


def downgrade():
    for suffix in ('orders', 'fulfillments', 'refunds'):
        if op.get_bind().scalar(sa.text(f'SELECT 1 FROM master_billing_{suffix} LIMIT 1')):
            raise RuntimeError('Refusing to discard billing history')
    op.drop_table('master_billing_refunds')
    op.drop_table('master_billing_fulfillments')
    op.drop_table('master_billing_orders')
