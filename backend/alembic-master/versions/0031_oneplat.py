"""1Plat invoice bindings and redacted callback events, with data-safe rollback."""
from alembic import op
import sqlalchemy as sa

revision = '0031_oneplat'
down_revision = '0030_master_billing'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('master_oneplat_bindings',
        sa.Column('order_ref', sa.String(length=32), nullable=False),
        sa.Column('payment_id', sa.String(length=32), nullable=False),
        sa.Column('guid', sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(['order_ref'], ['master_billing_orders.ref']),
        sa.PrimaryKeyConstraint('order_ref'),
        sa.UniqueConstraint('payment_id'),
        sa.UniqueConstraint('guid')
    )
    op.create_table('master_oneplat_events',
        sa.Column('fingerprint', sa.String(length=64), nullable=False),
        sa.Column('order_ref', sa.String(length=32), nullable=False),
        sa.Column('payment_id', sa.String(length=32), nullable=False),
        sa.Column('status', sa.Integer(), nullable=False),
        sa.Column('amount_rub', sa.BigInteger(), nullable=False),
        sa.Column('outcome', sa.String(length=16), nullable=False),
        sa.Column('reason', sa.String(length=64), nullable=True),
        sa.Column('received_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("outcome IN ('granted','confirmed','ignored','review')", name='ck_oneplat_outcome'),
        sa.PrimaryKeyConstraint('fingerprint')
    )
    op.create_index('ix_oneplat_review', 'master_oneplat_events', ['outcome', 'received_at'], unique=False)


def downgrade():
    # A lone review event (no binding, no order) is still billing history:
    # never silently drop either table while it holds records.
    for table in ('master_oneplat_events', 'master_oneplat_bindings'):
        if op.get_bind().scalar(sa.text(f'SELECT 1 FROM {table} LIMIT 1')):
            raise RuntimeError('Refusing to discard 1Plat billing records')
    op.drop_index('ix_oneplat_review', 'master_oneplat_events')
    op.drop_table('master_oneplat_events')
    op.drop_table('master_oneplat_bindings')
