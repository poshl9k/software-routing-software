"""Persist a single invoice attempt before contacting 1Plat."""
from alembic import op
import sqlalchemy as sa

revision = '0032_oneplat_attempts'
down_revision = '0031_oneplat'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('master_oneplat_attempts',
        sa.Column('order_ref', sa.String(32), sa.ForeignKey('master_billing_orders.ref'), primary_key=True),
        sa.Column('reason', sa.String(32), nullable=True),
        sa.CheckConstraint("reason IN ('invoice_uncertain','invoice_invalid','invoice_timeout')",
                           name='ck_oneplat_attempt_reason'))
    op.create_index('ix_oneplat_event_order', 'master_oneplat_events', ['order_ref', 'outcome', 'received_at'])


def downgrade():
    if op.get_bind().scalar(sa.text('SELECT 1 FROM master_oneplat_attempts LIMIT 1')):
        raise RuntimeError('Refusing to discard 1Plat billing attempts')
    op.drop_index('ix_oneplat_event_order', table_name='master_oneplat_events')
    op.drop_table('master_oneplat_attempts')
