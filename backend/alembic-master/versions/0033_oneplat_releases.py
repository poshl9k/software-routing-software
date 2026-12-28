"""Preserve manual confirmation of expired, unpaid invoice attempts."""
from alembic import op
import sqlalchemy as sa

revision = '0033_oneplat_releases'
down_revision = '0032_oneplat_attempts'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('master_oneplat_releases',
        sa.Column('order_ref', sa.String(32), sa.ForeignKey('master_oneplat_attempts.order_ref'), primary_key=True),
        sa.Column('ticket_id', sa.Integer(), sa.ForeignKey('master_support_tickets.id'), nullable=False),
        sa.Column('at', sa.DateTime(), nullable=False))


def downgrade():
    if op.get_bind().scalar(sa.text('SELECT 1 FROM master_oneplat_releases LIMIT 1')):
        raise RuntimeError('Refusing to discard 1Plat billing review decisions')
    op.drop_table('master_oneplat_releases')
