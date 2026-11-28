"""S4b2: tag the original bot receipt that created a support ticket.

Followup receipts share the durable (bot, update_id) table but are dedup
markers only: delivery must never mistake one for the original ticket owner.
Every row predating this migration is an original intake receipt. The downgrade
drops only the marker, preserving all receipts and their ticket history.
"""
from alembic import op
import sqlalchemy as sa

revision = '0026_master_support_bot_receipt_origin'
down_revision = '0025_master_support_replies'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('master_support_bot_updates',
                  sa.Column('origin', sa.Boolean(), nullable=False,
                            server_default=sa.true()))


def downgrade():
    with op.batch_alter_table('master_support_bot_updates') as batch:
        batch.drop_column('origin')
