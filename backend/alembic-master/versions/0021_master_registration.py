"""Email+password self-registration: unverified signups stay outside accounts."""
from alembic import op
import sqlalchemy as sa

revision = '0021_master_registration'
down_revision = '0020_master'
branch_labels = None
depends_on = None

KIND_CHECK = "kind IN ('verify', 'reset', 'register')"


def upgrade():
    op.create_table(
        'master_registration_pending',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('email', sa.String(254), nullable=False),
        sa.Column('display_name', sa.String(64), nullable=False),
        sa.Column('password_hash', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('consumed_at', sa.DateTime()),
        sa.UniqueConstraint('email', name='uq_master_registration_email'),
    )
    # SQLite cannot widen a CHECK or relax NOT NULL in place; batch rebuilds the
    # small proof table and copies the primary key and every existing column.
    with op.batch_alter_table('master_email_proofs', recreate='always') as batch:
        batch.alter_column('kind', existing_type=sa.String(6), type_=sa.String(8),
                           existing_nullable=False)
        batch.alter_column('account_id', existing_type=sa.Integer(), nullable=True)
        batch.add_column(sa.Column('pending_id', sa.Integer(), nullable=True))
        batch.create_foreign_key('fk_master_email_proof_pending', 'master_registration_pending',
                                 ['pending_id'], ['id'], ondelete='CASCADE')
        batch.drop_constraint('ck_master_email_proof_kind', type_='check')
        batch.create_check_constraint('ck_master_email_proof_kind', KIND_CHECK)
        batch.create_unique_constraint('uq_master_email_proof_pending_kind', ['pending_id', 'kind'])


def downgrade():
    conn = op.get_bind()
    if conn.scalar(sa.text('SELECT count(*) FROM master_registration_pending')):
        raise RuntimeError('Unconfirmed registrations exist; restore a reviewed backup instead of downgrading')
    with op.batch_alter_table('master_email_proofs', recreate='always') as batch:
        batch.drop_constraint('uq_master_email_proof_pending_kind', type_='unique')
        batch.drop_constraint('ck_master_email_proof_kind', type_='check')
        batch.create_check_constraint('ck_master_email_proof_kind', "kind IN ('verify', 'reset')")
        batch.drop_constraint('fk_master_email_proof_pending', type_='foreignkey')
        batch.drop_column('pending_id')
        batch.alter_column('account_id', existing_type=sa.Integer(), nullable=False)
        batch.alter_column('kind', existing_type=sa.String(8), type_=sa.String(6),
                           existing_nullable=False)
    op.drop_table('master_registration_pending')
