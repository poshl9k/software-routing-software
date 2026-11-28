"""S3a: immutable numbered news/wiki revisions with one atomic published pointer."""
from alembic import op
import sqlalchemy as sa

revision = '0023_master_content_lifecycle'
down_revision = '0022_master_telegram_login'
branch_labels = None
depends_on = None


def upgrade():
    # Revisions carry no kind: the document owns identity and role, so a pointer
    # can never drift to a revision of a different document. Publication is a
    # single nullable FK column update; history rows are never rewritten.
    op.create_table(
        'master_content_revisions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('slug', sa.String(96), nullable=False),
        sa.Column('revision', sa.Integer(), nullable=False),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String(16), nullable=False, server_default='admin'),
        sa.CheckConstraint('revision >= 1', name='ck_master_content_revision_number'),
        sa.UniqueConstraint('slug', 'revision', name='uq_master_content_revision'),
    )
    op.create_index('ix_master_content_revision_slug', 'master_content_revisions',
                    ['slug', 'revision'])
    op.create_table(
        'master_content_documents',
        sa.Column('slug', sa.String(96), primary_key=True),
        sa.Column('kind', sa.String(8), nullable=False),
        # NULL means "unpublished" and keeps the whole history available.
        sa.Column('published_revision', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("kind IN ('news', 'wiki')", name='ck_master_content_kind'),
        sa.ForeignKeyConstraint(
            ['slug', 'published_revision'],
            ['master_content_revisions.slug', 'master_content_revisions.revision'],
            name='fk_master_content_published'),
    )


def downgrade():
    conn = op.get_bind()
    for table in ('master_content_documents', 'master_content_revisions'):
        if conn.scalar(sa.text(f'SELECT count(*) FROM {table}')):
            raise RuntimeError(
                'Content documents or revisions exist; restore a reviewed backup '
                'instead of dropping the history by downgrading')
    op.drop_table('master_content_documents')
    op.drop_index('ix_master_content_revision_slug', table_name='master_content_revisions')
    op.drop_table('master_content_revisions')
