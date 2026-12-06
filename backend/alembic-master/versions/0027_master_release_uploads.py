"""S3b: manual release/image storage metadata after 0026.

Downgrade refuses while any upload metadata exists: dropping these tables would
orphan private files and erase the current/previous release mapping. Deleting
old files is a manual operator action (D12), never a migration side effect.
"""
from alembic import op
import sqlalchemy as sa

revision = '0027_master_release_uploads'
down_revision = '0026_master_support_bot_receipt_origin'
branch_labels = None
depends_on = None

PLATFORMS = "platform IN ('android', 'linux', 'windows', 'darwin')"


def upgrade():
    op.create_table(
        'master_download_releases',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('platform', sa.String(16), nullable=False),
        sa.Column('version', sa.String(64), nullable=False),
        sa.Column('filename', sa.String(128), nullable=False),
        sa.Column('storage_key', sa.String(64), nullable=False),
        sa.Column('media_type', sa.String(64), nullable=False),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('sha256', sa.String(64), nullable=False),
        sa.Column('github_url', sa.String(2048)),
        sa.Column('provenance_url', sa.String(2048)),
        sa.Column('tested_by', sa.String(64)),
        sa.Column('tested_at', sa.DateTime()),
        sa.Column('signature_by', sa.String(64)),
        sa.Column('signature_at', sa.DateTime()),
        sa.Column('created_by', sa.String(64), nullable=False,
                  server_default='admin'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint(PLATFORMS, name='ck_download_release_platform'),
        sa.CheckConstraint('size_bytes > 0', name='ck_download_release_size'),
        sa.CheckConstraint('signature_at IS NULL OR provenance_url IS NOT NULL',
                           name='ck_download_release_provenance'),
        sa.UniqueConstraint('platform', 'id', name='uq_download_release_platform_id'),
        sa.UniqueConstraint('storage_key', name='uq_download_release_storage_key'),
    )
    op.create_table(
        'master_download_platforms',
        sa.Column('platform', sa.String(16), primary_key=True),
        sa.Column('current_release_id', sa.Integer()),
        sa.Column('previous_release_id', sa.Integer()),
        sa.CheckConstraint(
            'current_release_id IS NOT NULL OR previous_release_id IS NULL',
            name='ck_download_platform_pointer'),
        sa.ForeignKeyConstraint(
            ['platform', 'current_release_id'],
            ['master_download_releases.platform', 'master_download_releases.id'],
            name='fk_download_platform_current'),
        sa.ForeignKeyConstraint(
            ['platform', 'previous_release_id'],
            ['master_download_releases.platform', 'master_download_releases.id'],
            name='fk_download_platform_previous'),
    )
    op.create_table(
        'master_media_images',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('filename', sa.String(128), nullable=False),
        sa.Column('storage_key', sa.String(64), nullable=False),
        sa.Column('media_type', sa.String(16), nullable=False),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('sha256', sa.String(64), nullable=False),
        sa.Column('width', sa.Integer(), nullable=False),
        sa.Column('height', sa.Integer(), nullable=False),
        sa.Column('published_at', sa.DateTime()),
        sa.Column('created_by', sa.String(64), nullable=False,
                  server_default='admin'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "media_type IN ('image/png', 'image/jpeg', 'image/webp')",
            name='ck_media_image_type'),
        sa.CheckConstraint('size_bytes > 0', name='ck_media_image_size'),
        sa.UniqueConstraint('storage_key', name='uq_media_image_storage_key'),
    )


def downgrade():
    for table in ('master_media_images', 'master_download_platforms',
                  'master_download_releases'):
        if op.get_bind().execute(sa.text(
                f'SELECT count(*) FROM {table}')).scalar():
            raise RuntimeError(
                'refusing destructive downgrade with uploaded media; back up first')
    op.drop_table('master_media_images')
    op.drop_table('master_download_platforms')
    op.drop_table('master_download_releases')
