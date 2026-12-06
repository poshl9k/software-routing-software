"""Migration 0027: disposable file-backed SQLite upgrade/downgrade/drift check."""
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vs_master.models import (Base, DownloadPlatform, DownloadRelease, MediaImage,
                              make_engine)

PREVIOUS = '0026_master_support_bot_receipt_origin'
DUP_KEY = 'a' * 32 + '.apk'
NOW = datetime(2026, 11, 29, 12, tzinfo=timezone.utc)


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'release-uploads.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def head_of(config):
    return ScriptDirectory.from_config(config).get_current_head()


def release(platform, version, key, **extra):
    values = dict(platform=platform, version=version, filename=f'{version}.apk',
                  storage_key=key, media_type='application/octet-stream',
                  size_bytes=100, sha256='a' * 64, created_at=NOW)
    values.update(extra)
    return DownloadRelease(**values)


def test_release_upload_migration_upgrade_constraints_and_guarded_downgrade(
        tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_accounts (id, display_name, telegram_chat_id, "
                "password_hash, status, created_at) VALUES "
                "(1, 'Prior', '12345', 'x', 'active', '2026-11-29')"))

        command.upgrade(config, 'head')
        head = head_of(config)
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
            assert compare_metadata(MigrationContext.configure(connection),
                                    Base.metadata) == []

        tables = set(inspect(engine).get_table_names())
        assert {'master_download_releases', 'master_download_platforms',
                'master_media_images'} <= tables
        columns = {column['name'] for column in inspect(engine).get_columns(
            'master_download_releases')}
        assert {'tested_at', 'signature_at', 'provenance_url', 'sha256',
                'size_bytes'} <= columns

        with Session(engine) as db:
            db.add(release('android', '1.0.0', 'a' * 32 + '.apk'))
            db.add(release('android', '1.1.0', 'b' * 32 + '.apk',
                           tested_at=NOW, signature_at=NOW,
                           provenance_url='https://example.test/proof'))
            db.add(release('linux', '1.0.0', 'c' * 32 + '.deb',
                           filename='1.0.0.deb'))
            db.commit()
            db.add(DownloadPlatform(platform='android', current_release_id=2,
                                    previous_release_id=1))
            db.add(MediaImage(filename='a.png', storage_key='d' * 32 + '.png',
                              media_type='image/png', size_bytes=10,
                              sha256='b' * 64, width=4, height=3,
                              created_at=NOW))
            db.commit()

        with engine.connect() as connection:
            assert connection.scalar(text(
                'SELECT count(*) FROM master_download_releases')) == 3
            assert connection.scalar(text(
                'SELECT current_release_id FROM master_download_platforms '
                "WHERE platform = 'android'")) == 2

        # Invalid platforms, non-positive sizes, unsigned-by-provenance rows,
        # duplicate storage keys, dangling/cross-platform pointers and an
        # orphan previous pointer must all be rejected by the database itself.
        statements = [
            "INSERT INTO master_download_releases (platform, version, filename, "
            "storage_key, media_type, size_bytes, sha256, created_at) VALUES "
            "('ios', '1', 'a.apk', 'e0000000000000000000000000000000.apk', "
            "'application/octet-stream', 10, 'aa', '2026-11-29')",
            "INSERT INTO master_download_releases (platform, version, filename, "
            "storage_key, media_type, size_bytes, sha256, created_at) VALUES "
            "('android', '1', 'a.apk', 'f0000000000000000000000000000000.apk', "
            "'application/octet-stream', 0, 'aa', '2026-11-29')",
            "INSERT INTO master_download_releases (platform, version, filename, "
            "storage_key, media_type, size_bytes, sha256, signature_at, created_at) "
            "VALUES ('android', '1', 'a.apk', '10000000000000000000000000000000.apk', "
            "'application/octet-stream', 10, 'aa', '2026-11-29', '2026-11-29')",
            "INSERT INTO master_download_releases (platform, version, filename, "
            "storage_key, media_type, size_bytes, sha256, created_at) VALUES "
            f"('android', '1', 'a.apk', '{DUP_KEY}', "
            "'application/octet-stream', 10, 'aa', '2026-11-29')",
            "INSERT INTO master_download_platforms (platform, current_release_id, "
            "previous_release_id) VALUES ('windows', 99, NULL)",
            "INSERT INTO master_download_platforms (platform, current_release_id, "
            "previous_release_id) VALUES ('darwin', 3, NULL)",
            "INSERT INTO master_download_platforms (platform, current_release_id, "
            "previous_release_id) VALUES ('linux', 3, 1)",
            "INSERT INTO master_download_platforms (platform, previous_release_id) "
            "VALUES ('windows', 1)",
            "INSERT INTO master_media_images (filename, storage_key, media_type, "
            "size_bytes, sha256, width, height, created_at) VALUES "
            "('bad.svg', '20000000000000000000000000000000.svg', 'image/svg+xml', "
            "10, 'aa', 1, 1, '2026-11-29')",
        ]
        for index, statement in enumerate(statements):
            with engine.begin() as connection:
                try:
                    connection.execute(text(statement))
                except IntegrityError:
                    pass
                else:
                    pytest.fail(f'negative case {index} unexpectedly succeeded')

        with engine.connect() as connection:
            assert connection.scalar(text('SELECT count(*) FROM pragma_foreign_key_check')) == 0

        # Dropping metadata while releases or images exist would orphan private
        # files; require a reviewed backup/cleanup instead of a silent downgrade.
        with pytest.raises(RuntimeError, match='back up'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_download_platforms'))
            connection.execute(text('DELETE FROM master_media_images'))
        with pytest.raises(RuntimeError, match='back up'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_download_releases'))
        command.downgrade(config, PREVIOUS)
        assert not ({'master_download_releases', 'master_download_platforms',
                     'master_media_images'} & set(inspect(engine).get_table_names()))
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert compare_metadata(MigrationContext.configure(connection),
                                    Base.metadata) == []
    finally:
        engine.dispose()


def test_release_upload_migration_empty_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            for table in ('master_download_releases', 'master_download_platforms',
                          'master_media_images'):
                assert connection.scalar(text(f'SELECT count(*) FROM {table}')) == 0
            assert compare_metadata(MigrationContext.configure(connection),
                                    Base.metadata) == []
    finally:
        engine.dispose()
