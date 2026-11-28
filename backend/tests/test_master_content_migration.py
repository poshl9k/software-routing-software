"""Migration 0023: news/wiki content lifecycle on a disposable file-backed SQLite DB."""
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

from vs_master.models import Base, ContentDocument, ContentRevision, make_engine

PREVIOUS = '0022_master_telegram_login'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'content-lifecycle.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def head_of(config):
    return ScriptDirectory.from_config(config).get_current_head()


def test_content_migration_upgrade_constraints_and_refusing_downgrade(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_accounts (id, display_name, telegram_chat_id, password_hash, "
                "status, created_at) VALUES (1, 'Prior', '12345', 'x', 'active', '2026-11-26')"))

        command.upgrade(config, 'head')
        head = head_of(config)
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []

        tables = inspect(engine).get_table_names()
        assert {'master_content_documents', 'master_content_revisions'} <= set(tables)
        document_columns = {column['name'] for column in
                            inspect(engine).get_columns('master_content_documents')}
        revision_columns = {column['name'] for column in
                            inspect(engine).get_columns('master_content_revisions')}
        assert {'slug', 'kind', 'published_revision', 'created_at', 'updated_at'} <= document_columns
        assert {'id', 'slug', 'revision', 'title', 'body', 'created_at',
                'created_by'} <= revision_columns

        with Session(engine) as db:
            db.add(ContentDocument(slug='guide', kind='wiki', created_at=NOW, updated_at=NOW))
            db.add(ContentRevision(slug='guide', revision=1, title='Guide', body='text',
                                   created_at=NOW))
            db.commit()
        with engine.begin() as connection:
            assert connection.scalar(text(
                'SELECT created_by FROM master_content_revisions')) == 'admin'
            connection.execute(text(
                "UPDATE master_content_documents SET published_revision = 1 WHERE slug = 'guide'"))
            assert connection.scalar(text(
                'SELECT published_revision FROM master_content_documents')) == 1

        # The pointer is FK-enforced: no dangling publication, duplicate revision,
        # zero revision or unknown kind can enter the history.
        statements = [
            "UPDATE master_content_documents SET published_revision = 99 WHERE slug = 'guide'",
            "INSERT INTO master_content_documents "
            "(slug, kind, published_revision, created_at, updated_at) "
            "VALUES ('ghost', 'news', 1, '2026-11-26', '2026-11-26')",
            "INSERT INTO master_content_revisions (slug, revision, title, body, created_at) "
            "VALUES ('guide', 1, 'Again', 'body', '2026-11-26')",
            "INSERT INTO master_content_revisions (slug, revision, title, body, created_at) "
            "VALUES ('other', 0, 'Zero', 'body', '2026-11-26')",
            "INSERT INTO master_content_documents (slug, kind, created_at, updated_at) "
            "VALUES ('bad', 'video', '2026-11-26', '2026-11-26')",
            "INSERT INTO master_content_documents (slug, kind, created_at, updated_at) "
            "VALUES ('guide', 'news', '2026-11-26', '2026-11-26')",
        ]
        for index, statement in enumerate(statements):
            with engine.begin() as connection:
                try:
                    connection.execute(text(statement))
                except IntegrityError:
                    pass
                else:
                    pytest.fail(f'negative case {index} unexpectedly succeeded: {statement}')

        with engine.connect() as connection:
            assert connection.scalar(text('SELECT count(*) FROM pragma_foreign_key_check')) == 0

        # Downgrade must refuse while EITHER table has rows: dropping only the
        # documents would still erase the revision history.
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_content_documents'))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_content_revisions'))
        command.downgrade(config, PREVIOUS)
        assert not {'master_content_documents', 'master_content_revisions'} & set(
            inspect(engine).get_table_names())
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
    finally:
        engine.dispose()


def test_content_migration_empty_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert connection.scalar(text('SELECT count(*) FROM master_content_documents')) == 0
            assert connection.scalar(text('SELECT count(*) FROM master_content_revisions')) == 0
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()
