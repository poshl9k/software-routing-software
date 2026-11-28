"""Migration 0026: original-receipt marker on disposable SQLite.

An existing receipt must be promoted to ``origin=1``; a followup receipt can be
``origin=0`` without changing the journal or delivery tables. Metadata drift is
checked against the live model, not a hardcoded column list.
"""
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

from vs_master.models import Base, make_engine

PREVIOUS = '0025_master_support_replies'


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'receipt-origin.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def head_of(config):
    return ScriptDirectory.from_config(config).get_current_head()


def test_receipt_origin_upgrade_preserves_history(monkeypatch, tmp_path):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_support_tickets (source, status, reply_chat_id, "
                "created_at, updated_at) VALUES "
                "('telegram', 'open', '55', '2026-11-26 12:00:00', '2026-11-26 12:00:00')"))
            connection.execute(text(
                "INSERT INTO master_support_messages (ticket_id, author, body, created_at) "
                "VALUES (1, 'user', 'до миграции', '2026-11-26 12:00:00')"))
            connection.execute(text(
                "INSERT INTO master_support_bot_updates "
                "(bot_id, update_id, ticket_id, received_at) "
                "VALUES ('12345', 7, 1, '2026-11-26 12:00:00')"))
        command.upgrade(config, 'head')
        head = head_of(config)
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
            assert connection.scalar(text(
                'SELECT origin FROM master_support_bot_updates')) == 1
            assert connection.scalar(text(
                'SELECT body FROM master_support_messages')) == 'до миграции'
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_support_bot_updates "
                "(bot_id, update_id, ticket_id, received_at, origin) "
                "VALUES ('12345', 8, 1, '2026-11-26 12:05:00', 0)"))
        with engine.connect() as connection:
            rows = connection.execute(text(
                'SELECT update_id, origin FROM master_support_bot_updates ORDER BY update_id'
            )).all()
            assert [(row[0], bool(row[1])) for row in rows] == [(7, True), (8, False)]
            assert connection.scalar(text('SELECT count(*) FROM pragma_foreign_key_check')) == 0
        command.downgrade(config, PREVIOUS)
        with engine.connect() as connection:
            assert 'origin' not in {column['name'] for column in inspect(
                connection).get_columns('master_support_bot_updates')}
            assert connection.scalar(text(
                'SELECT count(*) FROM master_support_bot_updates')) == 2
    finally:
        engine.dispose()


def test_receipt_origin_empty_round_trip(monkeypatch, tmp_path):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()
