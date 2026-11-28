"""Migration 0024: support journal on a disposable file-backed SQLite DB."""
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

from vs_master.models import (Account, Base, SupportBotReceipt, SupportMessage,
                              SupportRateLimit, SupportTicket, make_engine)

PREVIOUS = '0023_master_content_lifecycle'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
TABLES = {'master_support_tickets', 'master_support_messages',
          'master_support_bot_updates', 'master_support_rate_limits'}


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'support-journal.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def head_of(config):
    return ScriptDirectory.from_config(config).get_current_head()


def test_support_migration_upgrade_constraints_and_refusing_downgrade(tmp_path, monkeypatch):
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

        tables = set(inspect(engine).get_table_names())
        assert TABLES <= tables
        columns = {table: {column['name'] for column in inspect(engine).get_columns(table)}
                   for table in TABLES}
        assert {'id', 'source', 'status', 'summary', 'account_id', 'reply_email',
                'reply_chat_id', 'created_at', 'updated_at'} <= columns['master_support_tickets']
        assert {'id', 'ticket_id', 'author', 'body', 'created_at'} <= columns[
            'master_support_messages']
        assert {'bot_id', 'update_id', 'ticket_id', 'received_at'} <= columns[
            'master_support_bot_updates']
        assert {'key', 'count', 'expires_at'} <= columns['master_support_rate_limits']

        with Session(engine) as db:
            ticket = SupportTicket(source='guest', status='open', reply_email='one@example.com',
                                   created_at=NOW, updated_at=NOW)
            db.add(ticket)
            db.flush()
            db.add(SupportMessage(ticket_id=ticket.id, author='user', body='_text_',
                                  created_at=NOW))
            db.add(SupportBotReceipt(bot_id='12345', update_id=7, ticket_id=ticket.id,
                                     received_at=NOW))
            db.add(SupportRateLimit(key='bucket', count=1,
                                    expires_at=NOW.replace(year=2027)))
            db.commit()

        # Journal rows are durable and FK-enforced: no orphan message/receipt,
        # no duplicate bot update, no unknown source/status/author.
        statements = [
            "INSERT INTO master_support_messages (ticket_id, author, body, created_at) "
            "VALUES (99999, 'user', 'orphan', '2026-11-26')",
            "INSERT INTO master_support_bot_updates (bot_id, update_id, ticket_id, received_at) "
            "VALUES ('12345', 7, 1, '2026-11-26')",
            "INSERT INTO master_support_tickets (source, status, created_at, updated_at) "
            "VALUES ('sms', 'open', '2026-11-26', '2026-11-26')",
            "INSERT INTO master_support_tickets (source, status, created_at, updated_at) "
            "VALUES ('guest', 'deleted', '2026-11-26', '2026-11-26')",
            "INSERT INTO master_support_messages (ticket_id, author, body, created_at) "
            "VALUES (1, 'system', 'x', '2026-11-26')",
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

        # Downgrade must refuse while ANY journal row exists: dropping a subset
        # would still erase part of the conversation history.
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_support_rate_limits'))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_support_bot_updates'))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_support_messages'))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_support_tickets'))
        command.downgrade(config, PREVIOUS)
        assert not TABLES & set(inspect(engine).get_table_names())
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()


def test_support_migration_empty_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert TABLES <= set(inspect(engine).get_table_names())
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()
