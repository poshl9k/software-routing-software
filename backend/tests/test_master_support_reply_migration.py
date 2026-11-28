"""Migration 0025: reply idempotency and durable support deliveries on disposable SQLite."""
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

from vs_master.models import Base, SupportDelivery, SupportMessage, SupportTicket, make_engine

PREVIOUS = '0024_master_support_journal'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'support-replies.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def head_of(config):
    return ScriptDirectory.from_config(config).get_current_head()


def test_reply_migration_upgrade_constraints_and_guarded_downgrade(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        # Insert with raw SQL: the ORM model already knows 0025's reply_key,
        # while this database is deliberately still at 0024.
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_support_tickets (source, status, reply_email, "
                "created_at, updated_at) VALUES ('guest', 'open', 'prior@example.com', "
                "'2026-11-26 12:00:00', '2026-11-26 12:00:00')"))
            connection.execute(text(
                "INSERT INTO master_support_messages (ticket_id, author, body, created_at) "
                "VALUES (1, 'user', 'до миграции', '2026-11-26 12:00:00')"))
            message_id = connection.scalar(text('SELECT id FROM master_support_messages'))

        command.upgrade(config, 'head')
        head = head_of(config)
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert connection.scalar(text('SELECT body FROM master_support_messages')) == 'до миграции'
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
        table_names = set(inspect(engine).get_table_names())
        assert 'master_support_deliveries' in table_names
        columns = {column['name'] for column in inspect(engine).get_columns(
            'master_support_deliveries')}
        assert {'id', 'message_id', 'channel', 'status', 'destination', 'body_secret',
                'attempts', 'claim_token', 'lease_until', 'ack_at',
                'next_attempt_at'} <= columns
        message_columns = {column['name'] for column in inspect(engine).get_columns(
            'master_support_messages')}
        assert 'reply_key' in message_columns
        with engine.connect() as connection:
            indexes = inspect(connection).get_indexes('master_support_messages')
            assert all(index['column_names'] != ['reply_key'] or index['unique']
                       for index in indexes)
            delivery_indexes = inspect(connection).get_indexes('master_support_deliveries')
            assert any(index['name'] == 'ix_master_support_delivery_due'
                       for index in delivery_indexes)
            foreign_keys = inspect(connection).get_foreign_keys('master_support_deliveries')
            assert any(key['constrained_columns'] == ['message_id']
                       and key['referred_table'] == 'master_support_messages'
                       and key['options'].get('ondelete') == 'CASCADE'
                       for key in foreign_keys)

        with Session(engine) as db:
            db.execute(text('UPDATE master_support_messages SET reply_key = :key WHERE id = :id'),
                       {'key': 'key-from-0025', 'id': message_id})
            db.commit()
        # Reply idempotency and the outbox contract are enforced by the DB, not
        # only by the API layer.
        statements = [
            "INSERT INTO master_support_messages (ticket_id, author, body, created_at, reply_key) "
            f"VALUES ({message_id}, 'operator', 'duplicate', '2026-11-26', 'key-from-0025')",
            "INSERT INTO master_support_deliveries (message_id, channel, status, destination, "
            "next_attempt_at) VALUES (99999, 'email', 'pending', 'x@example.com', '2026-11-26')",
            f"INSERT INTO master_support_deliveries (message_id, channel, status, destination, "
            "next_attempt_at) VALUES "
            f"({message_id}, 'sms', 'pending', 'x@example.com', '2026-11-26')",
            f"INSERT INTO master_support_deliveries (message_id, channel, status, destination, "
            "next_attempt_at) VALUES "
            f"({message_id}, 'email', 'unknown', 'x@example.com', '2026-11-26')",
            f"INSERT INTO master_support_deliveries (message_id, channel, status, destination, "
            "attempts, next_attempt_at) VALUES "
            f"({message_id}, 'email', 'pending', 'x@example.com', -1, '2026-11-26')",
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

        # Downgrade refuses to erase any reply key or queued delivery.
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_support_deliveries (message_id, channel, status, "
                "destination, next_attempt_at) VALUES "
                f"({message_id}, 'email', 'pending', 'x@example.com', '2026-11-26')"))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_support_deliveries'))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('UPDATE master_support_messages SET reply_key = NULL'))
        command.downgrade(config, PREVIOUS)
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text('SELECT body FROM master_support_messages')) == 'до миграции'
            assert 'master_support_deliveries' not in set(inspect(connection).get_table_names())
            assert 'reply_key' not in {column['name'] for column in inspect(connection).get_columns(
                'master_support_messages')}
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()


def test_reply_migration_empty_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert 'master_support_deliveries' in set(inspect(connection).get_table_names())
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()
