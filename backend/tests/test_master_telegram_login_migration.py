"""Migration 0022: bot-issued login codes on a disposable file-backed SQLite DB."""
from datetime import datetime, timedelta, timezone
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

from vs_master.models import Base, TelegramLoginCode, make_engine

PREVIOUS = '0021_master_registration'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'bot-login.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def test_bot_login_code_migration_upgrade_constraints_and_guard(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_accounts (id, display_name, telegram_chat_id, password_hash, "
                "status, created_at) VALUES (1, 'Prior', '12345', 'x', 'active', '2026-11-26')"))
        command.upgrade(config, 'head')

        head = ScriptDirectory.from_config(config).get_current_head()
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
            assert connection.scalar(text(
                'SELECT session_revision FROM master_accounts WHERE id = 1')) == 0
        assert 'master_telegram_login_codes' in inspect(engine).get_table_names()
        assert 'session_revision' in {column['name'] for column in
                                      inspect(engine).get_columns('master_accounts')}
        columns = {column['name'] for column in
                   inspect(engine).get_columns('master_telegram_login_codes')}
        assert {'code_hash', 'account_id', 'linked_chat_id', 'linked_at', 'created_at',
                'expires_at', 'attempts', 'consumed_at'} <= columns

        valid = dict(code_hash='a' * 64, account_id=1, linked_chat_id='12345',
                     linked_at=NOW, created_at=NOW,
                     expires_at=NOW + timedelta(minutes=2))
        with Session(engine) as db:
            db.add(TelegramLoginCode(**valid))
            db.commit()
            stored = db.scalar(text('SELECT attempts FROM master_telegram_login_codes'))
            assert stored == 0
        for label, override in [('duplicate', {}), ('negative', {'attempts': -1,
                                                                 'code_hash': 'b' * 64}),
                                ('foreign', {'account_id': 999, 'code_hash': 'c' * 64}),
                                ('too-many', {'attempts': 6, 'code_hash': 'd' * 64})]:
            with Session(engine) as db:
                db.add(TelegramLoginCode(**(valid | override)))
                with pytest.raises(IntegrityError):
                    db.commit()

        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('UPDATE master_accounts SET session_revision = 1 WHERE id = 1'))
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('UPDATE master_accounts SET session_revision = 0 WHERE id = 1'))
            connection.execute(text('DELETE FROM master_telegram_login_codes'))
        command.downgrade(config, PREVIOUS)
        assert 'master_telegram_login_codes' not in inspect(engine).get_table_names()
        assert 'session_revision' not in {column['name'] for column in
                                          inspect(engine).get_columns('master_accounts')}
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
        command.upgrade(config, 'head')
    finally:
        engine.dispose()


def test_empty_bot_login_code_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT count(*) FROM master_telegram_login_codes')) == 0
            assert connection.scalar(text('SELECT session_revision FROM master_accounts '
                                          'WHERE session_revision != 0')) is None
            head = ScriptDirectory.from_config(config).get_current_head()
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
    finally:
        engine.dispose()
