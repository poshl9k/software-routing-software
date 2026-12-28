"""Migration 0034: admin support-alert queue on a disposable file-backed SQLite DB."""
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from vs_master.models import make_engine

REVISION = '0034_support_alerts'
PREVIOUS = '0033_oneplat_releases'
TABLE = 'master_support_alerts'
ROUTE_HASH = 'a' * 64



def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'support-alerts.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def version(connection):
    return connection.scalar(text('SELECT version_num FROM alembic_version'))


def tables(engine):
    return set(inspect(engine).get_table_names())


def seed_prior_rows(engine):
    """Real rows from the 0033 schema, including the FK target of the new table."""
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO master_accounts (id, display_name, telegram_chat_id, "
            "password_hash, status, created_at) VALUES "
            "(1, 'Prior', '12345', 'x', 'active', '2026-12-17')"))
        connection.execute(text(
            "INSERT INTO master_support_tickets (id, source, status, summary, "
            "account_id, reply_email, created_at, updated_at) VALUES "
            "(1, 'guest', 'open', 'Prior ticket', 1, 'prior@example.org', "
            "'2026-12-17 10:00:00', '2026-12-17 10:00:00')"))
        connection.execute(text(
            "INSERT INTO master_support_messages (ticket_id, author, body, "
            "created_at) VALUES (1, 'user', 'prior body', '2026-12-17 10:00:00')"))


def assert_prior_rows(engine):
    with engine.connect() as connection:
        assert connection.scalar(text(
            'SELECT display_name FROM master_accounts WHERE id = 1')) == 'Prior'
        assert connection.scalar(text(
            'SELECT summary FROM master_support_tickets WHERE id = 1')) == 'Prior ticket'
        assert connection.scalar(text(
            'SELECT body FROM master_support_messages WHERE ticket_id = 1')) == 'prior body'


def test_support_alerts_in_single_head_history(tmp_path, monkeypatch):
    config, _ = setup(tmp_path, monkeypatch)
    script = ScriptDirectory.from_config(config)
    assert len(script.get_heads()) == 1
    assert REVISION in {item.revision for item in script.walk_revisions()}
    assert script.get_revision(REVISION).down_revision == PREVIOUS
    command.upgrade(config, 'head')
    command.check(config)


def test_support_alerts_upgrade_preserves_history_enforces_rules_and_guards_downgrade(
        tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        seed_prior_rows(engine)

        # The new revision is pinned: head moving later must not change what
        # this test proves about 0034 itself.
        command.upgrade(config, REVISION)
        with engine.connect() as connection:
            assert version(connection) == REVISION
        assert_prior_rows(engine)
        with engine.connect() as connection:
            # Historical tickets are never backfilled into the signal queue.
            assert connection.scalar(text(f'SELECT count(*) FROM {TABLE}')) == 0

        inspector = inspect(engine)
        assert TABLE in tables(engine)
        columns = {column['name']: column for column in inspector.get_columns(TABLE)}
        assert set(columns) == {'ticket_id', 'route_hash', 'status', 'attempts',
                                'next_attempt_at', 'claim_token', 'ack_at'}
        assert str(columns['ticket_id']['type']) == 'INTEGER'
        assert str(columns['route_hash']['type']) == 'VARCHAR(64)'
        assert str(columns['status']['type']) == 'VARCHAR(12)'
        assert str(columns['attempts']['type']) == 'INTEGER'
        assert str(columns['next_attempt_at']['type']) == 'DATETIME'
        assert str(columns['claim_token']['type']) == 'VARCHAR(32)'
        assert str(columns['ack_at']['type']) == 'DATETIME'
        for name in ('ticket_id', 'route_hash', 'status', 'attempts', 'next_attempt_at'):
            assert columns[name]['nullable'] is False, name
        for name in ('claim_token', 'ack_at'):
            assert columns[name]['nullable'] is True, name
        assert str(columns['status']['default']).strip("'") == 'pending'
        assert str(columns['attempts']['default']).strip("'") == '0'

        assert inspector.get_pk_constraint(TABLE)['constrained_columns'] == ['ticket_id']
        foreign_keys = inspector.get_foreign_keys(TABLE)
        assert len(foreign_keys) == 1
        foreign_key = foreign_keys[0]
        assert foreign_key['constrained_columns'] == ['ticket_id']
        assert foreign_key['referred_table'] == 'master_support_tickets'
        assert foreign_key['referred_columns'] == ['id']
        assert not foreign_key['options'].get('ondelete')

        checks = {check['name']: check['sqltext']
                  for check in inspector.get_check_constraints(TABLE)}
        assert {'ck_master_support_alert_status',
                'ck_master_support_alert_attempts'} <= set(checks)
        assert "IN ('pending', 'delivered', 'failed', 'suppressed')" in (
            checks['ck_master_support_alert_status'])
        assert 'BETWEEN 0 AND 5' in checks['ck_master_support_alert_attempts']

        indexes = {index['name']: index for index in inspector.get_indexes(TABLE)}
        assert 'ix_master_support_alert_due' in indexes
        assert indexes['ix_master_support_alert_due']['column_names'] == [
            'status', 'next_attempt_at', 'ticket_id']
        assert not indexes['ix_master_support_alert_due']['unique']

        # Defaults are applied by the database, not by the caller.
        with engine.begin() as connection:
            connection.execute(text(
                f"INSERT INTO {TABLE} (ticket_id, route_hash, next_attempt_at) "
                "VALUES (1, :hash, '2026-12-17 12:00:00')"), {'hash': ROUTE_HASH})
        with engine.connect() as connection:
            row = connection.execute(text(
                f'SELECT status, attempts, claim_token, ack_at FROM {TABLE} '
                'WHERE ticket_id = 1')).one()
        assert (row.status, row.attempts, row.claim_token, row.ack_at) == (
            'pending', 0, None, None)

        # Unknown status, out-of-range attempts, orphan/duplicate ticket and
        # missing NOT NULL columns must all be rejected by the database itself.
        # Ticket 2 must exist, or a foreign-key error could mask a missing CHECK.
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_support_tickets (id,source,account_id,created_at,updated_at) "
                "VALUES (2,'portal',1,'2026-12-17','2026-12-17')"))
        statements = [
            f"INSERT INTO {TABLE} (ticket_id, route_hash, status, next_attempt_at) "
            "VALUES (2, :hash, 'queued', '2026-12-17 12:00:00')",
            f"INSERT INTO {TABLE} (ticket_id, route_hash, attempts, next_attempt_at) "
            "VALUES (2, :hash, 6, '2026-12-17 12:00:00')",
            f"INSERT INTO {TABLE} (ticket_id, route_hash, attempts, next_attempt_at) "
            "VALUES (2, :hash, -1, '2026-12-17 12:00:00')",
            f"INSERT INTO {TABLE} (ticket_id, route_hash, next_attempt_at) "
            "VALUES (99, :hash, '2026-12-17 12:00:00')",
            f"INSERT INTO {TABLE} (ticket_id, route_hash, next_attempt_at) "
            "VALUES (1, :hash, '2026-12-17 12:00:00')",
            f"INSERT INTO {TABLE} (ticket_id, next_attempt_at) "
            "VALUES (2, '2026-12-17 12:00:00')",
            f"INSERT INTO {TABLE} (ticket_id, route_hash) VALUES (2, :hash)",
        ]
        for statement in statements:
            with pytest.raises(IntegrityError), engine.begin() as connection:
                connection.execute(text(statement), {'hash': ROUTE_HASH})
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT count(*) FROM pragma_foreign_key_check')) == 0
            assert connection.scalar(text(f'SELECT count(*) FROM {TABLE}')) == 1

        # Downgrade must refuse while the queue holds any delivery history.
        with pytest.raises(RuntimeError, match='backup'):
            command.downgrade(config, PREVIOUS)
        with engine.connect() as connection:
            assert version(connection) == REVISION
            assert connection.scalar(text(f'SELECT count(*) FROM {TABLE}')) == 1

        with engine.begin() as connection:
            connection.execute(text(f'DELETE FROM {TABLE}'))
        command.downgrade(config, PREVIOUS)
        assert TABLE not in tables(engine)
        with engine.connect() as connection:
            assert version(connection) == PREVIOUS
        assert_prior_rows(engine)

        command.upgrade(config, REVISION)
        with engine.connect() as connection:
            assert version(connection) == REVISION
            assert TABLE in tables(engine)
            assert connection.scalar(text(f'SELECT count(*) FROM {TABLE}')) == 0
    finally:
        engine.dispose()


def test_support_alerts_empty_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, REVISION)
    engine = make_engine(url)
    try:
        assert TABLE in tables(engine)
        command.downgrade(config, PREVIOUS)
        assert TABLE not in tables(engine)
        command.upgrade(config, REVISION)
        with engine.connect() as connection:
            assert version(connection) == REVISION
            assert TABLE in tables(engine)
            assert connection.scalar(text(f'SELECT count(*) FROM {TABLE}')) == 0
    finally:
        engine.dispose()
