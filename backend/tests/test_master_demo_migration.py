"""Migration 0028: disposable SQLite parity, legacy annulment and downgrade guard."""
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

from vs_master.models import Base, make_engine

PREVIOUS = '0027_master_release_uploads'
NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)


def setup(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'demo-rules.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    return config, url


def head_of(config):
    return ScriptDirectory.from_config(config).get_current_head()


def seed_legacy(connection):
    connection.execute(text(
        "INSERT INTO master_nodes (id, name, bridge_url, bridge_token, capacity, "
        "enabled, active_peers, state, created_at) VALUES (1, 'n1', 'https://n1', "
        "'{\"secret\": \"x\"}', 5, 1, 0, 'ok', '2026-11-30')"))
    connection.execute(text(
        "INSERT INTO master_accounts (id, display_name, telegram_chat_id, password_hash, "
        "status, created_at) VALUES (1, 'Legacy', '111', 'x', 'active', '2026-11-30'), "
        "(2, 'Paid', '222', 'x', 'active', '2026-11-30')"))
    # 0016 already seeds a tariff named Demo; reuse it instead of duplicating.
    connection.execute(text(
        "INSERT INTO master_tariffs (id, name, device_limit, term_days, "
        "daily_traffic_limit_mb, created_at) VALUES "
        "(102, 'Seeded Base', 5, 30, 100, '2026-11-30')"))
    connection.execute(text(
        "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
        "updated_at) "
        "SELECT 1, id, '2027-01-01', 'active', '2026-11-30' FROM master_tariffs "
        "WHERE name = 'Demo'"))
    connection.execute(text(
        "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
        "updated_at) VALUES (2, 102, '2027-01-01', 'active', '2026-11-30')"))
    connection.execute(text(
        "INSERT INTO master_devices (id, account_id, node_id, node_subscriber, label, "
        "status, allowed_ips, created_at) VALUES "
        "(1, 1, 1, 's1', 'Phone', 'active', '[]', '2026-11-30'), "
        "(2, 2, 1, 's2', 'Phone', 'active', '[]', '2026-11-30')"))
    # The migration must not require a node row for FK enforcement here: usage
    # rows only need their device/account, and no traffic history is rewritten.
    connection.execute(text(
        "INSERT INTO master_traffic_usage (account_id, device_id, day, bytes, rx_total, "
        "tx_total, updated_at) VALUES (1, 1, '2026-11-29', 12345, 100, 200, '2026-11-30'), "
        "(2, 2, '2026-11-29', 999, 10, 20, '2026-11-30')"))


def test_demo_migration_upgrade_legacy_annulment_and_guarded_downgrade(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            seed_legacy(connection)
        # 0028 requires an explicit audited answer whenever history exists,
        # even though the seeded tariff is still named Demo.
        with engine.connect() as connection:
            demo_id = connection.scalar(text(
                "SELECT id FROM master_tariffs WHERE name = 'Demo'"))
        monkeypatch.setenv('VS_MASTER_LEGACY_DEMO_TARIFF_IDS', str(demo_id))
        command.upgrade(config, 'head')
        head = head_of(config)
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
            # Old demo is annulled but retained; its original expiry is intact.
            assert connection.scalar(text(
                "SELECT kind FROM master_subscriptions WHERE account_id = 1")) == 'legacy_demo'
            assert connection.scalar(text(
                "SELECT status FROM master_subscriptions WHERE account_id = 1")) == 'expired'
            assert connection.scalar(text(
                "SELECT expires_at FROM master_subscriptions WHERE account_id = 1")) == '2027-01-01'
            assert connection.scalar(text(
                "SELECT kind FROM master_subscriptions WHERE account_id = 2")) == 'paid'
            assert connection.scalar(text(
                "SELECT kind FROM master_tariffs WHERE name = 'Demo'")) == 'demo'
            assert connection.scalar(text(
                "SELECT daily_traffic_limit_mb FROM master_tariffs WHERE name = 'Demo'")) is None
            # One consumed marker per account with demo history: no reissue.
            assert connection.scalar(text(
                "SELECT state FROM master_demo_grants WHERE account_id = 1")) == 'legacy'
            assert connection.scalar(text(
                "SELECT count(*) FROM master_demo_grants WHERE account_id = 2")) == 0
            # History is untouched, and paid traffic still visible.
            assert connection.scalar(text(
                'SELECT bytes FROM master_traffic_usage WHERE account_id = 1')) == 12345
            assert connection.scalar(text(
                'SELECT count(*) FROM master_traffic_usage')) == 2

        bad = [
            "INSERT INTO master_tariffs (name, device_limit, term_days, kind, created_at) "
            "VALUES ('Wrong', 1, 1, 'trial', '2026-11-30')",
            "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, kind, "
            "updated_at) VALUES (2, 102, '2027-01-01', 'active', 'trial', '2026-11-30')",
            "INSERT INTO master_demo_grants (account_id, state, claimed_at, updated_at) "
            "VALUES (1, 'eligible', '2026-11-30', '2026-11-30')",
            "INSERT INTO master_demo_grants (account_id, state, reason, claimed_at, updated_at) "
            "VALUES (3, 'exhausted', 'invalid', '2026-11-30', '2026-11-30')",
            "INSERT INTO master_demo_grants (account_id, state, claimed_at, updated_at) "
            "VALUES (3, 'unknown', '2026-11-30', '2026-11-30')",
        ]
        for index, statement in enumerate(bad):
            with engine.begin() as connection:
                try:
                    connection.execute(text(statement))
                except IntegrityError:
                    pass
                else:
                    pytest.fail(f'negative case {index} unexpectedly succeeded')

        # Downgrading with either a grant or a demo subscription would discard
        # the durable consumed marker and permit a second demo.
        with pytest.raises(RuntimeError, match='back up'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text('DELETE FROM master_demo_grants'))
        with pytest.raises(RuntimeError, match='back up'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            connection.execute(text("UPDATE master_subscriptions SET kind = 'paid' "
                                    "WHERE kind = 'legacy_demo'"))
            connection.execute(text("UPDATE master_tariffs SET kind = 'paid' "
                                    "WHERE kind = 'demo'"))
        command.downgrade(config, PREVIOUS)
        assert 'master_demo_grants' not in set(inspect(engine).get_table_names())
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                'SELECT count(*) FROM master_subscriptions')) == 2
            assert connection.scalar(text(
                'SELECT count(*) FROM master_traffic_usage')) == 2
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()


def test_demo_migration_empty_round_trip(tmp_path, monkeypatch):
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, 'head')
    command.downgrade(config, PREVIOUS)
    command.upgrade(config, 'head')
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert connection.scalar(text('SELECT count(*) FROM master_demo_grants')) == 0
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    finally:
        engine.dispose()
