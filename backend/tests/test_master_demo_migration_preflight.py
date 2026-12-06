"""Migration 0028 preflight: explicit operator audit, no heuristic provenance."""
import pytest
from alembic import command
from sqlalchemy import text

from test_master_demo_migration import PREVIOUS, head_of, setup  # noqa: F401
from vs_master.models import make_engine

ENV = 'VS_MASTER_LEGACY_DEMO_TARIFF_IDS'


def seed_accounts(connection, *, legacy_tariff_id=None, extra_tariff=None):
    connection.execute(text(
        "INSERT INTO master_nodes (id, name, bridge_url, bridge_token, capacity, "
        "enabled, active_peers, state, created_at) VALUES (1, 'n1', 'https://n1', "
        "'{\"secret\": \"x\"}', 5, 1, 0, 'ok', '2026-11-30')"))
    connection.execute(text(
        "INSERT INTO master_accounts (id, display_name, telegram_chat_id, password_hash, "
        "status, created_at) VALUES (1, 'Old', '111', 'x', 'active', '2026-11-30'), "
        "(2, 'Paid', '222', 'x', 'active', '2026-11-30')"))
    if extra_tariff is not None:
        connection.execute(text(
            "INSERT INTO master_tariffs (id, name, device_limit, term_days, "
            "daily_traffic_limit_mb, created_at) VALUES "
            f"(102, '{extra_tariff[0]}', {extra_tariff[1]}, {extra_tariff[2]}, NULL, "
            "'2026-11-30')"))
    if legacy_tariff_id is not None:
        connection.execute(text(
            "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
            "updated_at) VALUES (1, "
            f"{legacy_tariff_id}, '2027-01-01', 'active', '2026-11-30')"))
    connection.execute(text(
        "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
        "updated_at) SELECT 2, id, '2027-01-01', 'active', '2026-11-30' "
        "FROM master_tariffs WHERE name = 'Demo' OR id = 102"))


def test_retuned_renamed_demo_requires_explicit_declaration(tmp_path, monkeypatch):
    """Changing a tariff's name/params destroys provenance: fail closed, then obey audit."""
    config, url = setup(tmp_path, monkeypatch)
    monkeypatch.delenv(ENV, raising=False)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            tariff_id = connection.scalar(text("SELECT id FROM master_tariffs WHERE name = 'Demo'"))
            connection.execute(text(
                "UPDATE master_tariffs SET name = 'Демо', device_limit = 5, term_days = 30 "
                "WHERE id = :id"), {'id': tariff_id})
            seed_accounts(connection, legacy_tariff_id=tariff_id,
                          extra_tariff=('Base', 5, 30))
        with pytest.raises(RuntimeError, match=ENV):
            command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                "SELECT status FROM master_subscriptions WHERE account_id = 1")) == 'active'
        # An operator who audited the history can designate the exact tariff id.
        monkeypatch.setenv(ENV, str(tariff_id))
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert connection.scalar(text(
                "SELECT kind FROM master_subscriptions WHERE account_id = 1")) == 'legacy_demo'
            assert connection.scalar(text(
                "SELECT state FROM master_demo_grants WHERE account_id = 1")) == 'legacy'
            assert connection.scalar(text(
                "SELECT kind FROM master_subscriptions WHERE account_id = 2")) == 'paid'
    finally:
        engine.dispose()


def test_explicit_empty_audit_keeps_paid_tariff_with_demo_like_params(tmp_path, monkeypatch):
    """An audited 'no legacy Demo' answer must not block a valid paid-only install."""
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text("UPDATE master_tariffs SET name = 'Old Demo' "
                                    "WHERE name = 'Demo'"))
            seed_accounts(connection, extra_tariff=('Starter', 1, 7))
        monkeypatch.setenv(ENV, '')
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert connection.scalar(text(
                "SELECT count(*) FROM master_subscriptions "
                "WHERE kind = 'legacy_demo'")) == 0
            assert connection.scalar(text(
                "SELECT count(*) FROM master_demo_grants")) == 0
            assert connection.scalar(text(
                "SELECT kind FROM master_tariffs WHERE name = 'Starter'")) == 'paid'
    finally:
        engine.dispose()


def test_fresh_database_without_demo_tariff_needs_no_declaration(tmp_path, monkeypatch):
    """No Demo tariff and no subscriptions means there is no history to audit."""
    config, url = setup(tmp_path, monkeypatch)
    monkeypatch.delenv(ENV, raising=False)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM master_tariffs WHERE name = 'Demo'"))
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            assert connection.scalar(text('SELECT count(*) FROM master_demo_grants')) == 0
    finally:
        engine.dispose()


def test_named_demo_does_not_short_circuit_explicit_audit_with_mixed_history(
        tmp_path, monkeypatch):
    """A named Demo beside a renamed historical demo still needs an explicit audit."""
    config, url = setup(tmp_path, monkeypatch)
    monkeypatch.delenv(ENV, raising=False)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_nodes (id, name, bridge_url, bridge_token, capacity, "
                "enabled, active_peers, state, created_at) VALUES (1, 'n1', 'https://n1', "
                "'{\"secret\": \"x\"}', 5, 1, 0, 'ok', '2026-11-30')"))
            connection.execute(text(
                "INSERT INTO master_accounts (id, display_name, telegram_chat_id, password_hash, "
                "status, created_at) VALUES (1, 'Named', '111', 'x', 'active', '2026-11-30'), "
                "(2, 'Renamed', '222', 'x', 'active', '2026-11-30')"))
            # The seeded tariff still carries the historical name Demo.
            named_id = connection.scalar(text(
                "SELECT id FROM master_tariffs WHERE name = 'Demo'"))
            # A second, older Demo tariff was renamed and re-parameterised before 0028.
            connection.execute(text(
                "INSERT INTO master_tariffs (id, name, device_limit, term_days, "
                "daily_traffic_limit_mb, created_at) VALUES "
                "(102, 'Демо-старое', 5, 30, NULL, '2026-11-30')"))
            connection.execute(text(
                "INSERT INTO master_devices (id, account_id, node_id, node_subscriber, label, "
                "status, allowed_ips, created_at) VALUES "
                "(1, 2, 1, 's2', 'Phone', 'active', '[]', '2026-11-30')"))
            connection.execute(text(
                "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
                "updated_at) VALUES (1, :named, '2027-01-01', 'active', '2026-11-30'), "
                "(2, 102, '2027-02-02', 'active', '2026-11-30')"), {'named': named_id})
            connection.execute(text(
                "INSERT INTO master_traffic_usage (account_id, device_id, day, bytes, rx_total, "
                "tx_total, updated_at) VALUES (2, 1, '2026-11-29', 777, 1, 2, '2026-11-30')"))
        # The name "Demo" is not a heuristic shortcut when history exists: fail
        # closed before any DDL (no added columns, no new table, no rewritten row).
        with pytest.raises(RuntimeError, match=ENV):
            command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
            assert connection.scalar(text(
                "SELECT count(*) FROM pragma_table_info('master_tariffs') "
                "WHERE name = 'kind'")) == 0
            assert connection.scalar(text(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' "
                "AND name = 'master_demo_grants'")) == 0
            assert connection.scalar(text(
                "SELECT status FROM master_subscriptions WHERE account_id = 2")) == 'active'
        # An explicit, audited list covering both historical ids preserves history.
        monkeypatch.setenv(ENV, f'{named_id},102')
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head_of(config)
            for account in (1, 2):
                assert connection.scalar(text(
                    "SELECT kind FROM master_subscriptions WHERE account_id = :id"),
                    {'id': account}) == 'legacy_demo'
                assert connection.scalar(text(
                    "SELECT status FROM master_subscriptions WHERE account_id = :id"),
                    {'id': account}) == 'expired'
                assert connection.scalar(text(
                    "SELECT state FROM master_demo_grants WHERE account_id = :id"),
                    {'id': account}) == 'legacy'
            assert connection.scalar(text(
                "SELECT expires_at FROM master_subscriptions WHERE account_id = 2")) == '2027-02-02'
            assert connection.scalar(text(
                "SELECT bytes FROM master_traffic_usage WHERE account_id = 2")) == 777
    finally:
        engine.dispose()


def test_declaration_must_account_for_tariff_named_demo(tmp_path, monkeypatch):
    """An explicit audit that omits a known historical name is inconsistent."""
    config, url = setup(tmp_path, monkeypatch)
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_accounts (id, display_name, telegram_chat_id, "
                "password_hash, status, created_at) VALUES "
                "(1, 'Old', '111', 'x', 'active', '2026-11-30')"))
            connection.execute(text(
                "INSERT INTO master_tariffs (id, name, device_limit, term_days, "
                "daily_traffic_limit_mb, created_at) VALUES "
                "(102, 'Base', 5, 30, NULL, '2026-11-30')"))
            tariff_id = connection.scalar(text("SELECT id FROM master_tariffs WHERE name = 'Demo'"))
            connection.execute(text(
                "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
                "updated_at) VALUES (1, :id, '2027-01-01', 'active', '2026-11-30')"),
                {'id': tariff_id})
        monkeypatch.setenv(ENV, '102')
        with pytest.raises(RuntimeError, match='Demo'):
            command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == PREVIOUS
    finally:
        engine.dispose()
