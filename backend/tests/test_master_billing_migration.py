"""SQLite upgrade from the previous release, ledger constraints and safe rollback."""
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

PREVIOUS = '0029_master_ru_domain_source'
TABLES = {'master_billing_orders', 'master_billing_refunds', 'master_billing_fulfillments',
          'master_oneplat_bindings', 'master_oneplat_events', 'master_oneplat_attempts',
          'master_oneplat_releases'}


def test_ledger_upgrade_and_safe_downgrade(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'ledger.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO master_accounts (id, display_name, telegram_chat_id, "
                              "password_hash, status, created_at) VALUES (10,'Test','10','x','active','2026-12-01')"))
            conn.execute(text("INSERT INTO master_tariffs (id, name, device_limit, term_days, created_at) "
                              "VALUES (100,'Existing',5,30,'2026-12-01')"))
        command.upgrade(config, 'head')
        assert TABLES <= set(inspect(engine).get_table_names())
        command.downgrade(config, PREVIOUS)
        assert not TABLES.intersection(inspect(engine).get_table_names())
        command.upgrade(config, 'head')
        command.check(config)
        head = ScriptDirectory.from_config(config).get_current_head()
        with engine.begin() as conn:
            assert conn.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert not compare_metadata(MigrationContext.configure(conn), Base.metadata)
            assert conn.scalar(text('SELECT name FROM master_tariffs WHERE id=100')) == 'Existing'
            insert = text("INSERT INTO master_billing_orders (ref, account_id, request_key, tariff_id, code, "
                          "name, device_limit, days, currency, price, credit, due, action, basis, state, created_at, "
                          "valid_until) VALUES (:ref,10,:ref,100,'standard','Existing',5,30,'RUB',30000,0,:due,"
                          "'purchase','initial','pending','2026-12-01','2026-12-02')")
            with pytest.raises(IntegrityError):
                conn.execute(insert, {'ref': 'invalid', 'due': 29999})
            conn.execute(insert, {'ref': 'first', 'due': 30000})
            with pytest.raises(IntegrityError):
                conn.execute(insert, {'ref': 'second', 'due': 30000})
            conn.execute(text("UPDATE master_billing_orders SET state='expired' WHERE ref='first'"))
            conn.execute(insert, {'ref': 'second', 'due': 30000})
            bind = text('INSERT INTO master_oneplat_bindings (order_ref, payment_id, guid) '
                        'VALUES (:ref, :payment, :guid)')
            conn.execute(bind, {'ref': 'first', 'payment': '100', 'guid': 'a'})
            for ref, payment, guid in [('second', '100', 'b'), ('second', '101', 'a'),
                                       ('first', '101', 'b'), ('missing', '101', 'b')]:
                with pytest.raises(IntegrityError):
                    conn.execute(bind, {'ref': ref, 'payment': payment, 'guid': guid})
            assert conn.execute(text('PRAGMA foreign_key_check')).all() == []
            conn.execute(text("INSERT INTO master_oneplat_attempts (order_ref, reason) "
                              "VALUES ('second', 'invoice_uncertain')"))
            with pytest.raises(IntegrityError):
                conn.execute(text("INSERT INTO master_oneplat_attempts (order_ref) VALUES ('second')"))
            conn.execute(text("INSERT INTO master_support_tickets (id,source,account_id,created_at,updated_at) "
                              "VALUES (1,'portal',10,'2026-12-01','2026-12-02')"))
            release = text("INSERT INTO master_oneplat_releases (order_ref,ticket_id,at) "
                           "VALUES (:ref,:ticket,'2026-12-03')")
            for bad in [{'ref': 'first', 'ticket': 1}, {'ref': 'second', 'ticket': 999}]:
                with pytest.raises(IntegrityError):
                    conn.execute(release, bad)
            conn.execute(release, {'ref': 'second', 'ticket': 1})
            with pytest.raises(IntegrityError):
                conn.execute(release, {'ref': 'second', 'ticket': 1})
        # Isolate the refusal at the revision that owns the release journal.
        # SQLite can already have committed downgrades of newer revisions.
        releases = '0033_oneplat_releases'
        command.downgrade(config, releases)
        with pytest.raises(RuntimeError, match='billing'):
            command.downgrade(config, '0032_oneplat_attempts')
        with engine.begin() as conn:
            assert conn.scalar(text('SELECT ticket_id FROM master_oneplat_releases')) == 1
            assert conn.scalar(text('SELECT version_num FROM alembic_version')) == releases
            assert conn.execute(text('PRAGMA foreign_key_check')).all() == []
            conn.execute(text('DELETE FROM master_oneplat_releases'))
        command.downgrade(config, '0032_oneplat_attempts')
        with pytest.raises(RuntimeError, match='billing'):
            command.downgrade(config, PREVIOUS)
        with engine.connect() as conn:
            assert conn.scalar(text('SELECT version_num FROM alembic_version')) == '0032_oneplat_attempts'
            assert conn.scalars(text('SELECT ref FROM master_billing_orders ORDER BY ref')).all() == ['first', 'second']
            assert conn.scalar(text('SELECT order_ref FROM master_oneplat_bindings')) == 'first'
            assert conn.scalar(text('SELECT reason FROM master_oneplat_attempts')) == 'invoice_uncertain'
            assert conn.scalar(text('PRAGMA integrity_check')) == 'ok'
        with engine.begin() as conn:
            conn.execute(text('DELETE FROM master_oneplat_attempts'))
        command.downgrade(config, '0031_oneplat')
        with pytest.raises(RuntimeError, match='billing'):
            command.downgrade(config, PREVIOUS)
        with engine.connect() as conn:
            assert conn.scalar(text('SELECT order_ref FROM master_oneplat_bindings')) == 'first'
    finally:
        engine.dispose()


def test_lone_review_event_survives_and_blocks_downgrade(tmp_path, monkeypatch):
    """An unmatched review has no binding/order yet must persist and block downgrade."""
    url = f"sqlite:///{tmp_path / 'review.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    # Exercise the guard of the exact revision that owns the callback journal.
    head = '0031_oneplat'
    command.upgrade(config, head)
    engine = make_engine(url)
    try:
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO master_oneplat_events (fingerprint, order_ref, payment_id, status, "
                "amount_rub, outcome, reason, received_at) VALUES "
                "('fp-review','unmatched-order','999',0,30000,'review','needs attention','2026-12-02')"))
            assert conn.scalar(text('SELECT count(*) FROM master_oneplat_bindings')) == 0
        with engine.connect() as conn:
            assert conn.scalar(text('SELECT outcome FROM master_oneplat_events')) == 'review'
        with pytest.raises(RuntimeError, match='billing'):
            command.downgrade(config, PREVIOUS)
        with engine.connect() as conn:
            assert conn.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert conn.scalar(text('SELECT reason FROM master_oneplat_events')) == 'needs attention'
            assert conn.scalar(text('SELECT count(*) FROM master_oneplat_bindings')) == 0
            assert conn.scalar(text('PRAGMA integrity_check')) == 'ok'
    finally:
        engine.dispose()
