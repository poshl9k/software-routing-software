"""Express migration from the real 0034 head, constraints and safe rollback."""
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

PREVIOUS = '0034_support_alerts'
TABLES = {'master_express_attempts', 'master_express_bindings',
          'master_express_checks', 'master_express_events'}


def test_express_upgrade_constraints_and_guarded_downgrade(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'express-migration.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    command.upgrade(config, PREVIOUS)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO master_accounts (id, display_name, telegram_chat_id, "
                                    "password_hash, status, created_at) VALUES (10,'Old','10','x',"
                                    "'active','2026-12-01')"))
            connection.execute(text("INSERT INTO master_tariffs (id, name, device_limit, term_days, "
                                    "created_at) VALUES (100,'Old',5,30,'2026-12-01')"))
            connection.execute(text("INSERT INTO master_billing_orders (ref, account_id, request_key, "
                                    "tariff_id, code, name, device_limit, days, currency, price, credit, "
                                    "due, action, basis, state, created_at, valid_until) VALUES "
                                    "('old-order',10,'old-request',100,'standard','Old',5,30,'RUB',"
                                    "30000,0,30000,'purchase','initial','pending','2026-12-01',"
                                    "'2026-12-02')"))
        command.upgrade(config, 'head')
        assert TABLES <= set(inspect(engine).get_table_names())
        command.check(config)
        head = ScriptDirectory.from_config(config).get_current_head()
        with engine.begin() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert not compare_metadata(MigrationContext.configure(connection), Base.metadata)
            assert connection.scalar(text('SELECT name FROM master_tariffs WHERE id=100')) == 'Old'
            attempt = text("INSERT INTO master_express_attempts (order_ref, test, order_id, reason, "
                           "created_at) VALUES ('old-order',0,'old-order',:reason,'2026-12-28')")
            with pytest.raises(IntegrityError):
                connection.execute(attempt, {'reason': 'arbitrary'})
            connection.execute(attempt, {'reason': None})
            with pytest.raises(IntegrityError):
                connection.execute(attempt, {'reason': 'invoice_timeout'})
            bind = text("INSERT INTO master_express_bindings (order_ref, invoice_id, test, pay_url) "
                        "VALUES (:ref,:invoice,0,'https://oplata.express/pay/?order=x')")
            connection.execute(bind, {'ref': 'old-order', 'invoice': 'EO-1'})
            with pytest.raises(IntegrityError):
                connection.execute(bind, {'ref': 'missing', 'invoice': 'EO-1'})
            check = text("INSERT INTO master_express_checks (order_ref, test, state, attempts, "
                         "next_attempt_at) VALUES ('old-order',0,:state,0,'2026-12-28')")
            with pytest.raises(IntegrityError):
                connection.execute(check, {'state': 'granted'})
            connection.execute(check, {'state': 'pending'})
            event = text("INSERT INTO master_express_events (event_id, type, test, created, "
                         "received_at, order_ref, invoice_id, outcome, reason, status, attempts, "
                         "next_attempt_at) VALUES ('evt_1','invoice.paid',0,1800000000,"
                         "'2026-12-28','old-order','EO-1',:outcome,NULL,'pending',0,'2026-12-28')")
            with pytest.raises(IntegrityError):
                connection.execute(event, {'outcome': 'unknown'})
            connection.execute(event, {'outcome': 'pending'})
            assert connection.execute(text('PRAGMA foreign_key_check')).all() == []
        with pytest.raises(RuntimeError, match='Express payment history'):
            command.downgrade(config, PREVIOUS)
        with engine.begin() as connection:
            for table in ('master_express_events', 'master_express_checks',
                          'master_express_bindings', 'master_express_attempts'):
                connection.execute(text(f'DELETE FROM {table}'))
        command.downgrade(config, PREVIOUS)
        assert not TABLES.intersection(inspect(engine).get_table_names())
        with engine.begin() as connection:
            assert connection.scalar(text('SELECT ref FROM master_billing_orders')) == 'old-order'
        command.upgrade(config, 'head')
        with engine.begin() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert not compare_metadata(MigrationContext.configure(connection), Base.metadata)
    finally:
        engine.dispose()
