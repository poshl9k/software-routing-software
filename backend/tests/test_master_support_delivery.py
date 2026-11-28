"""S4b1: durable support email outbox worker, fully offline.

SMTP is replaced with a synthetic sender; no network call is made. The tests
cover missing configuration, lease-checked ACK, bounded retries, crash/lost
ACK recovery, concurrent claims and worker_main wiring.
"""
import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session
from cryptography.fernet import Fernet

from vs_master import mail, support_delivery, worker_main
from vs_master.mail import decrypt_body, encrypt_body
from vs_master.models import (Base, SupportDelivery, SupportMessage, SupportTicket,
                              make_engine)

pytestmark = pytest.mark.anyio

NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
BODY = 'Секретное тело ответа клиенту'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def delivery_env(tmp_path, monkeypatch):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    engine = make_engine(f"sqlite:///{tmp_path / 'delivery.db'}")
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


def seed(engine, *, message_id=None, destination='guest@example.com', channel='email',
         body=BODY, next_attempt=None, attempts=0, status='pending'):
    """Create one ticket, one journal reply and one queued delivery."""
    with Session(engine) as db:
        ticket = SupportTicket(
            source='guest', status='open', reply_email=destination,
            created_at=NOW, updated_at=NOW)
        db.add(ticket)
        db.flush()
        message = SupportMessage(ticket_id=ticket.id, author='operator', body=body,
                                 created_at=NOW, reply_key=message_id or 'seed-key-0001')
        db.add(message)
        db.flush()
        row = SupportDelivery(message_id=message.id, channel=channel, status=status,
                              destination=destination, body_secret=encrypt_body(body),
                              attempts=attempts, next_attempt_at=next_attempt or NOW)
        db.add(row)
        db.commit()
        return row.id, message.id


def rows(engine):
    with Session(engine) as db:
        return db.scalars(select(SupportDelivery)).all()


def fake_config(monkeypatch):
    config = object()
    monkeypatch.setattr(support_delivery, 'load_config', lambda: config)
    return config


def test_missing_smtp_preserves_pending_rows_without_touching_them(delivery_env, monkeypatch):
    engine = delivery_env
    row_id, message_id = seed(engine)
    before = rows(engine)[0]
    original_secret = before.body_secret.ciphertext
    original_attempts, original_due = before.attempts, before.next_attempt_at

    def disabled():
        raise ValueError('SMTP host required')

    monkeypatch.setattr(support_delivery, 'load_config', disabled)
    calls = []
    support_delivery.process_support_deliveries(
        engine, now=NOW, sender=lambda *args: calls.append(args))
    assert not calls
    after = rows(engine)[0]
    assert after.status == 'pending'
    assert after.attempts == original_attempts
    assert after.next_attempt_at == original_due
    assert after.body_secret.ciphertext == original_secret
    assert after.claim_token is None


def test_smtp_ack_clears_secret_but_keeps_journal(delivery_env, monkeypatch, caplog):
    engine = delivery_env
    row_id, message_id = seed(engine)
    config = fake_config(monkeypatch)
    calls = []

    def sender(cfg, recipient, body, subject):
        calls.append((cfg, recipient, body, subject))
        return {'message_id': 1}

    support_delivery.process_support_deliveries(engine, now=NOW, sender=sender)
    assert calls == [(config, 'guest@example.com', BODY, support_delivery.SUPPORT_SUBJECT)]
    row = rows(engine)[0]
    assert row.status == 'delivered'
    assert row.attempts == 1
    assert row.ack_at == NOW
    assert row.body_secret is None
    assert row.claim_token is None and row.lease_until is None
    assert 'guest@example.com' not in caplog.text
    assert BODY not in caplog.text
    with Session(engine) as db:
        assert db.get(SupportMessage, message_id).body == BODY


def test_timeout_retries_with_backoff_then_stops(delivery_env, monkeypatch, caplog):
    engine = delivery_env
    seed(engine)
    fake_config(monkeypatch)

    def timeout(cfg, recipient, body, subject):
        raise TimeoutError(f'{recipient}:{body}')

    for index in range(support_delivery.MAX_ATTEMPTS):
        moment = NOW + timedelta(hours=index)
        support_delivery.process_support_deliveries(engine, now=moment, sender=timeout)
        row = rows(engine)[0]
        assert row.attempts == index + 1
        assert row.status == ('failed' if index + 1 == support_delivery.MAX_ATTEMPTS
                              else 'pending')
    assert 'guest@example.com' not in caplog.text
    assert BODY not in caplog.text
    row = rows(engine)[0]
    assert row.body_secret is None
    failed_attempts, failed_due = row.attempts, row.next_attempt_at
    support_delivery.process_support_deliveries(
        engine, now=NOW + timedelta(days=2), sender=lambda *a: pytest.fail('no more retries'))
    row = rows(engine)[0]
    assert row.status == 'failed'
    assert row.attempts == failed_attempts and row.next_attempt_at == failed_due


def test_lost_ack_and_expired_lease_are_recovered(delivery_env, monkeypatch):
    """A worker crash before ACK leaves the row reclaimable, never a false ACK."""
    engine = delivery_env
    row_id, message_id = seed(engine)
    fake_config(monkeypatch)

    def crash(cfg, recipient, body, subject):
        # Simulate a crash after network I/O but before the ACK transaction:
        # the lease expires while the claim token is still stored.
        with Session(engine) as db:
            mail.begin_write(db)
            row = db.get(SupportDelivery, row_id)
            row.lease_until = NOW - timedelta(seconds=1)
            db.commit()

    support_delivery.process_support_deliveries(engine, now=NOW, sender=crash)
    row = rows(engine)[0]
    assert row.status == 'pending'
    assert row.claim_token is None  # stale claim cleared, row reclaimable
    assert row.ack_at is None
    assert row.attempts == 1

    calls = []
    support_delivery.process_support_deliveries(
        engine, now=NOW + timedelta(hours=1),
        sender=lambda cfg, recipient, body, subject: calls.append((recipient, body)))
    assert calls == [('guest@example.com', BODY)]
    row = rows(engine)[0]
    assert row.status == 'delivered' and row.attempts == 2


def test_stale_claim_from_another_worker_cannot_ack(delivery_env, monkeypatch):
    engine = delivery_env
    row_id, _ = seed(engine)
    fake_config(monkeypatch)
    with Session(engine) as db:
        mail.begin_write(db)
        row = db.get(SupportDelivery, row_id)
        row.claim_token = 'other-worker-claim'
        row.lease_until = NOW + timedelta(minutes=2)
        row.attempts += 1
        db.commit()
    support_delivery.process_support_deliveries(
        engine, now=NOW,
        sender=lambda *a: pytest.fail('claimed by another worker, must not send'))
    assert rows(engine)[0].status == 'pending'


def test_concurrent_workers_claim_one_row_once(delivery_env, monkeypatch):
    engine = delivery_env
    seed(engine)
    fake_config(monkeypatch)
    sending = threading.Event()
    calls = []

    def slow_send(cfg, recipient, body, subject):
        calls.append((recipient, body))
        sending.set()
        threading.Event().wait(0.1)  # keep the lease held while worker 2 starts

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(support_delivery.process_support_deliveries,
                            engine, now=NOW, sender=slow_send)
        assert sending.wait(5), 'first worker never claimed the row'
        second = pool.submit(support_delivery.process_support_deliveries,
                             engine, now=NOW, sender=lambda *a: pytest.fail('duplicate send'))
        first.result(timeout=10)
        second.result(timeout=10)
    assert calls == [('guest@example.com', BODY)]
    assert rows(engine)[0].attempts == 1


async def test_worker_main_runs_support_delivery_off_event_loop(monkeypatch):
    observed, delays = [], []

    def device(engine):
        pass

    def email(engine):
        pass

    def support(engine):
        observed.append(threading.get_ident())

    async def sleep(seconds):
        delays.append(seconds)
        if len(delays) == 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(worker_main, 'process_pending', device)
    monkeypatch.setattr(worker_main, 'process_email_outbox', email)
    monkeypatch.setattr(worker_main, 'process_support_deliveries', support)
    with pytest.raises(asyncio.CancelledError):
        await worker_main.serve(object(), interval=45, sleep=sleep)
    main_thread = threading.get_ident()
    assert observed and all(worker != main_thread for worker in observed)
    assert delays == [45, 45]
