"""Independent HY4 adversarial checks for S4b2 support delivery.

Everything is offline: synthetic Bot API transport, disposable SQLite. These
tests target liveness and identity boundaries that the happy-path suite does
not exercise: a queue head of undeliverable rows, a truncated bot identity,
an upgrade from a database that predates S4b1, a write from inside the HTTP
send, and a replay against a closed conversation.
"""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from cryptography.fernet import Fernet
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_router.api.errors import APIError
from vs_master import support, support_delivery
from vs_master.mail import begin_write, encrypt_body
from vs_master.models import (Base, Setting, SupportBotReceipt, SupportDelivery,
                              SupportMessage, SupportTicket, make_engine)
from vs_master.telegram_bot import Bot

pytestmark = pytest.mark.anyio

NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
TOKEN = '12345:bot-secret'
BOT_ID = '12345'
CHAT_ID = 55
BODY = 'Секретный текст ответа оператора'
PREVIOUS_S4B1 = '0024_master_support_journal'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    db = make_engine(f"sqlite:///{tmp_path / 'adversarial.db'}")
    Base.metadata.create_all(db)
    yield db
    db.dispose()


def seed_owned(db, *, chat_id, update_id, body=BODY):
    ticket = SupportTicket(source='telegram', status='open', reply_chat_id=str(chat_id),
                           created_at=NOW, updated_at=NOW)
    db.add(ticket)
    db.flush()
    message = SupportMessage(ticket_id=ticket.id, author='operator', body=body,
                             created_at=NOW, reply_key=f'adv-reply-{ticket.id}')
    db.add(message)
    db.flush()
    db.add(SupportBotReceipt(bot_id=BOT_ID, update_id=update_id, ticket_id=ticket.id,
                             received_at=NOW, origin=True))
    row = SupportDelivery(message_id=message.id, channel='telegram', status='pending',
                          destination=str(chat_id), body_secret=encrypt_body(body),
                          attempts=0, next_attempt_at=NOW)
    db.add(row)
    db.flush()
    return ticket.id, row.id


def _transport(calls, on_send=None):
    def handler(request):
        method = request.url.path.rsplit('/', 1)[-1]
        calls.append((method, json.loads(request.content)))
        if method == 'getUpdates':
            return httpx.Response(200, json={'ok': True, 'result': []})
        if on_send is not None:
            on_send()
        return httpx.Response(200, json={'ok': True, 'result': {
            'message_id': 777, 'chat': {'id': CHAT_ID, 'type': 'private'}}})

    return httpx.MockTransport(handler)


def sends(calls):
    return [payload for method, payload in calls if method == 'sendMessage']


async def test_malformed_due_rows_cannot_starve_a_later_valid_reply(engine):
    """An undeliverable queue head must not block a valid, due reply forever."""
    with Session(engine) as db:
        # Twenty-five due rows ahead of one valid row: more than five bounded
        # claim batches, so a single lookahead batch would still starve.
        for index in range(25):
            seed_owned(db, chat_id=-70 - index, update_id=1000 + index)
        _, valid_row = seed_owned(db, chat_id=CHAT_ID, update_id=2000)
        db.commit()

    calls = []
    async with httpx.AsyncClient(transport=_transport(calls)) as client:
        await Bot(engine, client, clock=lambda: NOW).deliver_support_replies(TOKEN)

    assert sends(calls) == [{'chat_id': CHAT_ID, 'text': BODY}]
    with Session(engine) as db:
        assert db.get(SupportDelivery, valid_row).status == 'delivered'
        # Malformed rows are failed durably (visible to an operator), never
        # sent, and no longer consume the bounded claim slot on later passes.
        for row_id in range(1, 26):
            bad = db.get(SupportDelivery, row_id)
            assert bad.status == 'failed' and bad.attempts == 0
            assert bad.body_secret is None and bad.ack_at is None
            assert bad.claim_token is None and bad.lease_until is None
            assert db.get(SupportMessage, bad.message_id).body == BODY


async def test_over_one_hundred_malformed_rows_cannot_starve_the_valid_tail(engine, caplog):
    """101+ bad destinations must make durable progress, not rescan forever.

    Bounded lookahead (MAX_CLAIM_BATCHES * limit = 100) alone starts at the
    same queue head on every bot loop and never reaches row 101. Claim-time
    quarantine takes malformed rows out of the pending queue under the writer
    lock, so a later pass delivers the valid tail and bad rows are never
    retried or logged with their encrypted body.
    """
    malformed_count = support_delivery.MAX_CLAIM_BATCHES * 5 + 1  # 101 > lookahead
    with Session(engine) as db:
        malformed_ids, secrets = [], []
        for index in range(malformed_count):
            _, row_id = seed_owned(db, chat_id=-70 - index, update_id=1000 + index)
            malformed_ids.append(row_id)
            secrets.append(db.get(SupportDelivery, row_id).body_secret.ciphertext)
        _, valid_row = seed_owned(db, chat_id=CHAT_ID, update_id=2000)
        # A second bot owns one malformed and one valid row: neither may be
        # quarantined, claimed or sent by this bot.
        _, other_malformed = seed_owned(db, chat_id=-500, update_id=3000)
        _, other_valid = seed_owned(db, chat_id=CHAT_ID, update_id=3001)
        for row_id in (other_malformed, other_valid):
            message = db.get(SupportMessage, db.get(SupportDelivery, row_id).message_id)
            receipt = db.scalar(select(SupportBotReceipt).where(
                SupportBotReceipt.ticket_id == message.ticket_id))
            receipt.bot_id = '99999'
        db.commit()

    calls = []
    async with httpx.AsyncClient(transport=_transport(calls)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        await bot.deliver_support_replies(TOKEN)
        # The first pass can only scan the first 100 rows: no send yet, but the
        # quarantined rows must already be durable for the next pass to advance.
        assert sends(calls) == []
        await bot.deliver_support_replies(TOKEN)
        assert sends(calls) == [{'chat_id': CHAT_ID, 'text': BODY}]
        for _ in range(3):
            await bot.deliver_support_replies(TOKEN)

    assert sends(calls) == [{'chat_id': CHAT_ID, 'text': BODY}]
    with Session(engine) as db:
        for row_id in malformed_ids:
            row = db.get(SupportDelivery, row_id)
            assert row.status == 'failed', row_id
            assert row.body_secret is None and row.attempts == 0, row_id
            assert row.claim_token is None and row.lease_until is None, row_id
            assert row.ack_at is None, row_id
            assert db.get(SupportMessage, row.message_id).body == BODY, row_id
        assert db.get(SupportDelivery, valid_row).status == 'delivered'
        for row_id in (other_malformed, other_valid):
            row = db.get(SupportDelivery, row_id)
            assert row.status == 'pending' and row.body_secret is not None, row_id
            assert row.attempts == 0 and row.claim_token is None, row_id
    assert BODY not in caplog.text and TOKEN not in caplog.text
    assert all(ciphertext not in caplog.text for ciphertext in secrets)


async def test_truncated_bot_identity_cannot_disclose_another_bots_ticket(engine):
    """Two tokens sharing a 64-byte prefix must not share a receipt namespace."""
    prefix = '1234567890' * 7  # 70 chars: both ids truncate to the same key
    long_a, long_b = prefix + 'A', prefix + 'B'
    assert long_a[:64] == long_b[:64]

    def safe_intake(bot_id, chat_id):
        try:
            return support.record_bot_message(engine, bot_id, 1, chat_id, ' privately ', NOW)[0]
        except APIError:
            return None

    ticket_a, ticket_b = safe_intake(long_a, 55), safe_intake(long_b, 66)
    assert ticket_a is None or ticket_b is None or ticket_a != ticket_b

    if ticket_a is not None:
        def safe_followup(bot_id):
            try:
                return support.record_bot_followup(
                    engine, bot_id, 2, ticket_a, 66, 'Чужое продолжение', NOW)[0]
            except APIError:
                return None

        assert safe_followup(long_b) != ticket_a
    assert support_delivery.claim_delivery(
        engine, channel='telegram', bot_id=long_b, now=NOW) is None


async def test_awaiting_http_send_does_not_hold_the_sqlite_write_lock(engine):
    """A concurrent writer must be able to commit while the bot is sending."""
    ticket_id, row_id = seed_owned_in_db(engine)
    failures = []

    def concurrent_write():
        try:
            with Session(engine) as db:
                begin_write(db)
                db.add(Setting(key='hy4-lock-probe', value='ok'))
                db.commit()
        except Exception as exc:
            failures.append(type(exc).__name__)

    calls = []
    async with httpx.AsyncClient(transport=_transport(calls, on_send=concurrent_write)) as client:
        await Bot(engine, client, clock=lambda: NOW).deliver_support_replies(TOKEN)
    assert failures == [], failures
    assert len(sends(calls)) == 1 and ticket_id and row_id


def seed_owned_in_db(engine):
    with Session(engine) as db:
        result = seed_owned(db, chat_id=CHAT_ID, update_id=3000)
        db.commit()
        return result


async def test_replay_to_a_closed_ticket_cannot_change_its_status(engine):
    """A replayed followup receipt is a no-op even after the ticket is closed."""
    with Session(engine) as db:
        ticket_id = seed_owned(db, chat_id=CHAT_ID, update_id=4000)[0]
        db.commit()
    update = {'update_id': 4001, 'message': {
        'chat': {'id': CHAT_ID, 'type': 'private'},
        'from': {'id': CHAT_ID},
        'text': f'/support #{ticket_id} Вторая часть'}}

    async def poll_once(updates):
        rounds = [list(updates)]
        calls = []

        def handler(request):
            method = request.url.path.rsplit('/', 1)[-1]
            if method == 'getUpdates':
                return httpx.Response(200, json={'ok': True, 'result': rounds.pop(0)})
            return httpx.Response(200, json={'ok': True, 'result': {
                'message_id': 1, 'chat': {'id': CHAT_ID, 'type': 'private'}}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            bot = Bot(engine, client, clock=lambda: NOW)
            await bot.poll(TOKEN)
        return bot

    await poll_once([update])  # first append while the ticket is open
    with Session(engine) as db:
        db.get(SupportTicket, ticket_id).status = 'closed'
        db.commit()
    await poll_once([update])  # replay after restart and close
    with Session(engine) as db:
        assert db.get(SupportTicket, ticket_id).status == 'closed'
        from sqlalchemy import select
        bodies = [row.body for row in db.scalars(
            select(SupportMessage).where(SupportMessage.ticket_id == ticket_id).order_by(
                SupportMessage.id))]
        assert bodies == [BODY, 'Вторая часть']


def test_upgrade_from_0024_preserves_existing_bot_receipts(tmp_path, monkeypatch):
    """The S4b2 marker must layer onto a live 0024 receipt table, not replace it."""
    url = f"sqlite:///{tmp_path / 'from-0024.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    command.upgrade(config, PREVIOUS_S4B1)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_support_tickets (source, status, reply_chat_id, "
                "created_at, updated_at) VALUES "
                "('telegram', 'open', '55', '2026-11-26 12:00:00', '2026-11-26 12:00:00')"))
            connection.execute(text(
                "INSERT INTO master_support_messages (ticket_id, author, body, created_at) "
                "VALUES (1, 'user', 'до S4b1', '2026-11-26 12:00:00')"))
            connection.execute(text(
                "INSERT INTO master_support_bot_updates "
                "(bot_id, update_id, ticket_id, received_at) "
                "VALUES ('12345', 17, 1, '2026-11-26 12:00:00')"))
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            head = ScriptDirectory.from_config(config).get_current_head()
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == head
            assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
            assert connection.scalar(text(
                'SELECT origin FROM master_support_bot_updates')) == 1
            assert connection.scalar(text('SELECT body FROM master_support_messages')) == 'до S4b1'
        command.downgrade(config, PREVIOUS_S4B1)
        with engine.connect() as connection:
            assert connection.scalar(text(
                'SELECT count(*) FROM master_support_bot_updates')) == 1
            assert connection.scalar(text('SELECT update_id FROM master_support_bot_updates')) == 17
    finally:
        engine.dispose()


async def test_lease_is_not_reused_after_successful_ack(engine):
    """A duplicate claim from a stale token must never ACK a second send."""
    _, row_id = seed_owned_in_db(engine)
    calls = []
    async with httpx.AsyncClient(transport=_transport(calls)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        await bot.deliver_support_replies(TOKEN)
    with Session(engine) as db:
        row = db.get(SupportDelivery, row_id)
        assert row.status == 'delivered' and row.claim_token is None
        assert support_delivery.finish_delivery(
            engine, row_id, 'stale-token', now=NOW, delivered=True) is False
        assert db.get(SupportDelivery, row_id).ack_at == NOW
    assert len(sends(calls)) == 1
