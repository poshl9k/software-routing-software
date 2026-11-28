"""S4b2: bot-owned Telegram delivery of queued operator replies, fully offline.

The Bot API is a synthetic httpx transport; nothing contacts Telegram or SMTP.
The tests exercise the shared outbox contract (short claim, I/O outside the DB
lock, lease-checked ACK, bounded backoff) and the bot-identity restriction.
"""
import asyncio
import json
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.orm import Session
from vs_router.secrets import encrypt_secret

from vs_master import support_delivery
from vs_master.mail import encrypt_body
from vs_master.models import (Base, Setting, SupportBotReceipt, SupportDelivery,
                              SupportMessage, SupportTicket, make_engine)
from vs_master.telegram_bot import Bot

pytestmark = pytest.mark.anyio

NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
TOKEN = '12345:bot-secret'
BOT_ID = '12345'
CHAT_ID = 55
BODY = 'Секретный текст ответа оператора'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    db = make_engine(f"sqlite:///{tmp_path / 'support-telegram.db'}")
    Base.metadata.create_all(db)
    yield db
    db.dispose()


def seed(engine, *, bot_id=BOT_ID, chat_id=str(CHAT_ID), destination=None,
         status='pending', attempts=0, next_attempt=None):
    """One telegram ticket, operator journal reply, bot receipt and queued row."""
    with Session(engine) as db:
        ticket = SupportTicket(source='telegram', status='open', reply_chat_id=chat_id,
                               created_at=NOW, updated_at=NOW)
        db.add(ticket)
        db.flush()
        message = SupportMessage(ticket_id=ticket.id, author='operator', body=BODY,
                                 created_at=NOW, reply_key=f'seed-reply-{ticket.id}')
        db.add(message)
        db.flush()
        db.add(SupportBotReceipt(bot_id=bot_id, update_id=100 + ticket.id,
                                 ticket_id=ticket.id, received_at=NOW))
        row = SupportDelivery(message_id=message.id, channel='telegram', status=status,
                              destination=destination if destination is not None else chat_id,
                              body_secret=encrypt_body(BODY), attempts=attempts,
                              next_attempt_at=next_attempt or NOW)
        db.add(row)
        db.commit()
        return ticket.id, message.id, row.id


def delivery(engine, row_id):
    with Session(engine) as db:
        return db.get(SupportDelivery, row_id)


def transport(calls, *, ack=None, on_send=None, failure=None):
    """Synthetic Bot API: only sendMessage/getUpdates are used by this slice."""
    def handler(request):
        method = request.url.path.rsplit('/', 1)[-1]
        calls.append((method, json.loads(request.content)))
        if method == 'getUpdates':
            return httpx.Response(200, json={'ok': True, 'result': []})
        if on_send is not None:
            on_send()
        if failure is not None:
            raise failure
        result = ack if ack is not None else {
            'message_id': 777, 'chat': {'id': CHAT_ID, 'type': 'private'}}
        if isinstance(result, dict) and result.get('ok') is False:
            return httpx.Response(200, json=result)
        return httpx.Response(200, json={'ok': True, 'result': result})

    return httpx.MockTransport(handler)


def sends(calls):
    return [payload for method, payload in calls if method == 'sendMessage']


async def test_telegram_reply_is_sent_plain_text_and_acknowledged(engine, caplog):
    ticket_id, message_id, row_id = seed(engine)
    calls = []
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        await bot.deliver_support_replies(TOKEN)

    assert sends(calls) == [{'chat_id': CHAT_ID, 'text': BODY}]
    assert 'parse_mode' not in sends(calls)[0]
    row = delivery(engine, row_id)
    assert row.status == 'delivered'
    assert row.attempts == 1
    assert row.ack_at == NOW
    assert row.body_secret is None
    assert row.claim_token is None and row.lease_until is None
    with Session(engine) as db:
        assert db.get(SupportMessage, message_id).body == BODY  # journal survives ACK
    assert BODY not in caplog.text and TOKEN not in caplog.text and BOT_ID not in caplog.text


async def test_only_the_bot_with_an_original_receipt_delivers_the_ticket(engine):
    _, _, row_id = seed(engine, bot_id='99999')
    calls = []
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        await Bot(engine, client, clock=lambda: NOW).deliver_support_replies(TOKEN)
    assert not sends(calls)
    row = delivery(engine, row_id)
    assert row.status == 'pending' and row.attempts == 0
    assert row.body_secret is not None and row.claim_token is None


async def test_followup_receipt_alone_cannot_authorize_delivery(engine):
    """Only the original receipt grants delivery, even for the same bot."""
    _, _, row_id = seed(engine)
    with Session(engine) as db:
        receipt = db.scalar(select(SupportBotReceipt).where(
            SupportBotReceipt.bot_id == BOT_ID))
        receipt.origin = False
        db.commit()
    calls = []
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        await Bot(engine, client, clock=lambda: NOW).deliver_support_replies(TOKEN)
    assert not sends(calls)
    assert delivery(engine, row_id).status == 'pending'


async def test_other_bot_receipt_does_not_make_a_ticket_deliverable(engine):
    """A later receipt from a different bot must not authorize delivery."""
    ticket_id = seed(engine)[0]
    with Session(engine) as db:
        db.add(SupportBotReceipt(bot_id='99999', update_id=900,
                                 ticket_id=ticket_id, received_at=NOW, origin=False))
        db.commit()
    calls = []
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        await Bot(engine, client, clock=lambda: NOW).deliver_support_replies('99999:other')
    assert not sends(calls)


@pytest.mark.parametrize('ack', [
    {'message_id': 0, 'chat': {'id': CHAT_ID, 'type': 'private'}},
    {'message_id': 777, 'chat': {'id': -CHAT_ID, 'type': 'private'}},
    {'message_id': 777, 'chat': {'id': CHAT_ID, 'type': 'group'}},
    {'message_id': 777, 'chat': {'id': CHAT_ID + 1, 'type': 'private'}},
    {'message_id': 777},
    {'ok': False, 'description': 'bad request'},
])
async def test_invalid_ack_never_acks_and_later_valid_ack_resends(engine, ack):
    _, _, row_id = seed(engine)
    calls = []
    async with httpx.AsyncClient(transport=transport(calls, ack=ack)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        await bot.deliver_support_replies(TOKEN)
    row = delivery(engine, row_id)
    assert len(sends(calls)) == 1
    assert row.status == 'pending'
    assert row.ack_at is None
    assert row.attempts == 1
    assert row.claim_token is None and row.lease_until is None
    assert row.next_attempt_at > NOW
    calls.clear()
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        await Bot(engine, client, clock=lambda: NOW + timedelta(hours=1)).deliver_support_replies(TOKEN)
    assert len(sends(calls)) == 1
    assert delivery(engine, row_id).status == 'delivered'


async def test_non_private_or_nonpositive_destination_is_never_sent(engine):
    for destination in ('-77', '0', 'abc', '12345678901234567'):
        # Keep the ticket's reply-chat snapshot equal to the destination so the
        # row is claimable; otherwise it is never a candidate at all.
        _, _, row_id = seed(engine, chat_id=destination, destination=destination)
        calls = []
        async with httpx.AsyncClient(transport=transport(calls)) as client:
            await Bot(engine, client, clock=lambda: NOW).deliver_support_replies(TOKEN)
        assert not sends(calls), destination
        row = delivery(engine, row_id)
        # A malformed destination is permanently undeliverable: fail it durably
        # instead of leaving a pending row to rescan on every bot loop.
        assert row.status == 'failed' and row.attempts == 0, destination
        assert row.body_secret is None and row.claim_token is None, destination
        assert row.lease_until is None and row.ack_at is None, destination


async def test_expired_lease_after_send_cannot_ack_and_row_is_reclaimed(engine):
    """A crash before ACK leaves the row resendable (at-least-once), not delivered."""
    _, _, row_id = seed(engine)
    calls = []

    def expire_lease():
        with Session(engine) as db:
            row = db.get(SupportDelivery, row_id)
            row.lease_until = NOW - timedelta(seconds=1)
            db.commit()

    async with httpx.AsyncClient(transport=transport(calls, on_send=expire_lease)) as client:
        await Bot(engine, client, clock=lambda: NOW).deliver_support_replies(TOKEN)
    row = delivery(engine, row_id)
    assert row.status == 'pending' and row.ack_at is None
    assert row.claim_token is None and row.lease_until is None
    calls.clear()
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        await Bot(engine, client, clock=lambda: NOW + timedelta(hours=1)).deliver_support_replies(TOKEN)
    assert len(sends(calls)) == 1
    assert delivery(engine, row_id).status == 'delivered'
    assert delivery(engine, row_id).attempts == 2


async def test_failed_send_retries_with_backoff_then_stops(engine, caplog):
    _, _, row_id = seed(engine)
    # The exception text carries every secret the log must not echo.
    failure = httpx.ConnectError(f'{TOKEN} {BODY} chat={CHAT_ID}')
    calls = []
    async with httpx.AsyncClient(transport=transport(calls, failure=failure)) as client:
        for index in range(support_delivery.MAX_ATTEMPTS):
            await Bot(engine, client,
                      clock=lambda: NOW + timedelta(hours=index)).deliver_support_replies(TOKEN)
            row = delivery(engine, row_id)
            assert row.attempts == index + 1
            assert row.status == ('failed' if index + 1 == support_delivery.MAX_ATTEMPTS
                                  else 'pending')
    assert len(sends(calls)) == support_delivery.MAX_ATTEMPTS
    row = delivery(engine, row_id)
    assert row.body_secret is None and row.ack_at is None
    failed_due = row.next_attempt_at
    async with httpx.AsyncClient(transport=transport(calls, failure=failure)) as client:
        await Bot(engine, client, clock=lambda: NOW + timedelta(days=2)).deliver_support_replies(TOKEN)
    assert delivery(engine, row_id).status == 'failed'
    assert delivery(engine, row_id).next_attempt_at == failed_due
    assert TOKEN not in caplog.text and BODY not in caplog.text
    assert f'chat={CHAT_ID}' not in caplog.text


async def test_concurrent_polls_claim_one_row_once(engine):
    _, _, row_id = seed(engine)
    calls = []
    transport_fn = transport(calls)
    async with httpx.AsyncClient(transport=transport_fn) as client:
        first = Bot(engine, client, clock=lambda: NOW)
        second = Bot(engine, client, clock=lambda: NOW)
        await asyncio.gather(first.deliver_support_replies(TOKEN),
                             second.deliver_support_replies(TOKEN))
    assert len(sends(calls)) == 1
    assert delivery(engine, row_id).attempts == 1


async def test_bot_run_drives_support_delivery_each_pass(engine, monkeypatch):
    """The sender is wired into the polling loop, not just a standalone helper."""
    with Session(engine) as db:
        db.add(Setting(key='master_public_url', value='https://admin.vell-serv.xyz'))
        db.commit()
    observed = []

    async def remember(token):
        observed.append(token)

    calls = []
    async with httpx.AsyncClient(transport=transport(calls)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        monkeypatch.setattr(bot, 'deliver_support_replies', remember)

        async def sleep(seconds):
            raise asyncio.CancelledError

        with pytest.raises(asyncio.CancelledError):
            await bot.run(TOKEN, sleep=sleep)
    assert observed == [TOKEN]
