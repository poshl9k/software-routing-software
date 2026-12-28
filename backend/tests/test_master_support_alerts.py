"""Operator signals, isolated from subscriber replies and notification settings."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master import models, support, support_alerts
from vs_master.app import create_master_app
from vs_master.mail import begin_write
from vs_master.models import Account, Base, Setting, SupportMessage, SupportTicket, make_engine
from vs_master.support_delivery import LEASE, MAX_ATTEMPTS
from vs_master.telegram_bot import Bot

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
BOT = '12345:offline'
OPERATOR = '12345:7788'
ROLE_MAP = {'admin.example.org': 'admin', 'my.example.org': 'portal', 'example.org': 'public'}


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(ROLE_MAP))
    monkeypatch.setenv('VS_MASTER_SUPPORT_OPERATOR', OPERATOR)
    engine = make_engine(f"sqlite:///{tmp_path / 'alerts.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db, db.begin():
        db.add(Setting(key='master_public_url', value='https://my.example.org'))
        db.add(Account(id=1, display_name='Operator', status='active', telegram_chat_id='7788',
                       telegram_linked_chat_id='7788', telegram_linked_at=NOW, password_hash='x'))
    yield engine
    engine.dispose()


def guest(engine):
    with Session(engine) as db, db.begin():
        ticket = support.add_ticket(db, 'guest', 'private message', NOW,
                                    reply_email='private@example.org')
        ticket.summary = 'private@example.org https://example.org/private'
        return ticket.id


async def run_once(engine, sends, *, now=NOW, token=BOT, response=None):
    polls = []

    def transport(request):
        if request.url.path.endswith('/getUpdates'):
            polls.append(True)
            return httpx.Response(200, json={'ok': True, 'result': []})
        assert request.url.path.endswith('/sendMessage')
        payload = json.loads(request.content)
        sends.append(payload)
        # A writer can acquire the file lock during the HTTP call.
        with Session(engine) as db:
            begin_write(db)
        if isinstance(response, Exception):
            raise response
        ack = {'message_id': 3, 'chat': {'id': 7788, 'type': 'private'}}
        return httpx.Response(200, json={'ok': True, 'result': ack if response is None else response})

    async def stop(_):
        raise asyncio.CancelledError

    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        bot = Bot(engine, client, clock=lambda: now)
        with pytest.raises(asyncio.CancelledError):
            await bot.run(token, sleep=stop)
        assert polls == [True]


@pytest.mark.anyio
async def test_new_guest_ticket_signals_only_operator_once_after_commit(engine):
    number = guest(engine)
    sends = []
    await run_once(engine, sends)
    await run_once(engine, sends, now=NOW + timedelta(hours=1))
    assert sends == [{'chat_id': 7788, 'text': f'Новое обращение №{number} · Сайт',
                      'reply_markup': {'inline_keyboard': [[{'text': 'Открыть обращение',
                          'url': f'https://admin.example.org/?ticket={number}'}]]}}]
    with Session(engine) as db:
        event = db.get(models.SupportAlert, number)
        assert (event.status, event.attempts, event.ack_at) == ('delivered', 1, NOW)
        assert db.scalar(select(SupportMessage.body)) == 'private message'
        assert db.scalar(select(models.SupportDelivery)) is None


def event(engine, number):
    with Session(engine) as db:
        return db.get(models.SupportAlert, number)


@pytest.mark.anyio
async def test_guest_form_to_operator_button_without_auth_bypass(engine):
    app = create_master_app(engine=engine, clock=lambda: NOW)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        for website in ('https://spam.example.org', ''):
            result = await client.post('https://example.org/api/support/guest',
                headers={'X-Forwarded-Host': 'other.example.org'},
                json={'email': 'guest@example.org', 'message': 'personal', 'website': website})
            assert result.status_code == 202 and result.json() == {'status': 'accepted'}
        sends = []
        await run_once(engine, sends)
        assert len(sends) == 1
        button = sends[0]['reply_markup']['inline_keyboard'][0][0]
        assert button['url'] == 'https://admin.example.org/?ticket=1'
        detail = await client.get('https://admin.example.org/api/master-admin/support/tickets/1')
        assert detail.status_code == 401 and 'personal' not in detail.text


@pytest.mark.anyio
async def test_bot_replay_followup_and_portal_topic(engine):
    args = (engine, '12345', 73, 555, 'private message', NOW)
    number, created = support.record_bot_message(*args)
    assert created and support.record_bot_message(*args) == (number, False)
    support.record_bot_followup(engine, '12345', 74, number, 555, 'second', NOW)
    with Session(engine) as db, db.begin():
        other = support.add_ticket(db, 'portal', 'hidden', NOW, account_id=1)
        other.summary = 'Оплата'
        other_id = other.id
    sends = []
    await run_once(engine, sends)
    assert [(p['chat_id'], p['text']) for p in sends] == [
        (7788, f'Новое обращение №{number} · Telegram'),
        (7788, f'Новое обращение №{other_id} · Оплата')]


def test_rollback_does_not_leave_signal(engine):
    with Session(engine) as db:
        support.add_ticket(db, 'guest', 'not committed', NOW, reply_email='a@example.org')
        db.flush()
        assert db.scalar(select(models.SupportAlert)) is not None
        db.rollback()
        for model in (SupportTicket, SupportMessage, models.SupportAlert):
            assert db.scalar(select(model)) is None


@pytest.mark.parametrize('address', ['', '12345:-7788', '12345:07788', '12345:other',
                                     '12345:1234', '0:7788', '12345:7788:9'])
def test_off_or_invalid_operator_keeps_the_journal_only(engine, monkeypatch, address):
    monkeypatch.setenv('VS_MASTER_SUPPORT_OPERATOR', address)
    assert event(engine, guest(engine)) is None
    with Session(engine) as db:
        assert db.scalar(select(SupportMessage.body)) == 'private message'


@pytest.mark.parametrize('roles', [{}, {'a.example.org': 'portal'}, {'a.example.org': 'admin',
    'b.example.org': 'admin'}, {'bad.example.org/path': 'admin'}, {'a@bad.example.org': 'admin'},
    {'a.example.org': []}, {'admin.example.org?next=x': 'admin'}])
def test_no_fallback_to_untrusted_or_ambiguous_origin(engine, monkeypatch, roles):
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(roles))
    assert event(engine, guest(engine)) is None


@pytest.mark.anyio
@pytest.mark.parametrize('change', ['disabled', 'relinked', 'closed', 'host', 'new_operator'])
async def test_route_or_ticket_change_does_not_redirect_pending_signal(engine, monkeypatch, change):
    number = guest(engine)
    with Session(engine) as db, db.begin():
        if change == 'closed':
            db.get(SupportTicket, number).status = 'closed'
        elif change == 'disabled':
            db.get(Account, 1).status = 'disabled'
        elif change == 'relinked':
            db.get(Account, 1).telegram_linked_at = NOW + timedelta(seconds=1)
        elif change == 'new_operator':
            db.add(Account(display_name='Other', status='active', telegram_chat_id='7777',
                           telegram_linked_chat_id='7777', telegram_linked_at=NOW, password_hash='x'))
            monkeypatch.setenv('VS_MASTER_SUPPORT_OPERATOR', '12345:7777')
        else:
            monkeypatch.setenv('VS_MASTER_HOST_ROLES', '{"other.example.org":"admin"}')
    sends = []
    await run_once(engine, sends)
    assert sends == []
    assert event(engine, number).status == 'suppressed'


@pytest.mark.anyio
async def test_another_bot_cannot_consume_or_ack(engine):
    number = guest(engine)
    sends = []
    await run_once(engine, sends, token='1234:offline')
    assert not sends and event(engine, number).attempts == 0
    await run_once(engine, sends)
    assert len(sends) == 1


@pytest.mark.anyio
@pytest.mark.parametrize('failure', [httpx.ReadTimeout('sensitive-detail'),
    {'message_id': 3, 'chat': {'id': 555, 'type': 'private'}},
    {'message_id': 3, 'chat': {'id': 7788, 'type': 'group'}},
    {'message_id': True, 'chat': {'id': 7788, 'type': 'private'}}, {}])
async def test_bad_ack_or_timeout_retries_after_backoff(engine, failure, caplog):
    number = guest(engine)
    sends = []
    await run_once(engine, sends, response=failure)
    row = event(engine, number)
    assert (row.status, row.attempts, row.ack_at, row.claim_token) == ('pending', 1, None, None)
    assert 'sensitive-detail' not in caplog.text and 'private message' not in caplog.text
    await run_once(engine, sends, now=NOW + timedelta(seconds=29))
    assert len(sends) == 1
    await run_once(engine, sends, now=NOW + timedelta(seconds=30))
    assert len(sends) == 2 and event(engine, number).status == 'delivered'


@pytest.mark.anyio
async def test_concurrent_senders_and_stale_ack(engine):
    number = guest(engine)

    def claim():
        return support_alerts.claim_alert(engine, '12345', lambda: NOW)

    def later():
        return NOW + LEASE

    claims = await asyncio.gather(asyncio.to_thread(claim), asyncio.to_thread(claim))
    assert claims.count(None) == 1
    _, old, _ = next(c for c in claims if c)
    assert not support_alerts.finish_alert(engine, number, old, later, True)
    renewed = support_alerts.claim_alert(engine, '12345', later)
    assert renewed is not None
    _, new, _ = renewed
    assert new != old and not support_alerts.finish_alert(engine, number, old, later, True)
    assert support_alerts.finish_alert(engine, number, new, later, True)


@pytest.mark.parametrize('crash', [False, True])
def test_terminal_failure_including_crash_on_final_attempt(engine, crash):
    number = guest(engine)
    for i in range(MAX_ATTEMPTS):
        def clock(hour=i):
            return NOW + timedelta(hours=hour)

        claim = support_alerts.claim_alert(engine, '12345', clock)
        assert claim is not None
        _, lease, _ = claim
        if not crash:
            assert support_alerts.finish_alert(engine, number, lease, clock, False)
    assert support_alerts.claim_alert(engine, '12345', lambda: NOW + timedelta(days=1)) is None
    row = event(engine, number)
    assert (row.status, row.attempts, row.claim_token) == ('failed', MAX_ATTEMPTS, None)


@pytest.mark.anyio
async def test_optional_queue_failure_does_not_stop_polling(engine, monkeypatch, caplog):
    def fail(*args):
        raise RuntimeError('sensitive-detail')
    monkeypatch.setattr(support_alerts, 'claim_alert', fail)
    await run_once(engine, [])
    assert 'Operator alert queue failed' in caplog.text and 'sensitive-detail' not in caplog.text
