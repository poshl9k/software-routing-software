"""S4a: unified support journal intake over the real gated master ASGI app.

Guest form, cabinet tickets and the private Telegram ``/support <text>`` route
all persist into one master-database journal. Delivery, replies and admin
notifications are deliberately absent in this slice: nothing here sends mail
or messages to subscribers.
"""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master import support
from vs_master.app import create_master_app
from vs_master.models import (Account, Audit, Base, SupportBotReceipt, SupportMessage,
                              SupportRateLimit, SupportTicket, make_engine)
from vs_master.telegram_bot import Bot

pytestmark = pytest.mark.anyio

HOSTS = {
    'vell-serv.xyz': 'public',
    'my.vell-serv.xyz': 'portal',
    'admin.vell-serv.xyz': 'admin',
}
PUBLIC = 'vell-serv.xyz'
PORTAL = 'my.vell-serv.xyz'
ADMIN = 'admin.vell-serv.xyz'
ADMIN_COOKIE = 'vs_master_session'
PORTAL_COOKIE = 'vs_master_portal_session'
ADMIN_PASSWORD = 'support-admin-password'
PORTAL_PASSWORD = 'support-subscriber-password'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
async def support_app(monkeypatch):
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine, clock=lambda: NOW)
    with Session(engine) as db:
        for identity, name in ((1, 'Alice'), (2, 'Bob')):
            db.add(Account(id=identity, display_name=name,
                           telegram_chat_id=str(100 + identity),
                           password_hash=app.state.portal_auth.hasher.hash(PORTAL_PASSWORD),
                           status='active', created_at=NOW))
        db.commit()
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://vell-serv.xyz') as client:
        yield client, app, engine
    engine.dispose()


def headers(host, *, token=None, portal_token=None, origin=None, extra=None):
    result = {'Host': host}
    cookies = []
    if token:
        cookies.append(f'{ADMIN_COOKIE}={token}')
    if portal_token:
        cookies.append(f'{PORTAL_COOKIE}={portal_token}')
    if cookies:
        result['Cookie'] = '; '.join(cookies)
    if origin:
        result['Origin'] = origin
    result.update(extra or {})
    return result


async def call(client, host, method, path, *, token=None, portal_token=None,
               origin=None, extra=None, body=None):
    return await client.request(method, path, headers=headers(
        host, token=token, portal_token=portal_token, origin=origin, extra=extra), json=body)


def error_code(response):
    payload = response.json()
    return payload.get('error', payload).get('code')


async def login_admin(client):
    setup = await call(client, ADMIN, 'POST', '/api/admin/setup',
                       body={'password': ADMIN_PASSWORD})
    assert setup.status_code == 201, setup.text
    response = await call(client, ADMIN, 'POST', '/api/admin/login',
                          body={'username': 'admin', 'password': ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.cookies.get(ADMIN_COOKIE)
    client.cookies.clear()
    return token


async def login_portal(client, username='Alice'):
    response = await call(client, PORTAL, 'POST', '/api/portal/login',
                          origin=f'https://{PORTAL}',
                          body={'username': username, 'password': PORTAL_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.cookies.get(PORTAL_COOKIE)
    client.cookies.clear()
    return token


GUEST = {'email': '  Guest@Example.COM ', 'message': '  Не работает подключение  ',
         'website': ''}


async def test_guest_form_normalizes_spam_and_rate_limits_without_public_read(support_app):
    """Guest intake accepts once, hides spam/rate receipts and stays public-only."""
    client, _, engine = support_app
    token = await login_admin(client)

    created = await call(client, PUBLIC, 'POST', '/api/support/guest', body=GUEST)
    assert created.status_code == 202, created.text
    assert created.json() == {'status': 'accepted'}

    listing = await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets', token=token)
    assert listing.status_code == 200, listing.text
    items = listing.json()
    assert len(items) == 1
    ticket_id = items[0]['id']
    assert items[0]['source'] == 'guest'
    assert items[0]['status'] == 'open'
    assert items[0]['summary'] is None

    detail = await call(client, ADMIN, 'GET', f'/api/master-admin/support/tickets/{ticket_id}',
                        token=token)
    assert detail.status_code == 200, detail.text
    assert detail.json()['reply_email'] == 'guest@example.com'
    assert [item['body'] for item in detail.json()['messages']] == ['Не работает подключение']

    # Honeypot and throttled requests get the exact same receipt, with no row.
    spam = await call(client, PUBLIC, 'POST', '/api/support/guest',
                      body=dict(GUEST, email='spam@example.com', website='https://spam.test'))
    assert spam.status_code == 202 and spam.json() == created.json()
    # Case/whitespace variants share one durable bucket.
    for _ in range(2, support.GUEST_LIMIT + 1):
        receipt = await call(client, PUBLIC, 'POST', '/api/support/guest',
                             body=dict(GUEST, email=' Guest@Example.com ', message=f'msg {_}'))
        assert receipt.status_code == 202, receipt.text
    throttled = await call(client, PUBLIC, 'POST', '/api/support/guest',
                           body=dict(GUEST, email='guest@example.com', message='another'))
    assert throttled.status_code == 202 and throttled.json() == created.json()
    assert len((await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets',
                           token=token)).json()) == support.GUEST_LIMIT
    with Session(engine) as db:
        assert db.scalar(select(SupportTicket).where(SupportTicket.source == 'guest')) is not None
        assert 'guest@example.com' not in ' '.join(
            f'{row.actor}|{row.action}|{row.detail or ""}' for row in db.scalars(select(Audit)))
        assert all(row.detail is None or '@' not in row.detail
                   for row in db.scalars(select(Audit)))

    invalid = await call(client, PUBLIC, 'POST', '/api/support/guest',
                         body=dict(GUEST, email='not-an-email'))
    assert invalid.status_code == 422, invalid.text
    empty = await call(client, PUBLIC, 'POST', '/api/support/guest',
                       body=dict(GUEST, message='   '))
    assert empty.status_code == 422, empty.text

    # No guest read surface at all, including an email lookup.
    for method, path in (('GET', '/api/support/guest'),
                         ('GET', '/api/support/guest?email=guest@example.com'),
                         ('POST', '/api/support/search')):
        missing = await call(client, PUBLIC, method, path, body={} if method == 'POST' else None)
        assert missing.status_code in (404, 405, 422), (path, missing.text)
    for host in (PORTAL, ADMIN, 'evil.example'):
        denied = await call(client, host, 'POST', '/api/support/guest', body=GUEST)
        assert denied.status_code == 404, (host, denied.text)
        assert error_code(denied) in ('host.route_not_allowed', 'host.unknown')
    spoofed = await call(client, PUBLIC, 'POST', '/api/support/guest', body=GUEST,
                         extra={'X-Forwarded-Host': ADMIN,
                                'Origin': f'https://{ADMIN}'})
    assert spoofed.status_code == 403, spoofed.text
    assert error_code(spoofed) == 'request.cross_origin'
    assert len((await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets',
                           token=token)).json()) == support.GUEST_LIMIT

    # Buckets are durable rows: once their window expires, intake resumes.
    with Session(engine) as db:
        for row in db.scalars(select(SupportRateLimit)):
            row.expires_at = NOW - timedelta(seconds=1)
        db.commit()
    resumed = await call(client, PUBLIC, 'POST', '/api/support/guest',
                         body=dict(GUEST, email='guest@example.com', message='after window'))
    assert resumed.status_code == 202 and resumed.json() == created.json()
    assert len((await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets',
                           token=token)).json()) == support.GUEST_LIMIT + 1


async def test_portal_ticket_links_only_to_its_account(support_app):
    """A cabinet session may file and read only its own ticket."""
    client, _, engine = support_app
    token = await login_admin(client)
    alice = await login_portal(client, 'Alice')
    bob = await login_portal(client, 'Bob')

    created = await call(client, PORTAL, 'POST', '/api/portal/support/tickets',
                         portal_token=alice, origin=f'https://{PORTAL}',
                         body={'message': 'Не могу подключить телефон'})
    assert created.status_code == 201, created.text
    ticket_id = created.json()['id']
    assert created.json()['status'] == 'open'
    assert 'password' not in created.text.lower()

    own = await call(client, PORTAL, 'GET', '/api/portal/support/tickets', portal_token=alice)
    assert own.status_code == 200, own.text
    assert [item['id'] for item in own.json()] == [ticket_id]
    own_detail = await call(client, PORTAL, 'GET',
                            f'/api/portal/support/tickets/{ticket_id}', portal_token=alice)
    assert own_detail.status_code == 200, own_detail.text
    assert [item['body'] for item in own_detail.json()['messages']] == [
        'Не могу подключить телефон']

    foreign = await call(client, PORTAL, 'GET',
                         f'/api/portal/support/tickets/{ticket_id}', portal_token=bob)
    assert foreign.status_code == 404, foreign.text
    assert error_code(foreign) == 'support.not_found'
    assert (await call(client, PORTAL, 'GET', '/api/portal/support/tickets')).status_code == 401
    unauthenticated = await call(client, PORTAL, 'POST', '/api/portal/support/tickets',
                                 body={'message': 'x'})
    assert unauthenticated.status_code == 401, unauthenticated.text
    denied_host = await call(client, PUBLIC, 'POST', '/api/portal/support/tickets',
                             portal_token=alice, body={'message': 'x'})
    assert denied_host.status_code == 404
    assert error_code(denied_host) == 'host.route_not_allowed'

    with Session(engine) as db:
        ticket = db.get(SupportTicket, ticket_id)
        assert ticket.account_id == 1
        assert ticket.source == 'portal'
        assert ticket.reply_email is None and ticket.reply_chat_id is None
        assert db.scalar(select(SupportMessage).where(
            SupportMessage.ticket_id == ticket_id)) is not None
    admin_detail = await call(client, ADMIN, 'GET',
                              f'/api/master-admin/support/tickets/{ticket_id}', token=token)
    assert admin_detail.json()['account_id'] == 1
    assert 'password_hash' not in admin_detail.text

    # Deleting an account must not erase the owner's journal entries.
    with Session(engine) as db:
        db.delete(db.get(Account, 1))
        db.commit()
        assert db.get(SupportTicket, ticket_id) is not None
        assert db.get(SupportTicket, ticket_id).account_id is None
        assert db.scalar(select(SupportMessage).where(
            SupportMessage.ticket_id == ticket_id)) is not None


async def test_admin_changes_status_and_safe_summary(support_app):
    client, _, engine = support_app
    token = await login_admin(client)
    alice = await login_portal(client)
    created = await call(client, PORTAL, 'POST', '/api/portal/support/tickets',
                         portal_token=alice, origin=f'https://{PORTAL}',
                         body={'message': 'Первое обращение'})
    ticket_id = created.json()['id']

    changed = await call(client, ADMIN, 'PATCH',
                         f'/api/master-admin/support/tickets/{ticket_id}', token=token,
                         origin=f'https://{ADMIN}',
                         body={'status': 'closed', 'summary': 'Исправлено: настройка клиента'})
    assert changed.status_code == 200, changed.text
    assert changed.json()['status'] == 'closed'
    assert changed.json()['summary'] == 'Исправлено: настройка клиента'
    after = await call(client, PORTAL, 'GET', '/api/portal/support/tickets', portal_token=alice)
    assert after.json()[0]['status'] == 'closed'
    assert after.json()[0]['summary'] == 'Исправлено: настройка клиента'

    unsafe = await call(client, ADMIN, 'PATCH',
                        f'/api/master-admin/support/tickets/{ticket_id}', token=token,
                        body={'summary': 'line\n<script>alert(1)</script>'})
    assert unsafe.status_code == 422, unsafe.text
    bad_status = await call(client, ADMIN, 'PATCH',
                            f'/api/master-admin/support/tickets/{ticket_id}', token=token,
                            body={'status': 'deleted'})
    assert bad_status.status_code == 422, bad_status.text
    missing = await call(client, ADMIN, 'PATCH', '/api/master-admin/support/tickets/99999',
                         token=token, body={'status': 'open'})
    assert missing.status_code == 404 and error_code(missing) == 'support.not_found'
    for host in (PUBLIC, PORTAL):
        denied = await call(client, host, 'GET', '/api/master-admin/support/tickets', token=token)
        assert denied.status_code == 404
        assert error_code(denied) == 'host.route_not_allowed'

    with Session(engine) as db:
        ticket = db.get(SupportTicket, ticket_id)
        assert ticket.status == 'closed'
        assert 'Alice' not in ' '.join(
            f'{row.actor}|{row.action}|{row.detail or ""}' for row in db.scalars(select(Audit)))


def bot_update(update_id, text, chat_id=55):
    return {'update_id': update_id, 'message': {
        'chat': {'id': chat_id, 'type': 'private'},
        'from': {'id': chat_id}, 'text': text}}


async def test_bot_support_uses_private_chat_and_update_id_dedup(monkeypatch, caplog):
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    calls = []
    rounds = iter([
        [bot_update(10, '/support Не работает VPN'), bot_update(11, '/paysupport'),
         bot_update(12, '/support group noise', chat_id=-77)],
        [bot_update(10, '/support Не работает VPN')],  # replay after a restart
    ])

    def handler(request):
        method = request.url.path.rsplit('/', 1)[-1]
        payload = json.loads(request.content)
        calls.append((method, payload))
        if method == 'getUpdates':
            return httpx.Response(200, json={'ok': True, 'result': next(rounds)})
        return httpx.Response(200, json={'ok': True, 'result': {'message_id': 1}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        await bot.poll('12345:bot-secret')
        assert bot.offset == 13  # group chats are consumed but create no ticket
        bot.offset = None  # restart loses the in-memory offset
        await bot.poll('12345:bot-secret')
        assert bot.offset == 11  # replay creates no ticket and consumes only update 10
    with Session(engine) as db:
        tickets = db.scalars(select(SupportTicket)).all()
        assert len(tickets) == 1
        assert tickets[0].source == 'telegram'
        assert tickets[0].reply_chat_id == '55'
        assert tickets[0].account_id is None
        assert db.scalar(select(SupportMessage).where(
            SupportMessage.ticket_id == tickets[0].id)).body == 'Не работает VPN'
        assert db.scalar(select(SupportBotReceipt).where(
            SupportBotReceipt.bot_id == '12345', SupportBotReceipt.update_id == 10)) is not None
    texts = [payload['text'] for method, payload in calls if method == 'sendMessage']
    assert any('принят' in text.lower() for text in texts)
    assert any('@poshl9k' in text for text in texts)  # /paysupport preserved
    assert '12345:bot-secret' not in caplog.text
    engine.dispose()


async def test_bot_failure_keeps_offset_and_retry_does_not_duplicate(monkeypatch):
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    real = support.record_bot_message
    calls = []
    rounds = iter([[bot_update(20, '/support Сбой БД')],
                   [bot_update(20, '/support Сбой БД')], []])

    def handler(request):
        method = request.url.path.rsplit('/', 1)[-1]
        calls.append((method, json.loads(request.content)))
        if method == 'getUpdates':
            return httpx.Response(200, json={'ok': True, 'result': next(rounds)})
        return httpx.Response(200, json={'ok': True, 'result': {'message_id': 1}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        def broken(*args, **kwargs):
            raise RuntimeError('db-down')
        monkeypatch.setattr(support, 'record_bot_message', broken)
        await bot.poll('12345:bot-secret')
        assert bot.offset is None  # failed write must not consume the update
        with Session(engine) as db:
            assert db.scalar(select(SupportTicket)) is None
        monkeypatch.setattr(support, 'record_bot_message', real)
        await bot.poll('12345:bot-secret')
        assert bot.offset == 21
        bot.offset = None  # simulate a worker restart replaying the same update
        await bot.poll('12345:bot-secret')
    with Session(engine) as db:
        assert len(db.scalars(select(SupportTicket)).all()) == 1
        assert len(db.scalars(select(SupportMessage)).all()) == 1
    engine.dispose()


async def test_guest_flood_with_varying_keys_is_bounded_and_swept(support_app, monkeypatch):
    """Changing both email and body cannot bypass the shared hourly ceiling."""
    client, _, engine = support_app
    token = await login_admin(client)
    monkeypatch.setattr(support, 'GUEST_GLOBAL_LIMIT', 3)

    for index in range(8):
        receipt = await call(client, PUBLIC, 'POST', '/api/support/guest',
                             body={'email': f'flood{index}@example.com',
                                   'message': f'разное сообщение {index}', 'website': ''})
        assert receipt.status_code == 202 and receipt.json() == {'status': 'accepted'}
    listing = await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets', token=token)
    assert len(listing.json()) == support.GUEST_GLOBAL_LIMIT

    with Session(engine) as db:
        buckets = db.scalars(select(SupportRateLimit)).all()
        assert len(buckets) == 1 + 2 * 8  # one shared plus a fresh email/body pair per request
        for row in buckets:
            row.expires_at = NOW - timedelta(seconds=1)
        db.commit()
    resumed = await call(client, PUBLIC, 'POST', '/api/support/guest',
                         body={'email': 'after-sweep@example.com',
                               'message': 'после очистки', 'website': ''})
    assert resumed.status_code == 202 and resumed.json() == {'status': 'accepted'}
    with Session(engine) as db:
        assert len(db.scalars(select(SupportRateLimit)).all()) <= 3
    assert len((await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets',
                           token=token)).json()) == support.GUEST_GLOBAL_LIMIT + 1


async def test_journal_lists_are_bounded(support_app, monkeypatch):
    """Neither an admin nor an account can request an unbounded journal dump."""
    client, _, engine = support_app
    token = await login_admin(client)
    alice = await login_portal(client)
    monkeypatch.setattr(support, 'GUEST_GLOBAL_LIMIT', 20)
    for index in range(6):
        created = await call(client, PUBLIC, 'POST', '/api/support/guest',
                             body={'email': f'list{index}@example.com',
                                   'message': f'сообщение списка {index}', 'website': ''})
        assert created.status_code == 202

    full = await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets', token=token)
    assert len(full.json()) == 6
    limited = await call(client, ADMIN, 'GET',
                         '/api/master-admin/support/tickets?limit=2', token=token)
    assert [item['id'] for item in limited.json()] == [item['id'] for item in full.json()[:2]]
    for value in ('0', '1000'):
        invalid = await call(client, ADMIN, 'GET',
                             f'/api/master-admin/support/tickets?limit={value}', token=token)
        assert invalid.status_code == 422
        assert error_code(invalid) == 'support.limit_invalid'

    for index in range(3):
        assert (await call(client, PORTAL, 'POST', '/api/portal/support/tickets',
                           portal_token=alice, origin=f'https://{PORTAL}',
                           body={'message': f'кабинет {index}'})).status_code == 201
    own = await call(client, PORTAL, 'GET', '/api/portal/support/tickets?limit=1',
                     portal_token=alice)
    assert len(own.json()) == 1


async def test_bot_control_only_text_does_not_stall_the_poller():
    """A sanitized-empty bot message is consumed instead of poisoning getUpdates."""
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    calls = []
    rounds = iter([[bot_update(30, '/support \x00\x01')],
                   [bot_update(31, '/support обычное обращение')], []])

    def handler(request):
        method = request.url.path.rsplit('/', 1)[-1]
        payload = json.loads(request.content)
        calls.append((method, payload))
        if method == 'getUpdates':
            return httpx.Response(200, json={'ok': True, 'result': next(rounds)})
        return httpx.Response(200, json={'ok': True, 'result': {'message_id': 1}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        bot = Bot(engine, client, clock=lambda: NOW)
        await bot.poll('12345:bot-secret')
        assert bot.offset == 31
        await bot.poll('12345:bot-secret')
        assert bot.offset == 32
    with Session(engine) as db:
        tickets = db.scalars(select(SupportTicket)).all()
        assert len(tickets) == 1
        assert tickets[0].reply_chat_id == '55'
    texts = [payload['text'] for method, payload in calls if method == 'sendMessage']
    assert any('пустое' in text.lower() for text in texts)
    assert '12345:bot-secret' not in str(calls)
    engine.dispose()
