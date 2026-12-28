"""S4c: backend cursor pagination for the master support journal.

Ticket lists keep their JSON array and ``limit`` and gain an optional
``before_id`` (strictly smaller ticket id).  Ticket details keep the
ticket/messages shape and gain an optional ``before_message_id`` (strictly
smaller message id), returning the last ``MAX_MESSAGES`` in chronological
order.  A detail page with an older sibling adds ``has_older: true`` next to
``messages`` at the top level; without one the field is absent so legacy
clients see exactly the previous JSON.
"""
import json
from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master import support
from vs_master.app import create_master_app
from vs_master.models import Account, Base, SupportMessage, SupportTicket, make_engine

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
ADMIN_PASSWORD = 'history-admin-password'
PORTAL_PASSWORD = 'history-subscriber-password'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
MAX_ID = 2**63 - 1
BAD_CURSORS = ('0', '-1', str(MAX_ID + 1), '9223372036854775808', 'abc', '1.5')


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


def headers(host, *, token=None, portal_token=None):
    result = {'Host': host}
    cookies = []
    if token:
        cookies.append(f'{ADMIN_COOKIE}={token}')
    if portal_token:
        cookies.append(f'{PORTAL_COOKIE}={portal_token}')
    if cookies:
        result['Cookie'] = '; '.join(cookies)
    return result


async def call(client, host, path, *, token=None, portal_token=None):
    return await client.get(path, headers=headers(
        host, token=token, portal_token=portal_token))


def error_code(response):
    payload = response.json()
    return payload.get('error', payload).get('code')


async def login_admin(client):
    setup = await client.post('/api/admin/setup', headers=headers(ADMIN),
                              json={'password': ADMIN_PASSWORD})
    assert setup.status_code == 201, setup.text
    response = await client.post('/api/admin/login', headers=headers(ADMIN),
                                 json={'username': 'admin', 'password': ADMIN_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.cookies.get(ADMIN_COOKIE)
    client.cookies.clear()
    return token


async def login_portal(client, username='Alice'):
    response = await client.post('/api/portal/login',
                                 headers=dict(headers(PORTAL), Origin=f'https://{PORTAL}'),
                                 json={'username': username, 'password': PORTAL_PASSWORD})
    assert response.status_code == 200, response.text
    token = response.cookies.get(PORTAL_COOKIE)
    client.cookies.clear()
    return token


def seed_ticket(db, source, *, account_id=None, status='open', email=None):
    ticket = SupportTicket(source=source, status=status, account_id=account_id,
                           reply_email=email, created_at=NOW, updated_at=NOW)
    db.add(ticket)
    db.flush()
    return ticket.id


# --- ticket lists: before_id -------------------------------------------------

async def test_admin_list_before_id_is_strict_and_keeps_array_shape(support_app):
    """Cursor filters strictly and leaves the array items unchanged."""
    client, _, engine = support_app
    token = await login_admin(client)
    with Session(engine) as db:
        ids = [seed_ticket(db, 'guest', email=f'g{i}@example.com') for i in range(5)]
        db.commit()

    full = await call(client, ADMIN, '/api/master-admin/support/tickets', token=token)
    assert full.status_code == 200, full.text
    assert isinstance(full.json(), list)
    assert [item['id'] for item in full.json()] == list(reversed(ids))
    assert set(full.json()[0]) == {'id', 'source', 'status', 'summary', 'account_id',
                                   'created_at', 'updated_at', 'message_count',
                                   'delivery_status'}

    cursor = ids[2]
    page = await call(client, ADMIN,
                      f'/api/master-admin/support/tickets?before_id={cursor}', token=token)
    assert page.status_code == 200, page.text
    assert isinstance(page.json(), list)
    assert [item['id'] for item in page.json()] == [ids[1], ids[0]]
    assert all(item['id'] < cursor for item in page.json())

    limited = await call(client, ADMIN,
                         f'/api/master-admin/support/tickets?before_id={cursor}&limit=1',
                         token=token)
    assert [item['id'] for item in limited.json()] == [ids[1]]
    first = await call(client, ADMIN,
                       f'/api/master-admin/support/tickets?before_id={ids[0]}', token=token)
    assert first.json() == []


async def test_portal_list_before_id_keeps_owner_isolation(support_app):
    """A cursor cannot pull another account's ticket into the cabinet list."""
    client, _, engine = support_app
    alice = await login_portal(client, 'Alice')
    bob = await login_portal(client, 'Bob')
    with Session(engine) as db:
        a1 = seed_ticket(db, 'portal', account_id=1)
        b1 = seed_ticket(db, 'portal', account_id=2)
        a2 = seed_ticket(db, 'portal', account_id=1)
        db.commit()
    assert a1 < b1 < a2

    own = await call(client, PORTAL, '/api/portal/support/tickets', portal_token=alice)
    assert [item['id'] for item in own.json()] == [a2, a1]

    page = await call(client, PORTAL,
                      f'/api/portal/support/tickets?before_id={a2}', portal_token=alice)
    assert page.status_code == 200, page.text
    assert [item['id'] for item in page.json()] == [a1]
    assert all(item['account_id'] == 1 for item in page.json())

    across = await call(client, PORTAL,
                        f'/api/portal/support/tickets?before_id={b1}', portal_token=alice)
    assert [item['id'] for item in across.json()] == [a1]
    bobs = await call(client, PORTAL,
                      f'/api/portal/support/tickets?before_id={b1}', portal_token=bob)
    assert bobs.json() == []


@pytest.mark.parametrize('bad', BAD_CURSORS)
async def test_ticket_lists_reject_invalid_before_id(support_app, bad):
    """0, negatives, >2**63-1 and non-integers are all rejected on both lists."""
    client, _, _ = support_app
    token = await login_admin(client)
    alice = await login_portal(client, 'Alice')
    for path, kwargs in (
            (f'/api/master-admin/support/tickets?before_id={bad}', {'token': token}),
            (f'/api/portal/support/tickets?before_id={bad}', {'portal_token': alice})):
        response = await call(client, ADMIN if 'token' in kwargs else PORTAL, path, **kwargs)
        assert response.status_code == 422, (bad, response.text)
        assert error_code(response) == 'request.invalid'


@pytest.mark.parametrize('cursor', (1, MAX_ID))
async def test_ticket_lists_accept_cursor_boundaries(support_app, cursor):
    """Both ends of the valid 1..2**63-1 range stay queryable."""
    client, _, _ = support_app
    token = await login_admin(client)
    alice = await login_portal(client, 'Alice')
    for host, path, kwargs in (
            (ADMIN, f'/api/master-admin/support/tickets?before_id={cursor}', {'token': token}),
            (PORTAL, f'/api/portal/support/tickets?before_id={cursor}',
             {'portal_token': alice})):
        response = await call(client, host, path, **kwargs)
        assert response.status_code == 200, (cursor, response.text)
        assert response.json() == []


async def test_admin_list_filters_compose_with_before_id(support_app):
    """status/source/limit still filter the same way on a cursor page."""
    client, _, engine = support_app
    token = await login_admin(client)
    with Session(engine) as db:
        ids = [
            seed_ticket(db, 'guest', email='g1@example.com'),
            seed_ticket(db, 'portal', account_id=1),
            seed_ticket(db, 'guest', status='closed', email='g3@example.com'),
            seed_ticket(db, 'portal', account_id=1, status='closed'),
            seed_ticket(db, 'guest', email='g5@example.com'),
            seed_ticket(db, 'telegram', email='g6@example.com'),
        ]
        db.commit()

    async def listing(query):
        response = await call(client, ADMIN,
                              f'/api/master-admin/support/tickets?{query}', token=token)
        assert response.status_code == 200, response.text
        return [item['id'] for item in response.json()]

    assert await listing('status=open&source=guest') == [ids[4], ids[0]]
    assert await listing(f'status=open&source=guest&before_id={ids[4]}') == [ids[0]]
    assert await listing(f'status=open&source=guest&before_id={ids[4]}&limit=1') == [ids[0]]
    assert await listing(f'status=closed&before_id={ids[3]}') == [ids[2]]
    assert await listing(f'source=telegram&before_id={ids[5]}') == []
    assert await listing(f'source=telegram&before_id={ids[5] + 1}') == [ids[5]]

    for query in (f'status=bogus&before_id={ids[4]}', f'source=bogus&before_id={ids[4]}'):
        bad = await call(client, ADMIN, f'/api/master-admin/support/tickets?{query}',
                         token=token)
        assert bad.status_code == 422, bad.text


# --- ticket details: before_message_id --------------------------------------

def seed_thread(db, account_id, count):
    ticket_id = seed_ticket(db, 'portal', account_id=account_id)
    for index in range(count):
        db.add(SupportMessage(ticket_id=ticket_id, author='user',
                              body=f'msg {index}', created_at=NOW))
    db.flush()
    return ticket_id, list(db.scalars(select(SupportMessage.id).where(
        SupportMessage.ticket_id == ticket_id).order_by(SupportMessage.id)))


async def test_admin_detail_messages_page_has_older_only_when_older_exists(support_app):
    """Last 200 in chronological order; has_older is a top-level opt-in flag."""
    client, _, engine = support_app
    token = await login_admin(client)
    with Session(engine) as db:
        ticket_id, ids = seed_thread(db, 1, 205)
        db.commit()
    assert len(ids) == 205

    first = await call(client, ADMIN,
                       f'/api/master-admin/support/tickets/{ticket_id}', token=token)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body['has_older'] is True
    assert set(body['messages'][0]) == {'id', 'author', 'body', 'created_at'}
    assert [item['id'] for item in body['messages']] == ids[-200:]
    assert [item['body'] for item in body['messages'][:2]] == ['msg 5', 'msg 6']

    cursor = ids[-200]
    older = await call(client, ADMIN,
                       f'/api/master-admin/support/tickets/{ticket_id}'
                       f'?before_message_id={cursor}', token=token)
    assert older.status_code == 200, older.text
    page = older.json()
    assert [item['id'] for item in page['messages']] == ids[:5]
    assert all(item['id'] < cursor for item in page['messages'])
    assert 'has_older' not in page

    middle = await call(client, ADMIN,
                        f'/api/master-admin/support/tickets/{ticket_id}'
                        f'?before_message_id={ids[204]}', token=token)
    assert middle.status_code == 200, middle.text
    assert [item['id'] for item in middle.json()['messages']] == ids[4:204]
    assert middle.json()['has_older'] is True

    last = await call(client, ADMIN,
                      f'/api/master-admin/support/tickets/{ticket_id}'
                      f'?before_message_id={ids[1]}', token=token)
    assert [item['id'] for item in last.json()['messages']] == ids[:1]
    assert 'has_older' not in last.json()

    for item in body['messages'] + page['messages']:
        assert item['author'] == 'user'


async def test_portal_detail_messages_page_keeps_owner_isolation(support_app):
    """A wrong owner cannot use the message cursor; own page stays compatible."""
    client, _, engine = support_app
    alice = await login_portal(client, 'Alice')
    bob = await login_portal(client, 'Bob')
    with Session(engine) as db:
        ticket_id, ids = seed_thread(db, 1, 3)
        db.commit()

    own = await call(client, PORTAL,
                     f'/api/portal/support/tickets/{ticket_id}?before_message_id={ids[2]}',
                     portal_token=alice)
    assert own.status_code == 200, own.text
    body = own.json()
    assert set(body) == {'ticket', 'messages'}
    assert [item['id'] for item in body['messages']] == ids[:2]
    assert 'has_older' not in body
    assert body['ticket']['id'] == ticket_id

    foreign = await call(client, PORTAL,
                         f'/api/portal/support/tickets/{ticket_id}'
                         f'?before_message_id={ids[2]}', portal_token=bob)
    assert foreign.status_code == 404, foreign.text
    assert error_code(foreign) == 'support.not_found'


@pytest.mark.parametrize('bad', BAD_CURSORS)
async def test_details_reject_invalid_before_message_id(support_app, bad):
    """Both detail routes reject the same invalid cursor range."""
    client, _, engine = support_app
    token = await login_admin(client)
    alice = await login_portal(client, 'Alice')
    with Session(engine) as db:
        ticket_id = seed_ticket(db, 'portal', account_id=1)
        db.commit()
    for host, path, kwargs in (
            (ADMIN, f'/api/master-admin/support/tickets/{ticket_id}'
                    f'?before_message_id={bad}', {'token': token}),
            (PORTAL, f'/api/portal/support/tickets/{ticket_id}'
                     f'?before_message_id={bad}', {'portal_token': alice})):
        response = await call(client, host, path, **kwargs)
        assert response.status_code == 422, (bad, response.text)
        assert error_code(response) == 'request.invalid'


@pytest.mark.parametrize('cursor', (1, MAX_ID))
async def test_details_accept_message_cursor_boundaries(support_app, cursor):
    """Both ends of the message cursor range are accepted and filtered."""
    client, _, engine = support_app
    token = await login_admin(client)
    alice = await login_portal(client, 'Alice')
    with Session(engine) as db:
        ticket_id, ids = seed_thread(db, 1, 2)
        db.commit()
    expected = ids if cursor == MAX_ID else []
    for host, path, kwargs in (
            (ADMIN, f'/api/master-admin/support/tickets/{ticket_id}'
                    f'?before_message_id={cursor}', {'token': token}),
            (PORTAL, f'/api/portal/support/tickets/{ticket_id}'
                     f'?before_message_id={cursor}', {'portal_token': alice})):
        response = await call(client, host, path, **kwargs)
        assert response.status_code == 200, (cursor, response.text)
        assert [item['id'] for item in response.json()['messages']] == expected
        assert 'has_older' not in response.json()

    narrow = await call(client, ADMIN,
                        f'/api/master-admin/support/tickets/{ticket_id}'
                        f'?before_message_id={ids[1]}', token=token)
    assert [item['id'] for item in narrow.json()['messages']] == ids[:1]
