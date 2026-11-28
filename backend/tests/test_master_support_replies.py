"""S4b1: operator replies and owner followups over the real gated master app.

Nothing in this module contacts SMTP or Telegram: delivery is only queued and
inspected through the master database. The delivery worker is tested separately.
"""
import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master import support
from vs_master.app import create_master_app
from vs_master.mail import decrypt_body
from vs_master.models import (Account, Audit, Base, SupportDelivery, SupportMessage,
                              SupportTicket, make_engine)
from cryptography.fernet import Fernet

pytestmark = pytest.mark.anyio

HOSTS = {'vell-serv.xyz': 'public', 'my.vell-serv.xyz': 'portal',
         'admin.vell-serv.xyz': 'admin'}
PUBLIC, PORTAL, ADMIN = 'vell-serv.xyz', 'my.vell-serv.xyz', 'admin.vell-serv.xyz'
ADMIN_COOKIE, PORTAL_COOKIE = 'vs_master_session', 'vs_master_portal_session'
ADMIN_PASSWORD, PORTAL_PASSWORD = 'reply-admin-password', 'reply-subscriber-password'
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
GUEST = {'email': 'Guest@Example.COM', 'message': 'Не работает подключение', 'website': ''}


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def reply_app(monkeypatch, tmp_path):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    engine = make_engine(f"sqlite:///{tmp_path / 'replies.db'}")
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine, clock=lambda: NOW)
    with Session(engine) as db:
        for identity, name in ((1, 'Alice'), (2, 'Bob')):
            db.add(Account(id=identity, display_name=name, telegram_chat_id=str(500 + identity),
                           password_hash=app.state.portal_auth.hasher.hash(PORTAL_PASSWORD),
                           status='active', created_at=NOW))
        db.commit()
    yield engine, app
    engine.dispose()


def headers(host, *, token=None, portal_token=None, origin=None):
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
    return result


async def call(client, host, method, path, *, token=None, portal_token=None,
               origin=None, body=None):
    return await client.request(method, path, headers=headers(
        host, token=token, portal_token=portal_token, origin=origin), json=body)


def error_code(response):
    payload = response.json()
    return payload.get('error', payload).get('code')


def client_for(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url='https://vell-serv.xyz')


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


async def guest_ticket_id(client, token):
    created = await call(client, PUBLIC, 'POST', '/api/support/guest', body=GUEST)
    assert created.status_code == 202, created.text
    listing = await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets', token=token)
    assert listing.status_code == 200, listing.text
    assert len(listing.json()) == 1
    return listing.json()[0]['id']


REPLY = {'message': '  Ответ оператора: проверьте настройки  ',
         'idempotency_key': 'reply-key-0001'}


async def test_guest_reply_appends_once_and_queues_encrypted_email(reply_app, monkeypatch):
    """One duplicate-safe operator message plus one email row, no network I/O."""
    engine, app = reply_app
    sent = []

    def no_mail(*args, **kwargs):
        sent.append(args)
        raise AssertionError('web process must never send mail')

    monkeypatch.setattr('vs_master.mail.send_mail', no_mail)
    async with client_for(app) as client:
        token = await login_admin(client)
        ticket_id = await guest_ticket_id(client, token)
        reply = await call(client, ADMIN, 'POST',
                           f'/api/master-admin/support/tickets/{ticket_id}/replies',
                           token=token, origin=f'https://{ADMIN}', body=REPLY)
        assert reply.status_code == 201, reply.text
        assert reply.json()['channel'] == 'email'
        assert reply.json()['status'] == 'pending'
        assert reply.json()['message'] == 'Ответ оператора: проверьте настройки'

        detail = await call(client, ADMIN, 'GET',
                            f'/api/master-admin/support/tickets/{ticket_id}', token=token)
        assert detail.status_code == 200, detail.text
        assert [item['body'] for item in detail.json()['messages']] == [
            'Не работает подключение', 'Ответ оператора: проверьте настройки']
        assert detail.json()['delivery_status'] == 'pending'
        assert len(detail.json()['deliveries']) == 1
        assert detail.json()['deliveries'][0]['channel'] == 'email'
        assert detail.json()['deliveries'][0]['attempts'] == 0
        assert 'claim_token' not in detail.text and 'body_secret' not in detail.text
        listing = await call(client, ADMIN, 'GET', '/api/master-admin/support/tickets',
                             token=token)
        assert listing.json()[0]['delivery_status'] == 'pending'
        assert listing.json()[0]['message_count'] == 2

        # A replay with the same client key and same body returns the original
        # reply and must not append another journal entry or another delivery.
        duplicate = await call(client, ADMIN, 'POST',
                               f'/api/master-admin/support/tickets/{ticket_id}/replies',
                               token=token, origin=f'https://{ADMIN}', body=REPLY)
        assert duplicate.status_code == 200, duplicate.text
        assert duplicate.json()['id'] == reply.json()['id']
        assert duplicate.json()['duplicate'] is True
        assert duplicate.json()['channel'] == reply.json()['channel'] == 'email'
        assert 'guest@example.com' not in duplicate.text
    assert not sent

    with Session(engine) as db:
        messages = db.scalars(select(SupportMessage).where(
            SupportMessage.ticket_id == ticket_id).order_by(SupportMessage.id)).all()
        assert len(messages) == 2
        assert messages[1].reply_key == REPLY['idempotency_key']
        assert messages[0].reply_key is None
        deliveries = db.scalars(select(SupportDelivery)).all()
        assert len(deliveries) == 1
        row = deliveries[0]
        assert row.channel == 'email' and row.status == 'pending'
        assert row.destination == 'guest@example.com'
        assert row.attempts == 0 and row.next_attempt_at == NOW
        assert 'проверьте настройки' not in row.body_secret.ciphertext
        assert decrypt_body(row.body_secret) == 'Ответ оператора: проверьте настройки'
        assert row.body_secret.ciphertext not in ' '.join(
            f'{item.actor}|{item.action}|{item.detail or ""}'
            for item in db.scalars(select(Audit)))


async def test_reply_validation_and_authorization(reply_app):
    engine, app = reply_app
    async with client_for(app) as client:
        token = await login_admin(client)
        alice = await login_portal(client)
        ticket_id = await guest_ticket_id(client, token)
        path = f'/api/master-admin/support/tickets/{ticket_id}/replies'
        for body in ({'message': 'x'},  # no key
                     dict(REPLY, idempotency_key='short'),
                     dict(REPLY, idempotency_key='bad key/with space'),
                     dict(REPLY, message='<b>html</b>'),
                     dict(REPLY, message='x' * 5000)):
            bad = await call(client, ADMIN, 'POST', path, token=token, body=body)
            assert bad.status_code == 422, (body, bad.text)
        missing = await call(client, ADMIN, 'POST',
                             '/api/master-admin/support/tickets/99999/replies',
                             token=token, body=REPLY)
        assert missing.status_code == 404 and error_code(missing) == 'support.not_found'
        anonymous = await call(client, ADMIN, 'POST', path, body=REPLY)
        assert anonymous.status_code == 401
        as_subscriber = await call(client, ADMIN, 'POST', path, portal_token=alice, body=REPLY)
        assert as_subscriber.status_code == 401
        wrong_host = await call(client, PUBLIC, 'POST', path, token=token, body=REPLY)
        assert wrong_host.status_code == 404
        assert error_code(wrong_host) == 'host.route_not_allowed'
        cross_origin = await call(client, ADMIN, 'POST', path, token=token,
                                  origin=f'https://{PUBLIC}', body=REPLY)
        assert cross_origin.status_code == 403

        # A closed ticket is not silently reopened by an operator reply.
        closed = await call(client, ADMIN, 'PATCH',
                            f'/api/master-admin/support/tickets/{ticket_id}',
                            token=token, body={'status': 'closed'})
        assert closed.status_code == 200
        rejected = await call(client, ADMIN, 'POST', path, token=token, body=REPLY)
        assert rejected.status_code == 409 and error_code(rejected) == 'support.closed'
    with Session(engine) as db:
        assert not db.scalar(select(SupportMessage).where(
            SupportMessage.reply_key == REPLY['idempotency_key']))
        assert not db.scalar(select(SupportDelivery))


async def test_telegram_reply_is_queued_for_b2_without_sending(reply_app, monkeypatch):
    engine, app = reply_app
    sent = []

    def no_mail(*args, **kwargs):
        sent.append(args)

    monkeypatch.setattr('vs_master.mail.send_mail', no_mail)
    with Session(engine) as db:
        ticket_id = support.add_ticket(db, 'telegram', 'Сообщение из бота', NOW,
                                       reply_chat_id='55').id
        db.commit()
    async with client_for(app) as client:
        token = await login_admin(client)
        reply = await call(client, ADMIN, 'POST',
                           f'/api/master-admin/support/tickets/{ticket_id}/replies',
                           token=token, origin=f'https://{ADMIN}', body=REPLY)
        assert reply.status_code == 201, reply.text
        assert reply.json()['channel'] == 'telegram'
        assert reply.json()['status'] == 'pending'
    assert not sent  # Telegram delivery belongs to the next slice (b2)
    with Session(engine) as db:
        rows = db.scalars(select(SupportDelivery)).all()
        assert [row.channel for row in rows] == ['telegram']
        assert rows[0].destination == '55'
        assert rows[0].status == 'pending'


async def test_portal_followups_stay_in_journal_without_delivery(reply_app, monkeypatch):
    engine, app = reply_app
    monkeypatch.setattr('vs_master.mail.send_mail', lambda *a, **k: pytest.fail('no web mail'))
    async with client_for(app) as client:
        token = await login_admin(client)
        alice = await login_portal(client)
        bob = await login_portal(client, 'Bob')
        created = await call(client, PORTAL, 'POST', '/api/portal/support/tickets',
                             portal_token=alice, origin=f'https://{PORTAL}',
                             body={'message': 'Первое обращение'})
        assert created.status_code == 201, created.text
        ticket_id = created.json()['id']

        reply = await call(client, ADMIN, 'POST',
                           f'/api/master-admin/support/tickets/{ticket_id}/replies',
                           token=token, body=REPLY)
        assert reply.status_code == 201, reply.text

        path = f'/api/portal/support/tickets/{ticket_id}/messages'
        followup = await call(client, PORTAL, 'POST', path, portal_token=alice,
                              origin=f'https://{PORTAL}', body={'message': '  Дополняю  '})
        assert followup.status_code == 201, followup.text
        assert followup.json()['author'] == 'user'

        own = await call(client, PORTAL, 'GET', f'/api/portal/support/tickets/{ticket_id}',
                         portal_token=alice)
        assert own.status_code == 200, own.text
        assert [item['body'] for item in own.json()['messages']] == [
            'Первое обращение', 'Ответ оператора: проверьте настройки', 'Дополняю']
        assert [item['author'] for item in own.json()['messages']] == [
            'user', 'operator', 'user']
        admin_detail = await call(client, ADMIN, 'GET',
                                  f'/api/master-admin/support/tickets/{ticket_id}', token=token)
        assert [item['body'] for item in admin_detail.json()['messages']] == [
            item['body'] for item in own.json()['messages']]
        assert admin_detail.json()['delivery_status'] == 'none'
        assert admin_detail.json()['deliveries'] == []

        foreign = await call(client, PORTAL, 'POST', path, portal_token=bob,
                             body={'message': 'чужое'})
        assert foreign.status_code == 404 and error_code(foreign) == 'support.not_found'
        unknown = await call(client, PORTAL, 'POST',
                             '/api/portal/support/tickets/99999/messages',
                             portal_token=alice, body={'message': 'нет'})
        assert unknown.status_code == 404
        anonymous = await call(client, PORTAL, 'POST', path, body={'message': 'нет'})
        assert anonymous.status_code == 401
        wrong_host = await call(client, PUBLIC, 'POST', path, portal_token=alice,
                                body={'message': 'нет'})
        assert wrong_host.status_code == 404
        cross_origin = await call(client, PORTAL, 'POST', path, portal_token=alice,
                                  origin=f'https://{PUBLIC}', body={'message': 'нет'})
        assert cross_origin.status_code == 403
        for body in ({'message': '  '}, {'message': '<script>'}, {'message': 'x' * 5000}):
            invalid = await call(client, PORTAL, 'POST', path, portal_token=alice, body=body)
            assert invalid.status_code == 422, invalid.text

        closed = await call(client, ADMIN, 'PATCH',
                            f'/api/master-admin/support/tickets/{ticket_id}',
                            token=token, body={'status': 'closed'})
        assert closed.status_code == 200
        blocked = await call(client, PORTAL, 'POST', path, portal_token=alice,
                             body={'message': 'после закрытия'})
        assert blocked.status_code == 409 and error_code(blocked) == 'support.closed'
        reopened = await call(client, ADMIN, 'PATCH',
                              f'/api/master-admin/support/tickets/{ticket_id}',
                              token=token, body={'status': 'open'})
        assert reopened.status_code == 200
        resumed = await call(client, PORTAL, 'POST', path, portal_token=alice,
                             body={'message': 'после открытия'})
        assert resumed.status_code == 201, resumed.text
    with Session(engine) as db:
        assert len(db.scalars(select(SupportMessage).where(
            SupportMessage.ticket_id == ticket_id)).all()) == 4
        assert not db.scalar(select(SupportDelivery))
        assert all('@' not in (row.detail or '') for row in db.scalars(select(Audit)))


def test_concurrent_duplicate_replies_persist_one_message(reply_app):
    """Two racing writers with one client key must not duplicate the queue."""
    engine, app = reply_app
    with Session(engine) as db:
        ticket_id = support.add_ticket(db, 'guest', 'Гонка', NOW,
                                       reply_email='race@example.com').id
        db.commit()
    request = SimpleNamespace(app=SimpleNamespace(
        state=SimpleNamespace(engine=engine, portal_auth=SimpleNamespace(now=lambda: NOW))))

    def post(key, message):
        return support.admin_reply(ticket_id, support.ReplyBody(
            message=message, idempotency_key=key), request)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(post, 'race-key-0001', 'одинаковый ответ')
        second = pool.submit(post, 'race-key-0001', 'одинаковый ответ')
        results = [future.result() for future in (first, second)]
    assert sorted((result.status_code,
                   json.loads(result.body)['duplicate']) for result in results) == [
        (200, True), (201, False)]
    with Session(engine) as db:
        rows = db.scalars(select(SupportMessage).where(
            SupportMessage.reply_key == 'race-key-0001')).all()
        assert len(rows) == 1
        assert len(db.scalars(select(SupportDelivery)).all()) == 1


async def test_sequential_async_duplicate_replies_are_safe(reply_app):
    """Even through FastAPI's threadpool, the replay is one journal entry."""
    _, app = reply_app
    async with client_for(app) as client:
        token = await login_admin(client)
        ticket_id = await guest_ticket_id(client, token)
        path = f'/api/master-admin/support/tickets/{ticket_id}/replies'
        first, second = await asyncio.gather(
            call(client, ADMIN, 'POST', path, token=token, body=REPLY),
            call(client, ADMIN, 'POST', path, token=token, body=REPLY))
        assert sorted([first.status_code, second.status_code]) == [200, 201], (
            first.text, second.text)


# --- S4b1 independent review: idempotency must never cross conversations. ---
# A client-owned reply key is scoped to one ticket and one body. Reusing it for
# a different ticket (or a different body) must conflict generically: the
# stored reply text, its channel and its delivery state belong to the other
# conversation and must not appear in this response.

CROSS_SECRET = 'СЕКРЕТНЫЙ_ОТВЕТ_ПЕРВОГО_ТИКЕТА'


async def _reply(client, token, ticket_id, key, message):
    return await call(client, ADMIN, 'POST',
                      f'/api/master-admin/support/tickets/{ticket_id}/replies',
                      token=token, origin=f'https://{ADMIN}',
                      body={'message': message, 'idempotency_key': key})


async def test_reused_key_on_other_ticket_conflicts_without_leaking(reply_app):
    """A key owned by ticket A must not disclose A's reply to ticket B."""
    engine, app = reply_app
    with Session(engine) as db:
        first_id = support.add_ticket(db, 'guest', 'Первое обращение', NOW,
                                      reply_email='first@example.com').id
        second_id = support.add_ticket(db, 'guest', 'Второе обращение', NOW,
                                       reply_email='second@example.com').id
        db.commit()
    async with client_for(app) as client:
        token = await login_admin(client)
        created = await _reply(client, token, first_id, 'cross-ticket-key', CROSS_SECRET)
        assert created.status_code == 201, created.text

        conflict = await _reply(client, token, second_id, 'cross-ticket-key',
                                'Нейтральный текст другого тикета')
        assert conflict.status_code == 409, conflict.text
        assert error_code(conflict) == 'support.idempotency_conflict'
        body = conflict.text
        assert CROSS_SECRET not in body
        assert str(first_id) not in body
        assert 'channel' not in body and 'delivery' not in body
        assert 'first@example.com' not in body
    with Session(engine) as db:
        # Ticket B keeps only its original user message; no reply and no queue.
        assert len(db.scalars(select(SupportMessage).where(
            SupportMessage.ticket_id == second_id)).all()) == 1
        assert not db.scalar(select(SupportDelivery).where(SupportDelivery.message_id.in_(
            select(SupportMessage.id).where(SupportMessage.ticket_id == second_id))))


async def test_reused_key_same_ticket_different_body_conflicts_without_leaking(reply_app):
    """Same ticket but a different body is a conflict, not a disguised replay."""
    engine, app = reply_app
    with Session(engine) as db:
        ticket_id = support.add_ticket(db, 'guest', 'Обращение', NOW,
                                       reply_email='guest@example.com').id
        db.commit()
    async with client_for(app) as client:
        token = await login_admin(client)
        created = await _reply(client, token, ticket_id, 'same-ticket-key', CROSS_SECRET)
        assert created.status_code == 201, created.text

        conflict = await _reply(client, token, ticket_id, 'same-ticket-key',
                                'Совсем другой текст ответа')
        assert conflict.status_code == 409, conflict.text
        assert error_code(conflict) == 'support.idempotency_conflict'
        assert CROSS_SECRET not in conflict.text
    with Session(engine) as db:
        assert len(db.scalars(select(SupportMessage).where(
            SupportMessage.reply_key == 'same-ticket-key')).all()) == 1
        assert len(db.scalars(select(SupportDelivery)).all()) == 1


async def test_reused_key_on_unknown_ticket_conflicts_without_leaking(reply_app):
    """Even an unknown target cannot turn a known key into a reply disclosure."""
    engine, app = reply_app
    with Session(engine) as db:
        ticket_id = support.add_ticket(db, 'guest', 'Обращение', NOW,
                                       reply_email='guest@example.com').id
        db.commit()
    async with client_for(app) as client:
        token = await login_admin(client)
        created = await _reply(client, token, ticket_id, 'unknown-ticket-key', CROSS_SECRET)
        assert created.status_code == 201, created.text

        conflict = await _reply(client, token, 99999, 'unknown-ticket-key', 'Другой текст')
        assert conflict.status_code == 409, conflict.text
        assert error_code(conflict) == 'support.idempotency_conflict'
        assert CROSS_SECRET not in conflict.text


async def test_concurrent_reused_key_different_body_conflicts_over_http(reply_app):
    """Racing writers with one key but different bodies must conflict, not leak."""
    _, app = reply_app
    async with client_for(app) as client:
        token = await login_admin(client)
        ticket_id = await guest_ticket_id(client, token)
        path = f'/api/master-admin/support/tickets/{ticket_id}/replies'
        first, second = await asyncio.gather(
            call(client, ADMIN, 'POST', path, token=token,
                 body={'message': CROSS_SECRET, 'idempotency_key': 'http-conflict-key'}),
            call(client, ADMIN, 'POST', path, token=token,
                 body={'message': 'Второй текст', 'idempotency_key': 'http-conflict-key'}))
        assert sorted([first.status_code, second.status_code]) == [201, 409], (
            first.text, second.text)
        conflict = first if first.status_code == 409 else second
        assert error_code(conflict) == 'support.idempotency_conflict'
        assert CROSS_SECRET not in conflict.text


async def test_true_replay_after_close_still_returns_original_reply(reply_app):
    """A genuine replay keeps its idempotent result even after the ticket closes."""
    engine, app = reply_app
    with Session(engine) as db:
        ticket_id = support.add_ticket(db, 'guest', 'Обращение', NOW,
                                       reply_email='guest@example.com').id
        db.commit()
    async with client_for(app) as client:
        token = await login_admin(client)
        created = await _reply(client, token, ticket_id, 'replay-after-close', CROSS_SECRET)
        assert created.status_code == 201, created.text
        closed = await call(client, ADMIN, 'PATCH',
                            f'/api/master-admin/support/tickets/{ticket_id}',
                            token=token, body={'status': 'closed'})
        assert closed.status_code == 200
        replay = await _reply(client, token, ticket_id, 'replay-after-close', CROSS_SECRET)
        assert replay.status_code == 200, replay.text
        assert replay.json()['duplicate'] is True
        assert replay.json()['id'] == created.json()['id']
        assert replay.json()['message'] == CROSS_SECRET
        assert replay.json()['channel'] == created.json()['channel'] == 'email'
        assert 'guest@example.com' not in replay.text
