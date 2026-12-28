"""Offline provider → ASGI → SQLite. No external credentials or network."""
import asyncio
from datetime import datetime, timedelta, timezone
import hmac
import json
from secrets import token_hex
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, select, text
from sqlalchemy.orm import Session

from vs_master import billing
from vs_master.app import create_master_app
from vs_master.models import (Account, Base, BillingFulfillment, BillingOrder, Subscription,
                              SubscriptionNotification, Tariff, make_engine)

pytestmark = pytest.mark.anyio
PATH = '/api/portal/billing/1plat/callback'
HOSTS = {'my.example.org': 'portal', 'admin.example.org': 'admin', 'example.org': 'public'}
NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def engine(tmp_path):
    db_engine = make_engine(f"sqlite:///{tmp_path / 'callback.db'}")
    Base.metadata.create_all(db_engine)
    with Session(db_engine) as db, db.begin():
        db.add(Account(id=1, display_name='Test', telegram_chat_id='1', password_hash='unused',
                       email='buyer@example.org', telegram_linked_at=NOW, telegram_linked_chat_id='1'))
        db.add(Tariff(id=1, name='Стандарт', device_limit=5, term_days=30))
    try:
        yield db_engine
    finally:
        db_engine.dispose()


def client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url='https://my.example.org')


async def test_callback_closed_by_default(engine):
    app = create_master_app(engine=engine, host_roles=HOSTS)
    async with client(app) as http:
        response = await http.post(PATH, json={})
        assert response.status_code == 503
        assert response.headers['cache-control'] == 'no-store'


@pytest.fixture
def secret():
    return token_hex(32).encode()


async def test_callback_never_serves_spa_or_accepts_unscoped_requests(engine, secret, tmp_path, monkeypatch):
    (tmp_path / 'assets').mkdir()
    (tmp_path / 'index.html').write_text('portal')
    monkeypatch.setenv('VS_MASTER_STATIC_DIR', str(tmp_path))
    monkeypatch.delenv('VS_MASTER_HOST_ROLES', raising=False)
    async with client(create_master_app(engine=engine, oneplat_secret=secret)) as http:
        assert (await http.post(PATH, json={})).status_code == 503
        assert (await http.get(PATH)).status_code == 405
        assert (await http.get('/portal/')).text == 'portal'


@pytest.fixture
def payment(engine):
    order = billing.create_order(engine, account_id=1, request_key='test', code='standard', days=30, now=NOW)
    return dict(payment_id='410', guid=str(uuid4()), merchant_id=order.ref, user_id='1', status=1,
                amount=300, amount_to_pay=300, amount_to_shop=255, expired=order.valid_until.isoformat())


def signed(payment, key, **changes):
    body = payment | changes
    payload = json.dumps(body, separators=(',', ':')).encode()
    return dict(signature=hmac.digest(key, payload, 'sha256').hex(), **body)


def bind(engine, payment):
    # Stand in for a trusted invoice creation response, never a callback side effect.
    with engine.begin() as conn:
        conn.execute(text('INSERT INTO master_oneplat_bindings (order_ref, payment_id, guid) '
                          'VALUES (:merchant_id, :payment_id, :guid)'), payment)


def outcomes(db):
    return sorted(db.scalars(text('SELECT outcome FROM master_oneplat_events')))


async def test_no_unsigned_grant_or_browser_confirmation(engine, secret, payment):
    app = create_master_app(engine=engine, host_roles=HOSTS, oneplat_secret=secret, clock=lambda: NOW)
    async with client(app) as http:
        valid = signed(payment, secret)
        for host in ('admin.example.org', 'example.org'):
            assert (await http.post(f'https://{host}{PATH}', json=valid)).status_code == 404
        assert (await http.post(PATH, json=valid, headers={'Origin': 'https://my.example.org'})).status_code == 403
        assert (await http.get(PATH, params={'payment': 'success'})).status_code not in (200, 201)
        assert (await http.post(PATH, content=b'x' * 17000, headers={'Content-Type': 'application/json'})).status_code == 413
        assert (await http.post(PATH, content='x')).status_code == 415
        for body in (payment, valid | {'amount': 301}, signed(payment, token_hex(32).encode())):
            res = await http.post(PATH, json=body)
            assert res.status_code == 403
            assert payment['merchant_id'] not in res.text and valid['signature'] not in res.text
    with Session(engine) as db:
        assert outcomes(db) == []
        assert db.scalar(select(Subscription)) is None


async def test_concurrent_paid_retry_and_out_of_order(engine, secret, payment):
    bind(engine, payment)
    clock = [NOW]
    app = create_master_app(engine=engine, host_roles=HOSTS, oneplat_secret=secret, clock=lambda: clock[0])
    async with client(app) as http:
        for status in (-2, -1, 0):
            assert (await http.post(PATH, json=signed(payment, secret, status=status))).status_code == 200
        with Session(engine) as db:
            assert db.scalar(select(Subscription)) is None
        responses = await asyncio.gather(*(http.post(PATH, json=signed(payment, secret)) for _ in range(3)))
        assert [r.status_code for r in responses] == [200] * 3
        clock[0] += timedelta(days=2)
        for status in (0, 2, 1):
            assert (await http.post(PATH, json=signed(payment, secret, status=status))).status_code == 200
    with Session(engine) as db:
        assert db.scalars(select(Subscription)).one().expires_at == NOW + timedelta(days=30)
        assert db.scalars(select(BillingFulfillment)).one().charge_id == '1plat:410'
        assert db.scalars(select(SubscriptionNotification)).one().kind == 'active'
        assert outcomes(db) == ['confirmed', 'granted', 'ignored', 'ignored', 'ignored']


@pytest.mark.parametrize('case', ['unbound', 'late', 'payment_id', 'guid', 'merchant_id', 'user_id',
                                  'amount', 'closed_without_grant', 'disabled_account'])
async def test_signed_conflicts_do_not_acknowledge_or_grant(engine, secret, payment, case):
    if case != 'unbound':
        bind(engine, payment)
    if case == 'disabled_account':
        with Session(engine) as db, db.begin():
            db.get(Account, 1).status = 'disabled'
    now = NOW + billing.QUOTE_TTL if case == 'late' else NOW
    app = create_master_app(engine=engine, host_roles=HOSTS, oneplat_secret=secret, clock=lambda: now)
    replacements = {'guid': str(uuid4()), 'merchant_id': uuid4().hex, 'payment_id': '411',
                    'user_id': '2', 'amount': 299}
    if case in replacements:
        payment[case] = replacements[case]
    if case == 'closed_without_grant':
        payment['status'] = 2
    async with client(app) as http:
        for _ in range(2):
            response = await http.post(PATH, json=signed(payment, secret))
            assert response.status_code == 409
            assert payment['merchant_id'] not in response.text
    with Session(engine) as db:
        assert db.scalar(select(Subscription)) is None
        assert db.scalars(select(BillingOrder)).one().state == 'pending'
        assert outcomes(db) == ['review']


async def test_event_failure_rolls_back_grant_then_retry(engine, secret, payment):
    bind(engine, payment)
    app = create_master_app(engine=engine, host_roles=HOSTS, oneplat_secret=secret, clock=lambda: NOW)

    def fail(conn, cursor, statement, params, ctx, many):
        if statement.startswith('INSERT INTO master_oneplat_events'):
            raise RuntimeError('simulated event failure')

    async with AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False),
                           base_url='https://my.example.org') as http:
        event.listen(engine, 'before_cursor_execute', fail)
        try:
            assert (await http.post(PATH, json=signed(payment, secret))).status_code >= 500
        finally:
            event.remove(engine, 'before_cursor_execute', fail)
        with Session(engine) as db:
            assert db.scalar(select(Subscription)) is None
            assert db.scalar(select(BillingFulfillment)) is None
            assert outcomes(db) == []
        assert (await http.post(PATH, json=signed(payment, secret))).status_code == 200


async def test_paid_callback_must_not_trust_same_payment_id_with_other_details(engine, secret, payment):
    bind(engine, payment)
    app = create_master_app(engine=engine, host_roles=HOSTS, oneplat_secret=secret, clock=lambda: NOW)
    async with client(app) as http:
        assert (await http.post(PATH, json=signed(payment, secret))).status_code == 200
        for change in ({'amount': 301}, {'guid': str(uuid4())}, {'user_id': '2'}):
            assert (await http.post(PATH, json=signed(payment, secret, **change))).status_code == 409
        assert (await http.post(PATH, json=signed(payment, secret, amount_to_shop=250))).status_code == 200
    with Session(engine) as db:
        assert outcomes(db) == ['granted', 'review', 'review', 'review']
        assert db.scalars(select(Subscription)).one().expires_at == NOW + timedelta(days=30)
        assert db.scalars(select(BillingFulfillment)).one().charge_id == '1plat:410'
