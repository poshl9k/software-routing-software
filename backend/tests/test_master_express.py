"""E1-E3 offline ExpressOplata integration: real SQLite, real FastAPI, no network.

The provider client is injected exactly like the production adapter: an object
with ``test``, async ``create``/``get`` and a synchronous ``verify``. The
adapter module itself is owned by another slice and is never imported here.
"""
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from secrets import token_hex
from types import SimpleNamespace
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_master import billing, express
from vs_master.app import create_master_app
from vs_master.models import (Account, Audit, Base, BillingFulfillment, BillingOrder,
                              DeviceOp, ExpressAttempt, ExpressBinding, ExpressCheck,
                              ExpressEvent, Subscription, Tariff, make_engine)

pytestmark = pytest.mark.anyio
HOSTS = {'my.example.org': 'portal', 'admin.example.org': 'admin', 'example.org': 'public'}
PORTAL = 'https://my.example.org'
ADMIN = 'https://admin.example.org'
PREVIEW = '/api/portal/billing/preview'
ORDERS = '/api/portal/billing/orders'
LATEST = ORDERS + '/latest'
WEBHOOK = '/api/portal/billing/expressoplata/webhook'
LEDGER = '/api/master-admin/payments/expressoplata'
NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
RETURN = 'https://my.vell-serv.xyz/portal?payment=return'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


class Provider:
    """Injected adapter with the ExpressClient contract, no HTTP transport."""

    def __init__(self, token, test=False):
        self.token = token
        self.test = test
        self.calls = []
        self.gets = []
        self.invoices = {}
        self.respond = asyncio.Event()
        self.respond.set()
        self.entered = asyncio.Event()
        self.get_entered = asyncio.Event()
        self.get_gate = asyncio.Event()
        self.get_gate.set()
        self.error = None
        self.event_number = 0
        self.pay_url = None

    async def create(self, *, order_id, amount, ttl_minutes, return_url):
        self.calls.append(dict(order_id=order_id, amount=amount, ttl_minutes=ttl_minutes,
                               return_url=return_url))
        self.entered.set()
        await self.respond.wait()
        if self.error is not None:
            raise self.error
        number = len(self.calls)
        invoice_id = ('EO-TEST' if self.test else 'EO-LIVE') + f'{number:04d}'
        amount_text = express.format_cents(amount)
        invoice = {
            'id': invoice_id, 'order_id': order_id, 'status': 'open',
            'amount': amount_text, 'amount_to_pay': amount_text, 'currency': 'RUB',
            'test': self.test, 'created_at': int(NOW.timestamp()),
            'expires_at': int(NOW.timestamp()) + ttl_minutes * 60,
            'return_url': return_url,
            'pay_urls': {'sbp': self.pay_url or f'https://oplata.express/pay/?order=tok{number}&method=sbp'},
            'refund': None, 'payment_method': None, 'payment': None,
        }
        self.invoices[invoice_id] = invoice
        return invoice

    async def get(self, invoice_id):
        self.gets.append(invoice_id)
        self.get_entered.set()
        await self.get_gate.wait()
        invoice = self.invoices.get(invoice_id)
        if invoice is None:
            return {'error': {'code': 'not_found'}}
        return dict(invoice)

    def verify(self, header, body, now):
        timestamp, signatures = '', []
        for part in header.split(','):
            name, _, value = part.strip().partition('=')
            if name == 't':
                timestamp = value
            elif name == 'v1':
                signatures.append(value)
        if not timestamp.isdigit() or abs(now - int(timestamp)) > 300:
            return False
        key = hashlib.sha256(self.token.encode()).digest()
        want = hmac.new(key, timestamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
        return any(hmac.compare_digest(want, signature) for signature in signatures)

    def paid(self, invoice, *, test=None, **changes):
        self.event_number += 1
        cents = express.parse_amount(invoice['amount'])
        data = dict(id=invoice['id'], order_id=invoice['order_id'], status='paid',
                    amount=invoice['amount'], amount_to_pay=invoice['amount'], currency='RUB',
                    payment_method='sbp', refund=None,
                    payment=dict(method='sbp', paid_cents=cents, paid_currency='RUB'))
        data.update(changes.pop('data', {}))
        event = dict(id=f'evt_{self.event_number:06d}', type='invoice.paid',
                     created=int(NOW.timestamp()), test=self.test if test is None else test,
                     data=data)
        event.update(changes)
        return event

    def signed(self, event, *, token=None, timestamp=None):
        body = json.dumps(event, separators=(',', ':')).encode()
        at = int(NOW.timestamp()) if timestamp is None else timestamp
        key = hashlib.sha256((token or self.token).encode()).digest()
        signature = hmac.new(key, str(at).encode() + b'.' + body, hashlib.sha256).hexdigest()
        return body, {'ExpressOplata-Signature': f't={at},v1={signature}',
                      'ExpressOplata-Event-Id': event['id'], 'Content-Type': 'application/json'}

    def mark_paid(self, invoice, *, paid_cents=None, **changes):
        value = dict(self.invoices[invoice['id']])
        value.update(status='paid', payment_method='sbp',
                     payment=dict(method='sbp', paid_cents=paid_cents or express.parse_amount(value['amount']),
                                  paid_currency='RUB'))
        value.update(changes)
        self.invoices[invoice['id']] = value
        return value


def purchase(**changes):
    return dict(code='standard', days=30, request_key=str(uuid4()), expected_due=30000) | changes


def connect(app, base=PORTAL):
    return AsyncClient(transport=ASGITransport(app=app), base_url=base)


async def login(client, rig, username='buyer'):
    response = await client.post('/api/portal/login', json={'username': username, 'password': rig.password})
    assert response.status_code == 200


async def operator(rig):
    client = connect(rig.app, ADMIN)
    assert (await client.post('/api/admin/setup', json={'password': rig.password})).status_code == 201
    assert (await client.post('/api/admin/login', json={'username': 'admin',
                                                        'password': rig.password})).status_code == 200
    return client


@pytest.fixture
async def rig(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'express.db'}")
    Base.metadata.create_all(engine)
    live, test = Provider('eo_live_secret', False), Provider('eo_test_secret', True)
    clock = [NOW]
    app = create_master_app(engine=engine, clock=lambda: clock[0], host_roles=HOSTS,
                            express_client=live, express_test_client=test)
    password = token_hex(16)
    hashed = app.state.portal_auth.hasher.hash(password)
    with Session(engine) as db, db.begin():
        for number, name in enumerate(('buyer', 'other'), 1):
            db.add(Account(id=number, display_name=name, telegram_chat_id=str(number),
                           password_hash=hashed, email=f'{name}@example.org'))
        db.add(Tariff(id=1, name='Стандарт', device_limit=5, term_days=30))
        db.add(Tariff(id=2, name='Семейный', device_limit=10, term_days=30))
        db.add(Tariff(id=3, name='Личный', device_limit=2, term_days=30))
    http = connect(app)
    await login(http, SimpleNamespace(password=password))
    try:
        yield SimpleNamespace(http=http, app=app, engine=engine, clock=clock, live=live, test=test,
                              password=password)
    finally:
        await http.aclose()
        engine.dispose()


async def express_order(rig, *, test=False, **changes):
    response = await rig.http.post(ORDERS, json=purchase(provider='expressoplata', test=test, **changes))
    assert response.status_code == 200, response.text
    return response.json()


async def deliver(rig, event, *, provider=None, token=None, timestamp=None, headers=None, body=None):
    provider = provider or rig.live
    data, signed = provider.signed(event, token=token, timestamp=timestamp)
    if headers is not None:
        signed = headers
    if body is not None:
        data = body
    return await rig.http.post(WEBHOOK, content=data, headers=signed)


async def reconcile(rig, *, limit=10):
    return await express.reconcile_once(rig.app.state, limit=limit)


async def test_default_off_and_provider_isolation(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'off.db'}")
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine, clock=lambda: NOW, host_roles=HOSTS)
    http = connect(app)
    assert (await http.get(LATEST)).status_code == 401
    password = token_hex(16)
    hashed = app.state.portal_auth.hasher.hash(password)
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, display_name='buyer', telegram_chat_id='1', password_hash=hashed,
                       email='buyer@example.org'))
        db.add(Tariff(id=1, name='Стандарт', device_limit=5, term_days=30))
    await login(http, SimpleNamespace(password=password))
    preview = (await http.get(PREVIEW)).json()
    assert preview['checkout_enabled'] is False and 'provider' not in preview
    assert 'test' not in preview
    old = await http.post(ORDERS, json=purchase())
    assert old.status_code == 503
    assert (await http.post(ORDERS, json=purchase(provider='expressoplata', test=True))).status_code == 503
    assert (await http.get(WEBHOOK)).status_code == 405
    assert (await http.post(WEBHOOK, content=b'{}', headers={'Content-Type': 'application/json'})).status_code == 503
    admin = await operator(SimpleNamespace(app=app, password=password))
    assert (await admin.get(LEDGER)).json() == {'items': []}
    with Session(engine) as db:
        assert db.scalar(select(BillingOrder)) is None
    await http.aclose()
    await admin.aclose()
    engine.dispose()


async def test_preview_and_checkout_contract_without_cents_rounding(rig):
    preview = (await rig.http.get(PREVIEW)).json()
    assert preview['checkout_enabled'] is True
    assert preview['provider'] == 'expressoplata' and preview['test'] is False
    body = purchase(provider='expressoplata')
    response = await rig.http.post(ORDERS, json=body)
    assert response.status_code == 200, response.text
    row = response.json()
    assert set(row) == {'name', 'ref', 'due', 'days', 'currency', 'state', 'created_at',
                        'valid_until', 'payment_url', 'provider', 'test'}
    assert row['provider'] == 'expressoplata' and row['test'] is False
    assert row['state'] == 'pending' and row['due'] == 30000
    assert row['payment_url'].startswith('https://oplata.express/pay/?order=')
    assert rig.live.calls == [dict(order_id=row['ref'], amount=30000, ttl_minutes=14,
                                   return_url=RETURN)]
    # Both modes are configured, but the still-open live order blocks a new one.
    assert (await rig.http.post(ORDERS, json=purchase(provider='expressoplata', test=True))).status_code == 409
    assert (await rig.http.post(ORDERS, json=body)).json() == row
    assert len(rig.live.calls) == 1
    assert (await rig.http.post(ORDERS, json=purchase(provider='expressoplata'))).status_code == 409
    updated = (await rig.http.get(PREVIEW)).json()
    assert updated['order'] == row and updated['provider'] == 'expressoplata'
    assert (await rig.http.get(LATEST)).json() == {'order': row}


# URLs the old local validator accepted but the canonical rule rejects:
# wrong path, wrong/missing method, or a duplicated method parameter.
WEAK_PAY_URLS = (
    'https://oplata.express/pay/extra?order=tok&method=sbp',
    'https://oplata.express/pay/?order=tok&method=crypto',
    'https://oplata.express/pay/?order=tok',
    'https://oplata.express/pay/?order=tok&method=sbp&method=sbp',
    'https://oplata.express/pay/?order=tok&method=sbp&method=crypto',
)


@pytest.mark.parametrize('url', WEAK_PAY_URLS)
async def test_weak_pay_url_is_never_stored_or_issued(rig, url):
    rig.live.pay_url = url
    row = await express_order(rig)
    assert row['state'] == 'review'
    assert row['payment_url'] is None
    with Session(rig.engine) as db:
        assert db.scalar(select(ExpressBinding)) is None
        assert db.get(ExpressAttempt, row['ref']).reason == 'sbp_unavailable'
    assert (await http_get_order(rig))['payment_url'] is None


async def test_stored_weak_link_is_never_reissued(rig):
    row = await express_order(rig)
    assert row['payment_url'] is not None
    with Session(rig.engine) as db, db.begin():
        db.get(ExpressBinding, row['ref']).pay_url = (
            'https://oplata.express/pay/?order=tok&method=sbp&method=sbp')
    issued = await http_get_order(rig)
    assert issued['state'] == 'pending'
    assert issued['payment_url'] is None


async def test_fractional_upgrade_keeps_exact_kopeks(rig):
    paid = billing.create_order(rig.engine, account_id=1, request_key='paid', code='standard',
                                days=30, now=NOW)
    billing.confirm_payment(rig.engine, ref=paid.ref, account_id=1, amount=paid.due, currency='RUB',
                            charge_id='test:prior', now=NOW)
    rig.clock[0] += timedelta(minutes=10)
    offers = (await rig.http.get(PREVIEW)).json()['offers']
    due = next(item['quote']['due'] for item in offers if item['code'] == 'family' and item['days'] == 30)
    assert due % 100
    row = await express_order(rig, code='family', expected_due=due)
    assert row['due'] == due
    assert rig.live.calls[0]['amount'] == due
    assert rig.live.invoices['EO-LIVE0001']['amount'] == f'{due // 100}.{due % 100:02d}'
    with Session(rig.engine) as db:
        assert db.get(BillingOrder, row['ref']).due == due
        assert db.scalar(select(ExpressBinding)) is not None


async def test_duplicate_while_provider_waits_does_not_hold_write_lock(rig):
    rig.live.respond.clear()
    body = purchase(provider='expressoplata')
    request = asyncio.create_task(rig.http.post(ORDERS, json=body))
    try:
        await asyncio.wait_for(rig.live.entered.wait(), 3)
        first = (await asyncio.wait_for(rig.http.get(LATEST), 3)).json()['order']
        assert first['state'] == 'creating' and first['payment_url'] is None
        assert first['provider'] == 'expressoplata' and first['test'] is False
        assert (await asyncio.wait_for(rig.http.post(ORDERS, json=body), 3)).json() == first
        assert (await asyncio.wait_for(rig.http.post(ORDERS, json=purchase(provider='expressoplata')), 3)).status_code == 409
        assert len(rig.live.calls) == 1
    finally:
        rig.live.respond.set()
        response = await request
    assert response.json()['state'] == 'pending'
    assert len(rig.live.calls) == 1


async def test_lost_create_reply_never_reopens_invoice(rig):
    rig.live.error = TimeoutError()
    body = purchase(provider='expressoplata')
    row = (await rig.http.post(ORDERS, json=body)).json()
    assert row['state'] == 'review' and row['payment_url'] is None
    with Session(rig.engine) as db:
        assert db.scalar(select(ExpressBinding)) is None
        assert db.get(ExpressAttempt, row['ref']).reason == 'invoice_timeout'
    rig.clock[0] += timedelta(days=1)
    assert (await rig.http.post(ORDERS, json=body)).json() == row
    assert (await rig.http.post(ORDERS, json=purchase(provider='expressoplata'))).status_code == 409
    assert len(rig.live.calls) == 1


@pytest.mark.parametrize('case', ['modified_body', 'stale_time', 'wrong_key', 'test_signed_as_live',
                                   'event_id_mismatch', 'not_json', 'oversized'])
async def test_webhook_rejects_untrusted_input(rig, case):
    row = await express_order(rig)
    invoice = rig.live.invoices['EO-LIVE0001']
    event = rig.live.paid(invoice, order_id=row['ref'])
    body, headers = rig.live.signed(event)
    if case == 'modified_body':
        data = json.loads(body)
        data['data']['amount'] = '1.00'
        body = json.dumps(data, separators=(',', ':')).encode()
    elif case == 'stale_time':
        body, headers = rig.live.signed(event, timestamp=int(NOW.timestamp()) - 901)
    elif case == 'wrong_key':
        body, headers = rig.live.signed(event, token='other-token')
    elif case == 'test_signed_as_live':
        event['test'] = True
        body, headers = rig.live.signed(event)
    elif case == 'event_id_mismatch':
        headers = dict(headers, **{'ExpressOplata-Event-Id': 'evt_other'})
    elif case == 'not_json':
        body = b'not json'
    elif case == 'oversized':
        body = body + b' ' * (express.MAX_BODY + 1)
    response = await rig.http.post(WEBHOOK, content=body, headers=headers)
    assert response.status_code in (400, 403, 413)
    with Session(rig.engine) as db:
        assert db.scalar(select(ExpressEvent)) is None
        assert db.scalar(select(Subscription)) is None
    assert (await http_get_order(rig))['state'] == 'pending'


async def http_get_order(rig):
    return (await rig.http.get(LATEST)).json()['order']


async def test_live_webhook_get_verification_and_one_grant(rig):
    row = await express_order(rig)
    invoice = rig.live.invoices['EO-LIVE0001']
    rig.live.mark_paid(invoice)
    event = rig.live.paid(invoice, order_id=row['ref'])
    assert (await deliver(rig, event)).status_code == 200
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
        stored, = db.scalars(select(ExpressEvent)).all()
        assert stored.outcome == 'pending' and stored.status == 'pending'
        assert stored.invoice_id == invoice['id'] and stored.order_ref == row['ref']
    result = await reconcile(rig)
    assert result['processed'] == 1
    with Session(rig.engine) as db:
        subscription = db.scalars(select(Subscription)).one()
        assert subscription.expires_at == NOW + timedelta(days=30)
        assert db.scalar(select(BillingFulfillment)).charge_id == f'express:{invoice["id"]}'
        assert db.scalar(select(DeviceOp)) is None
        assert db.get(ExpressEvent, event['id']).outcome == 'granted'
        assert db.get(ExpressEvent, event['id']).status == 'done'
    assert (await deliver(rig, event)).status_code == 200
    duplicate = rig.live.paid(invoice, order_id=row['ref'])
    assert (await deliver(rig, duplicate)).status_code == 200
    await reconcile(rig)
    with Session(rig.engine) as db:
        assert len(db.scalars(select(Subscription)).all()) == 1
        assert len(db.scalars(select(BillingFulfillment)).all()) == 1
        assert db.get(ExpressEvent, duplicate['id']).outcome == 'confirmed'
    assert (await http_get_order(rig))['state'] == 'paid'
    assert rig.live.gets.count(invoice['id']) >= 2


async def test_early_webhook_waits_for_trusted_binding(rig):
    rig.live.respond.clear()
    request = asyncio.create_task(rig.http.post(ORDERS, json=purchase(provider='expressoplata')))
    await asyncio.wait_for(rig.live.entered.wait(), 3)
    ref = rig.live.calls[0]['order_id']
    rig.live.invoices['EO-LIVE0001'] = dict(
        id='EO-LIVE0001', order_id=ref, status='paid', amount='300.00', currency='RUB',
        test=False, payment_method='sbp', refund=None,
        payment=dict(method='sbp', paid_cents=30000, paid_currency='RUB'))
    event = rig.live.paid(rig.live.invoices['EO-LIVE0001'], order_id=ref)
    assert (await deliver(rig, event)).status_code == 200
    rig.live.respond.set()
    row = (await request).json()
    assert row['state'] == 'pending' and row['provider'] == 'expressoplata'
    # The real create response overwrites the fake invoice object; settle on it.
    rig.live.mark_paid(rig.live.invoices['EO-LIVE0001'])
    await reconcile(rig)
    with Session(rig.engine) as db:
        assert db.scalars(select(Subscription)).one()
        assert db.get(ExpressEvent, event['id']).outcome == 'granted'


@pytest.mark.parametrize('case', ['amount', 'currency', 'mode', 'method', 'refund', 'foreign_order', 'short_payment'])
async def test_mismatched_paid_event_is_reviewed_without_grant(rig, case):
    row = await express_order(rig)
    invoice = rig.live.invoices['EO-LIVE0001']
    rig.live.mark_paid(invoice)
    changes = {}
    if case == 'amount':
        changes = {'data': {'amount': '299.00'}}
    elif case == 'currency':
        changes = {'data': {'currency': 'USD'}}
    elif case == 'mode':
        changes = {'test': True}
    elif case == 'method':
        changes = {'data': {'payment_method': 'crypto'}}
    elif case == 'refund':
        changes = {'data': {'refund': {'id': 'rfd_1', 'status': 'succeeded'}}}
    elif case == 'foreign_order':
        changes = {'data': {'order_id': 'another-order'}}
    elif case == 'short_payment':
        changes = {'data': {'payment': {'method': 'sbp', 'paid_cents': 29999, 'paid_currency': 'RUB'}}}
    event = rig.live.paid(invoice, order_id=row['ref'], **changes)
    provider = rig.test if case == 'mode' else rig.live
    assert (await deliver(rig, event, provider=provider)).status_code == 200
    await reconcile(rig)
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
        assert db.scalar(select(BillingFulfillment)) is None
        stored = db.scalar(select(ExpressEvent))
        assert stored.outcome == ('ignored' if case == 'mode' else 'review')
    assert (await http_get_order(rig))['state'] in ('pending', 'review')


async def test_periodic_get_reconciles_and_expired_invoice_is_not_paid(rig):
    row = await express_order(rig)
    rig.clock[0] += timedelta(seconds=90)
    assert (await reconcile(rig))['checked'] == 1
    assert rig.live.gets == ['EO-LIVE0001']
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
        check = db.scalar(select(ExpressCheck))
        assert check.state == 'pending' and check.attempts == 1
    invoice = rig.live.mark_paid(rig.live.invoices['EO-LIVE0001'])
    rig.clock[0] += timedelta(minutes=6)
    assert (await reconcile(rig))['granted'] == 1
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)).expires_at == rig.clock[0] + timedelta(days=30)
        assert db.scalar(select(ExpressCheck)).state == 'done'
    other = await express_order(rig)
    rig.clock[0] += timedelta(hours=2)
    rig.live.invoices['EO-LIVE0002']['status'] = 'expired'
    await reconcile(rig)
    with Session(rig.engine) as db:
        assert db.get(ExpressCheck, other['ref']).state == 'done'
        assert db.get(ExpressCheck, row['ref']).state == 'done'
        assert len(db.scalars(select(BillingFulfillment)).all()) == 1


async def test_reconciliation_yields_to_event_loop(rig):
    await express_order(rig)
    rig.clock[0] += timedelta(seconds=90)
    rig.live.invoices['EO-LIVE0001']['status'] = 'paid'
    rig.live.invoices['EO-LIVE0001']['payment_method'] = 'sbp'
    rig.live.invoices['EO-LIVE0001']['payment'] = dict(method='sbp', paid_cents=30000, paid_currency='RUB')
    rig.live.get_gate.clear()
    task = asyncio.create_task(reconcile(rig))
    await asyncio.wait_for(rig.live.get_entered.wait(), 3)
    assert (await asyncio.wait_for(rig.http.get(LATEST), 3)).status_code == 200
    assert not task.done()
    rig.live.get_gate.set()
    await task
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is not None


async def test_test_mode_is_journal_only(rig):
    preview = (await rig.http.get(PREVIEW)).json()
    assert preview['provider'] == 'expressoplata' and preview['test'] is False
    row = await express_order(rig, test=True)
    assert row['test'] is True and row['provider'] == 'expressoplata'
    assert rig.test.calls[0]['order_id'] == row['ref']
    assert not rig.live.calls
    rig.test.mark_paid(rig.test.invoices['EO-TEST0001'])
    event = rig.test.paid(rig.test.invoices['EO-TEST0001'], order_id=row['ref'])
    assert (await deliver(rig, event, provider=rig.test)).status_code == 200
    rig.clock[0] += timedelta(seconds=90)
    await reconcile(rig)
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
        assert db.scalar(select(BillingFulfillment)) is None
        assert db.scalar(select(DeviceOp)) is None
        stored = db.scalar(select(ExpressEvent))
        assert stored.test is True and stored.outcome == 'ignored' and stored.status == 'done'
        assert db.get(ExpressCheck, row['ref']).state == 'done'
    assert (await http_get_order(rig))['state'] == 'paid'
    admin = await operator(rig)
    items = (await admin.get(LEDGER)).json()['items']
    assert items == [dict(ref=row['ref'], state='paid', amount=30000, test=True)]
    await admin.aclose()


async def test_webhook_test_event_is_journal_only(rig):
    event = dict(id='evt_webhook_check', type='webhook.test', created=int(NOW.timestamp()), test=True,
                 data={'project_id': 'prj_1', 'message': 'ping'})
    assert (await deliver(rig, event, provider=rig.test)).status_code == 200
    with Session(rig.engine) as db:
        stored = db.get(ExpressEvent, 'evt_webhook_check')
        assert stored is not None and stored.outcome == 'ignored' and stored.status == 'done'
        assert db.scalar(select(Subscription)) is None
        assert db.scalar(select(ExpressCheck)) is None


async def test_refund_event_only_flags_review(rig):
    row = await express_order(rig)
    invoice = rig.live.invoices['EO-LIVE0001']
    rig.live.mark_paid(invoice)
    assert (await deliver(rig, rig.live.paid(invoice, order_id=row['ref']))).status_code == 200
    rig.clock[0] += timedelta(seconds=90)
    await reconcile(rig)
    refund = dict(id='evt_refund_1', type='refund.succeeded', created=int(NOW.timestamp()),
                  test=False, data={'id': 'rfd_1', 'invoice_id': invoice['id'],
                                    'status': 'succeeded'})
    assert (await deliver(rig, refund)).status_code == 200
    await reconcile(rig)
    with Session(rig.engine) as db:
        assert db.scalars(select(Subscription)).one()
        assert db.get(ExpressEvent, 'evt_refund_1').outcome == 'review'
        assert db.scalar(select(BillingFulfillment)) is not None


async def test_admin_ledger_shape_and_isolation(rig):
    row = await express_order(rig)
    admin = await operator(rig)
    assert (await rig.http.get(LEDGER)).status_code == 404
    assert (await connect(rig.app, ADMIN).get(LEDGER)).status_code == 401
    assert (await admin.get('/api/master-admin/payments/1plat')).json()['items'] == []
    items = (await admin.get(LEDGER)).json()['items']
    assert items == [dict(ref=row['ref'], state='pending', amount=30000, test=False)]
    assert 'buyer@example.org' not in str(items)
    assert 'EO-LIVE0001' not in str(items)
    assert 'pay/?order=' not in str(items)
    await admin.aclose()


async def test_webhook_database_failure_is_never_acknowledged(rig):
    await express_order(rig)
    invoice = rig.live.invoices['EO-LIVE0001']
    event = rig.live.paid(invoice, order_id=(await http_get_order(rig))['ref'])
    body, headers = rig.live.signed(event)
    with rig.engine.begin() as connection:
        connection.execute(text("CREATE TRIGGER reject_express_event BEFORE INSERT ON master_express_events "
                                "BEGIN SELECT RAISE(ABORT,'no database'); END"))
    try:
        async with AsyncClient(transport=ASGITransport(app=rig.app, raise_app_exceptions=False),
                               base_url=PORTAL) as client:
            assert (await client.post(WEBHOOK, content=body, headers=headers)).status_code == 500
    finally:
        with rig.engine.begin() as connection:
            connection.execute(text('DROP TRIGGER reject_express_event'))
    with Session(rig.engine) as db:
        assert db.scalar(select(ExpressEvent)) is None
        assert db.scalar(select(Subscription)) is None

async def test_real_adapter_with_mock_transport_accepts_kopeks_and_signature(rig):
    """Integration with the shipped ExpressClient, still fully offline."""
    import httpx
    from vs_master.express_client import ExpressClient

    token = 'eo_live_offline_only'
    captured = []
    state = {}

    async def transport(request):
        path = request.url.path
        if path == '/v1/invoices' and request.method == 'POST':
            payload = json.loads(request.content)
            captured.append(payload)
            amount = express.format_cents(express.parse_amount(payload['amount']))
            state['invoice'] = {
                'id': 'EO-LIVE9001', 'order_id': payload['order_id'], 'status': 'open',
                'amount': amount, 'amount_to_pay': amount, 'currency': 'RUB', 'test': False,
                'pay_urls': {'sbp': 'https://oplata.express/pay/?order=offline&method=sbp'},
                'return_url': payload['return_url'], 'refund': None,
                'payment_method': None, 'payment': None, 'created_at': int(NOW.timestamp()),
                'expires_at': int(NOW.timestamp()) + payload['ttl_minutes'] * 60,
            }
            return httpx.Response(201, json=state['invoice'])
        if path.startswith('/v1/invoices/') and request.method == 'GET':
            return httpx.Response(200, json=state['invoice'])
        return httpx.Response(405)

    client = ExpressClient(token, test=False, transport=httpx.MockTransport(transport))
    app = create_master_app(engine=rig.engine, clock=lambda: NOW, host_roles=HOSTS,
                            express_client=client)
    async with connect(app) as http:
        await login(http, rig)
        row = (await http.post(ORDERS, json=purchase(provider='expressoplata'))).json()
        assert row['state'] == 'pending' and row['payment_url'].startswith('https://oplata.express/pay/')
        assert captured == [dict(amount='300.00', currency='RUB', order_id=row['ref'],
                                 ttl_minutes=14, return_url=RETURN)]
        invoice = dict(state['invoice'], status='paid', payment_method='sbp',
                       payment={'method': 'sbp', 'paid_cents': 30000, 'paid_currency': 'RUB'})
        state['invoice'] = invoice
        cents = express.parse_amount(invoice['amount'])
        event = dict(id='evt_offline_1', type='invoice.paid', created=int(NOW.timestamp()),
                     test=False, data={key: invoice[key] for key in
                                       ('id', 'order_id', 'status', 'amount', 'currency',
                                        'payment_method', 'refund', 'payment')})
        body = json.dumps(event, separators=(',', ':')).encode()
        timestamp = int(NOW.timestamp())
        key = hashlib.sha256(token.encode()).digest()
        signature = hmac.new(key, str(timestamp).encode() + b'.' + body, hashlib.sha256).hexdigest()
        headers = {'Content-Type': 'application/json',
                   'ExpressOplata-Signature': f't={timestamp},v1={signature}',
                   'ExpressOplata-Event-Id': event['id']}
        assert (await http.post(WEBHOOK, content=body, headers=headers)).status_code == 200
        result = await express.reconcile_once(app.state)
        assert result['granted'] == 1
        with Session(rig.engine) as db:
            assert db.scalars(select(Subscription)).one()
            assert db.scalar(select(BillingFulfillment)).charge_id == 'express:EO-LIVE9001'

async def test_every_catalogue_price_uses_exact_kopeks(rig):
    from vs_master.pricing import CATALOG

    for offer in CATALOG:
        row = await express_order(rig, code=offer.code, days=offer.days,
                                  expected_due=offer.price)
        assert row['due'] == offer.price
        assert rig.live.calls[-1]['amount'] == offer.price
        assert next(reversed(rig.live.invoices.values()))['amount'] == (
            f'{offer.price // 100}.{offer.price % 100:02d}')
        # Close this reservation without granting so the next price can start.
        with Session(rig.engine) as db, db.begin():
            db.get(BillingOrder, row['ref']).state = 'expired'
            db.get(ExpressCheck, row['ref']).state = 'done'
