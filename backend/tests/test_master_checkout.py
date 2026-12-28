"""Offline checkout: real sessions, durable SQLite, deliberately no network."""
import asyncio
from datetime import datetime, timedelta, timezone
import hmac
import json
from secrets import token_hex
from types import SimpleNamespace
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_master import billing, support
from vs_master.app import create_master_app
from vs_master.models import (Account, Audit, Base, BillingOrder, OnePlatBinding, OnePlatEvent,
                              Subscription, SupportTicket, Tariff, make_engine)

pytestmark = pytest.mark.anyio
HOSTS = {'my.example.org': 'portal', 'admin.example.org': 'admin', 'example.org': 'public'}
PORTAL = 'https://my.example.org'
ADMIN = 'https://admin.example.org'
PREVIEW = '/api/portal/billing/preview'
ORDERS = '/api/portal/billing/orders'
LATEST = ORDERS + '/latest'
CALLBACK = '/api/portal/billing/1plat/callback'
LEDGER = '/api/master-admin/payments/1plat'
NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)


@pytest.fixture
def anyio_backend():
    return 'asyncio'


class Provider:
    def __init__(self):
        self.secret = token_hex(32).encode()
        self.calls = []
        self.guid = str(uuid4())
        self.respond = asyncio.Event()
        self.respond.set()
        self.entered = asyncio.Event()
        self.error = None

    async def create(self, **fields):
        self.calls.append(fields)
        self.entered.set()
        await self.respond.wait()
        if self.error:
            raise self.error
        return SimpleNamespace(payment_id='410', guid=self.guid)

    def signed(self, ref, **changes):
        data = dict(payment_id='410', guid=self.guid, merchant_id=ref, user_id='1', amount=300, status=1)
        data.update(changes)
        payload = json.dumps(data, separators=(',', ':')).encode()
        return dict(signature=hmac.digest(self.secret, payload, 'sha256').hex(), **data)


def purchase(**changes):
    return dict(code='standard', days=30, request_key=str(uuid4()), expected_due=30000) | changes


def connect(app, base=PORTAL):
    return AsyncClient(transport=ASGITransport(app=app), base_url=base)


async def login(client, rig, username='buyer'):
    response = await client.post('/api/portal/login', json={'username': username, 'password': rig.password})
    assert response.status_code == 200


@pytest.fixture
async def rig(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'checkout.db'}")
    Base.metadata.create_all(engine)
    provider = Provider()
    clock = [NOW]
    app = create_master_app(engine=engine, clock=lambda: clock[0], host_roles=HOSTS)
    password = token_hex(16)
    hashed = app.state.portal_auth.hasher.hash(password)
    with Session(engine) as db, db.begin():
        for i, name in enumerate(('buyer', 'other'), 1):
            db.add(Account(id=i, display_name=name, telegram_chat_id=str(i), password_hash=hashed,
                           email=f'{name}@example.org'))
        db.add(Tariff(id=1, name='Стандарт', device_limit=5, term_days=30))
        db.add(Tariff(id=2, name='Семейный', device_limit=10, term_days=30))
    try:
        async with connect(app) as http:
            yield SimpleNamespace(http=http, app=app, engine=engine, clock=clock, provider=provider,
                                  password=password)
    finally:
        engine.dispose()


async def enabled(rig):
    app = create_master_app(engine=rig.engine, clock=lambda: rig.clock[0], host_roles=HOSTS,
                            oneplat_client=rig.provider)
    http = connect(app)
    await login(http, rig)
    return http


async def test_off_by_default_and_private(rig):
    assert (await rig.http.get(LATEST)).status_code == 401
    assert (await rig.http.post(ORDERS, json=purchase())).status_code == 401
    await login(rig.http, rig)
    assert (await rig.http.get(PREVIEW)).json()['checkout_enabled'] is False
    assert (await rig.http.post(ORDERS, json=purchase())).status_code == 503
    for host in (ADMIN, 'https://example.org'):
        assert (await rig.http.post(host + ORDERS, json=purchase())).status_code == 404
        assert (await rig.http.get(host + LATEST)).status_code == 404
    with Session(rig.engine) as db:
        assert db.scalar(select(BillingOrder)) is None


async def test_invoice_callback_and_private_status(rig):
    http = await enabled(rig)
    body = purchase()
    preview = (await http.get(PREVIEW)).json()
    assert preview['checkout_enabled'] and preview['order'] is None
    res = await http.post(ORDERS, json=body)
    assert res.status_code == 200 and res.headers['cache-control'] == 'no-store'
    row = res.json()
    assert set(row) == {'name','ref','due','days','currency','state','created_at','valid_until','payment_url'}
    assert row['state'] == 'pending' and row['due'] == 30000
    assert row['payment_url'] == 'https://pay.1plat.cash/pay/' + rig.provider.guid
    assert (await http.post(ORDERS, json=body)).json() == row
    assert (await http.get(PREVIEW)).json()['order'] == row
    assert (await http.get(LATEST)).json() == {'order': row}
    assert rig.provider.calls == [dict(ref=row['ref'], account_id=1, amount_rub=300, email='buyer@example.org')]
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
        assert db.get(OnePlatBinding, row['ref']).guid == rig.provider.guid
    async with connect(rig.app) as other:
        await login(other, rig, 'other')
        assert (await other.get(LATEST + '?account_id=1')).json() == {'order': None}
        assert (await other.get(PREVIEW)).json()['order'] is None
    assert (await http.post(CALLBACK, json=rig.provider.signed(row['ref']))).status_code == 200
    paid = (await http.get(LATEST)).json()['order']
    assert paid['state'] == 'paid' and paid['payment_url'] is None
    assert (await http.post(ORDERS, json=body)).json() == paid
    assert len(rig.provider.calls) == 1
    await http.aclose()


async def test_duplicate_while_provider_waits_does_not_hold_lock(rig):
    http = await enabled(rig)
    body = purchase()
    rig.provider.respond.clear()
    request = asyncio.create_task(http.post(ORDERS, json=body))
    try:
        await asyncio.wait_for(rig.provider.entered.wait(), 3)
        first = (await http.get(LATEST)).json()['order']
        assert first['state'] == 'creating' and first['payment_url'] is None
        assert (await asyncio.wait_for(http.post(ORDERS, json=body), 3)).json() == first
        assert (await http.post(ORDERS, json=purchase())).status_code == 409
        assert len(rig.provider.calls) == 1
    finally:
        rig.provider.respond.set()
        response = await request
        await http.aclose()
    assert response.json()['state'] == 'pending'


async def test_lost_response_stays_for_review_even_after_reopen_and_expiry(rig):
    http = await enabled(rig)
    body = purchase()
    rig.provider.error = TimeoutError()
    row = (await http.post(ORDERS, json=body)).json()
    assert row['state'] == 'review' and row['payment_url'] is None
    await http.aclose()
    rig.engine.dispose()
    rig.clock[0] += timedelta(days=1)
    other = await enabled(rig)
    assert (await other.get(LATEST)).json()['order'] == row
    assert (await other.post(ORDERS, json=body)).json() == row
    assert (await other.post(ORDERS, json=purchase())).status_code == 409
    assert len(rig.provider.calls) == 1
    await other.aclose()


@pytest.mark.parametrize('status,expected', [(-1, 'pending'), (0, 'pending'), (1, 'review')])
async def test_callback_before_binding_never_grants_or_blocks_a_draft(rig, status, expected):
    http = await enabled(rig)
    rig.provider.respond.clear()
    request = asyncio.create_task(http.post(ORDERS, json=purchase()))
    try:
        await asyncio.wait_for(rig.provider.entered.wait(), 3)
        ref = rig.provider.calls[0]['ref']
        reply = await http.post(CALLBACK, json=rig.provider.signed(ref, status=status))
    finally:
        rig.provider.respond.set()
        result = await request
    assert reply.status_code == (409 if status == 1 else 200)
    assert result.json()['state'] == expected
    assert bool(result.json()['payment_url']) == (status != 1)
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
    await http.aclose()


async def test_interrupted_request_becomes_review_not_another_invoice(rig):
    http = await enabled(rig)
    rig.provider.respond.clear()
    body = purchase()
    request = asyncio.create_task(http.post(ORDERS, json=body))
    await asyncio.wait_for(rig.provider.entered.wait(), 3)
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request
    rig.provider.respond.set()
    rig.clock[0] += timedelta(minutes=2)
    assert (await http.get(LATEST)).json()['order']['state'] == 'review'
    assert (await http.post(ORDERS, json=body)).json()['state'] == 'review'
    assert (await http.post(ORDERS, json=purchase())).status_code == 409
    assert len(rig.provider.calls) == 1
    await http.aclose()


async def test_fractional_upgrade_not_rounded_and_no_order_reserved(rig):
    http = await enabled(rig)
    row = billing.create_order(rig.engine, account_id=1, request_key='paid', code='standard', days=30, now=NOW)
    billing.confirm_payment(rig.engine, ref=row.ref, account_id=1, amount=row.due, currency='RUB',
                            charge_id='test:prior', now=NOW)
    rig.clock[0] += timedelta(minutes=10)
    offers = (await http.get(PREVIEW)).json()['offers']
    due = next(v['quote']['due'] for v in offers if v['code'] == 'family' and v['days'] == 30)
    assert due % 100 != 0
    response = await http.post(ORDERS, json=purchase(code='family', expected_due=due))
    assert response.status_code == 409 and response.json()['error']['code'] == 'billing.fractional'
    assert not rig.provider.calls
    with Session(rig.engine) as db:
        assert db.scalars(select(BillingOrder)).one().ref == row.ref
    await http.aclose()


async def test_server_checks_quote_before_invoice_and_requires_confirmed_email(rig):
    http = await enabled(rig)
    assert (await http.post(ORDERS, json=purchase(account_id=2))).status_code == 422
    assert (await http.post(ORDERS, json=purchase(expected_due=True))).status_code == 422
    assert (await http.post(ORDERS, json=purchase(), headers={'origin':'https://example.org'})).status_code == 403
    r = await http.post(ORDERS, json=purchase(expected_due=100))
    assert r.status_code == 409 and r.json()['error']['code'] == 'billing.price_changed'
    with Session(rig.engine) as db, db.begin():
        assert db.scalar(select(BillingOrder)) is None
        db.get(Account, 1).email = None
    assert (await http.post(ORDERS, json=purchase())).status_code == 409
    assert not rig.provider.calls
    await http.aclose()


async def test_expired_bound_order_has_no_payment_link(rig):
    http = await enabled(rig)
    body = purchase()
    ref = (await http.post(ORDERS, json=body)).json()['ref']
    rig.clock[0] += billing.QUOTE_TTL
    row = (await http.get(LATEST)).json()['order']
    assert row['state'] == 'expired' and row['payment_url'] is None
    assert (await http.post(ORDERS, json=body)).json() == row
    assert (await http.post(CALLBACK, json=rig.provider.signed(ref))).status_code == 409
    assert (await http.get(LATEST)).json()['order']['state'] == 'review'
    assert (await http.post(ORDERS, json=purchase())).status_code == 409
    assert len(rig.provider.calls) == 1
    await http.aclose()


async def test_admin_reconciliation_and_orphan_redacted(rig):
    http = await enabled(rig)
    assert (await http.get(LEDGER)).status_code == 404
    row = (await http.post(ORDERS, json=purchase())).json()
    assert (await http.post(CALLBACK, json=rig.provider.signed(row['ref']))).status_code == 200
    orphan = uuid4().hex
    assert (await http.post(CALLBACK, json=rig.provider.signed(orphan))).status_code == 409
    async with connect(rig.app, ADMIN) as admin:
        assert (await admin.get(LEDGER)).status_code == 401
        assert (await admin.post('/api/admin/setup', json={'password': rig.password})).status_code == 201
        assert (await admin.post('/api/admin/login', json={'username':'admin','password':rig.password})).status_code == 200
        response = await admin.get(LEDGER + '?review_only=true')
        assert response.status_code == 200
        review, = response.json()['items']
        assert review['ref'] == orphan and review['reason'] == 'unbound' and review['account_id'] is None
        assert review['state'] == 'review' and review['received'] == 30000 and review['due'] is None
        pages = [(await admin.get(LEDGER + f'?limit=1&offset={i}')).json() for i in range(2)]
        assert [p['has_more'] for p in pages] == [True, False]
        items = {p['items'][0]['ref']: p['items'][0] for p in pages}
        assert items[row['ref']]['state'] == 'paid' and items[row['ref']]['received'] == row['due']
        for item in items.values():
            assert set(item) == {'ref','account_id','name','days','due','received','state','reason','at'}
        assert rig.provider.guid not in str(pages) and '@example.org' not in str(pages)
        with Session(rig.engine) as db:
            assert all(e.fingerprint not in str(pages) for e in db.scalars(select(OnePlatEvent)))
    await http.aclose()


@pytest.fixture
async def operator(rig):
    async with connect(rig.app, ADMIN) as client:
        assert (await client.post('/api/admin/setup', json={'password': rig.password})).status_code == 201
        assert (await client.post('/api/admin/login', json={'username': 'admin', 'password': rig.password})).status_code == 200
        client.headers['Origin'] = ADMIN
        yield client


def ticket(rig, owner=1):
    with Session(rig.engine) as db, db.begin():
        return support.add_ticket(db, 'portal', 'Проверить заказ', rig.clock[0], account_id=owner).id


async def test_release_expired_unknown_once_and_reopen_on_late_callback(rig, operator):
    http = await enabled(rig)
    rig.provider.error = TimeoutError()
    body = purchase()
    row = (await http.post(ORDERS, json=body)).json()
    ref = row['ref']
    path = f'{LEDGER}/{ref}/release'
    proof = dict(ticket_id=ticket(rig), confirmed_unpaid=True)
    assert (await operator.post(path, json=proof)).status_code == 409
    rig.clock[0] += billing.QUOTE_TTL
    assert (await operator.get(LEDGER)).json()['items'][0]['can_release'] is True
    async with connect(rig.app, ADMIN) as anon:
        assert (await anon.post(path, json=proof)).status_code == 401
        anon.cookies.update(operator.cookies)
        assert (await anon.post(path, json=proof)).status_code == 403
    assert (await http.post(path, json=proof)).status_code == 404
    assert (await operator.post(path, headers={'Origin': PORTAL}, json=proof)).status_code == 403
    for bad in [dict(proof, confirmed_unpaid=x) for x in (False, 1, 'true')] + [dict(proof, amount=1)]:
        assert (await operator.post(path, json=bad)).status_code == 422
    wrong = dict(proof, ticket_id=ticket(rig, owner=2))
    assert (await operator.post(path, json=wrong)).json()['error']['code'] == 'billing.review_ticket'
    with Session(rig.engine) as db, db.begin():
        db.get(SupportTicket, wrong['ticket_id']).account_id = 1
        db.get(SupportTicket, wrong['ticket_id']).status = 'closed'
    assert (await operator.post(path, json=wrong)).status_code == 409
    assert (await http.post(ORDERS, json=purchase())).status_code == 409
    results = await asyncio.gather(*(operator.post(path, json=proof) for _ in range(2)))
    assert [r.status_code for r in results] == [200, 200]
    first = results[0].json()
    assert first == results[1].json() and first['ref'] == ref and first['ticket_id'] == proof['ticket_id']
    assert (await operator.post(path, json=wrong)).status_code == 409
    assert not (await operator.get(LEDGER + '?review_only=true')).json()['items']
    item, = (await operator.get(LEDGER)).json()['items']
    assert item['state'] == 'expired' and item['reason'] is None and not item.get('can_release')
    assert item['resolution'] == {'ticket_id': proof['ticket_id'], 'at': first['at']}
    rig.engine.dispose()
    original = (await http.post(ORDERS, json=body)).json()
    assert original['state'] == 'expired' and original['payment_url'] is None
    assert 'ticket_id' not in str(original) and len(rig.provider.calls) == 1
    with Session(rig.engine) as db:
        log = db.scalars(select(Audit).where(Audit.action == 'billing.unpaid_released')).one()
        assert log.actor == 'admin' and ref in log.detail
        assert db.get(SupportTicket, proof['ticket_id']).status == 'open'
    rig.provider.error = None
    newer = (await http.post(ORDERS, json=purchase())).json()
    assert newer['state'] == 'pending' and newer['ref'] != ref and len(rig.provider.calls) == 2
    assert (await http.post(CALLBACK, json=rig.provider.signed(ref))).status_code == 409
    late, = (await operator.get(LEDGER + '?review_only=true')).json()['items']
    assert late['ref'] == ref and late['resolution'] == item['resolution'] and not late.get('can_release')
    assert (await operator.post(path, json=proof)).status_code == 409
    assert (await http.post(ORDERS, json=body)).json()['state'] == 'review'
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription)) is None
    await http.aclose()


async def test_release_rechecks_signed_evidence_and_rolls_back_on_failed_audit(rig, operator):
    http = await enabled(rig)
    rig.provider.error = TimeoutError()
    ref = (await http.post(ORDERS, json=purchase())).json()['ref']
    rig.clock[0] += billing.QUOTE_TTL
    path = f'{LEDGER}/{ref}/release'
    proof = dict(ticket_id=ticket(rig), confirmed_unpaid=True)
    with rig.engine.begin() as conn:
        conn.execute(text("CREATE TRIGGER reject_release BEFORE INSERT ON master_audit "
                          "WHEN NEW.action='billing.unpaid_released' BEGIN SELECT RAISE(ABORT,'abort audit'); END"))
    try:
        async with AsyncClient(transport=ASGITransport(app=rig.app, raise_app_exceptions=False),
                               base_url=ADMIN, cookies=operator.cookies) as client:
            assert (await client.post(path, json=proof, headers={'Origin': ADMIN})).status_code == 500
    finally:
        with rig.engine.begin() as conn:
            conn.execute(text('DROP TRIGGER reject_release'))
    assert (await operator.get(LEDGER)).json()['items'][0]['can_release']
    with Session(rig.engine) as db:
        assert db.get(BillingOrder, ref).state == 'pending'
    assert (await http.post(CALLBACK, json=rig.provider.signed(ref))).status_code == 409
    assert (await operator.post(path, json=proof)).status_code == 409
    assert not (await operator.get(LEDGER)).json()['items'][0].get('can_release')
    assert (await http.post(ORDERS, json=purchase())).status_code == 409
    await http.aclose()


async def test_release_rejects_an_early_draft_after_lost_create_reply(rig, operator):
    http = await enabled(rig)
    rig.provider.respond.clear()
    rig.provider.error = TimeoutError()
    request = asyncio.create_task(http.post(ORDERS, json=purchase()))
    try:
        await asyncio.wait_for(rig.provider.entered.wait(), 3)
        ref = rig.provider.calls[0]['ref']
        assert (await http.post(CALLBACK, json=rig.provider.signed(ref, status=0))).status_code == 200
    finally:
        rig.provider.respond.set()
        await request
    rig.clock[0] += billing.QUOTE_TTL
    row, = (await operator.get(LEDGER + '?review_only=true')).json()['items']
    assert not row.get('can_release')
    proof = dict(ticket_id=ticket(rig), confirmed_unpaid=True)
    assert (await operator.post(f'{LEDGER}/{ref}/release', json=proof)).status_code == 409
    assert (await http.post(ORDERS, json=purchase())).status_code == 409
    await http.aclose()


async def test_release_cannot_touch_a_bound_payment(rig, operator):
    http = await enabled(rig)
    ref = (await http.post(ORDERS, json=purchase())).json()['ref']
    path = f'{LEDGER}/{ref}/release'
    proof = dict(ticket_id=ticket(rig), confirmed_unpaid=True)
    assert (await operator.post(path, json=proof)).status_code == 409
    assert (await http.post(CALLBACK, json=rig.provider.signed(ref))).status_code == 200
    rig.clock[0] += billing.QUOTE_TTL
    assert (await operator.post(path, json=proof)).status_code == 409
    with Session(rig.engine) as db:
        assert db.scalars(select(Subscription)).one().expires_at == NOW + timedelta(days=30)
    await http.aclose()


@pytest.mark.parametrize('case', ['draft', 'network', 'redirect', 'wrong_amount'])
async def test_real_adapter_to_callback_no_external_network(rig, case):
    import httpx
    from vs_master.oneplat_client import OnePlatClient

    requests = []

    async def transport(request):
        sent = json.loads(request.content)
        requests.append(sent)
        if case == 'network':
            raise httpx.ReadTimeout('no response')
        guid = rig.provider.guid
        return httpx.Response(200, json={
            'success': 1, 'guid': guid,
            'url': 'https://pay.1plat.cash/pay/' + guid if case != 'redirect' else 'https://invalid.example/',
            'payment': {'guid': guid, 'id': 410, 'merchant_id': sent['merchant_order_id'],
                        'amount': 300 if case != 'wrong_amount' else 299, 'status': -1}})

    provider = OnePlatClient('111', rig.provider.secret, transport=httpx.MockTransport(transport))
    app = create_master_app(engine=rig.engine, host_roles=HOSTS, oneplat_client=provider, clock=lambda: NOW)
    async with connect(app) as http:
        await login(http, rig)
        body = purchase()
        response = await http.post(ORDERS, json=body)
        assert response.status_code == 200
        row = response.json()
        assert (await http.post(ORDERS, json=body)).json() == row
        assert requests == [dict(merchant_order_id=row['ref'], user_id=1, amount=300, email='buyer@example.org')]
        if case != 'draft':
            assert row['state'] == 'review' and row['payment_url'] is None
            with Session(rig.engine) as db:
                assert db.scalar(select(OnePlatBinding)) is None
                assert db.scalar(select(Subscription)) is None
            return
        assert row['state'] == 'pending'
        for _ in range(2):
            assert (await http.post(CALLBACK, json=rig.provider.signed(row['ref']))).status_code == 200
        assert (await http.get(LATEST)).json()['order']['state'] == 'paid'
        with Session(rig.engine) as db:
            assert db.scalars(select(Subscription)).one().expires_at == NOW + timedelta(days=30)
