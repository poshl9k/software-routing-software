"""Isolated, runnable local sandbox for ExpressOplata (real SQLite + MockTransport).

Run from the repo root:
  uv run --no-sync python backend/tests/test_master_express_sandbox.py
or through pytest:
  uv run --no-sync pytest -q tests/test_master_express_sandbox.py

Nothing here contacts oplata.express, uses a token, changes a live system or
publishes anything. The provider adapter is injected like the real client.
"""
import asyncio
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from secrets import token_hex
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master import express
from vs_master.app import create_master_app
from vs_master.models import (Account, Base, BillingFulfillment, DeviceOp, Subscription,
                              Tariff, make_engine)

pytestmark = pytest.mark.anyio
HOSTS = {'my.example.org': 'portal', 'admin.example.org': 'admin', 'example.org': 'public'}
PORTAL = 'https://my.example.org'
WEBHOOK = '/api/portal/billing/expressoplata/webhook'
ORDERS = '/api/portal/billing/orders'
NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)


@pytest.fixture
def anyio_backend():
    return 'asyncio'


class MockExpressError(Exception):
    pass


class MockExpressClient:
    """In-process provider with the ExpressClient contract and no real HTTP."""

    def __init__(self, *, test, token=None):
        self.test = test
        self.token = token or ('eo_test_sandbox' if test else 'eo_live_sandbox')
        self.invoices = {}
        self.events = []
        self.balance = {'total_usdt': '0.00', 'hold_usdt': '0.00'}
        self.calls = []
        transport = httpx.MockTransport(self._handle)
        self.http = httpx.AsyncClient(transport=transport, base_url='https://oplata.express')

    def _key(self):
        return hashlib.sha256(self.token.encode()).digest()

    def _signature(self, timestamp, body):
        return hmac.new(self._key(), str(timestamp).encode() + b'.' + body, hashlib.sha256).hexdigest()

    async def _handle(self, request):
        self.calls.append((request.method, request.url.path))
        path = request.url.path
        if path == '/v1/me':
            return httpx.Response(200, json={'id': 'prj_sandbox', 'status': 'draft' if self.test else 'active',
                                             'test': self.test, 'sbp_status': 'approved' if not self.test else 'none',
                                             'webhook_enabled': False, 'limits': None,
                                             'hold_hours': 24, 'fee_bps_by_method': {'sbp': 0}})
        if path == '/v1/balance':
            return httpx.Response(200, json={'currency': 'USDT', 'available_usdt': '0.00', **self.balance})
        if path == '/v1/invoices' and request.method == 'POST':
            body = json.loads(request.content)
            order_id = body['order_id']
            existing = next((item for item in self.invoices.values()
                             if item['order_id'] == order_id), None)
            if existing:
                return httpx.Response(200, json=existing)
            prefix = 'EO-TEST' if self.test else 'EO-LIVE'
            invoice_id = prefix + f'{len(self.invoices) + 1:04d}'
            cents = (body['amount'] if isinstance(body['amount'], int)
                     else express.parse_amount(body['amount']))
            amount = express.format_cents(cents)
            invoice = {
                'id': invoice_id, 'order_id': order_id, 'status': 'open', 'amount': amount,
                'amount_to_pay': amount, 'currency': 'RUB', 'test': self.test,
                'pay_urls': {'sbp': 'https://oplata.express/pay/?order=sandbox&method=sbp'},
                'return_url': body.get('return_url'), 'refund': None,
                'payment_method': None, 'payment': None,
                'created_at': int(NOW.timestamp()),
                'expires_at': int(NOW.timestamp()) + 60 * body.get('ttl_minutes', 1440),
            }
            self.invoices[invoice_id] = invoice
            return httpx.Response(201, json=invoice)
        if path.startswith('/v1/invoices/') and request.method == 'GET':
            invoice = self.invoices.get(path.rpartition('/')[2])
            if invoice is None:
                return httpx.Response(404, json={'error': {'code': 'not_found'}})
            return httpx.Response(200, json=invoice)
        if path.endswith('/simulate'):
            invoice_id = path.split('/')[3]
            invoice = self.invoices.get(invoice_id)
            if invoice is None:
                return httpx.Response(404, json={'error': {'code': 'not_found'}})
            result = json.loads(request.content).get('result')
            if result == 'fail':
                return httpx.Response(200, json=invoice)
            invoice['status'] = 'paid'
            cents = express.parse_amount(invoice['amount'])
            invoice['payment_method'] = 'sbp'
            invoice['payment'] = {'method': 'sbp', 'paid_cents': cents, 'paid_currency': 'RUB'}
            if not self.test:
                self.balance = {'total_usdt': '9.70', 'hold_usdt': '9.70'}
            event = {
                'id': f'evt_{len(self.events) + 1:06d}', 'type': 'invoice.paid',
                'created': int(NOW.timestamp()), 'test': self.test,
                'data': {key: invoice[key] for key in
                         ('id', 'order_id', 'status', 'amount', 'currency', 'payment_method',
                          'refund', 'payment')},
            }
            self.events.append(event)
            return httpx.Response(200, json=invoice)
        return httpx.Response(405)

    async def me(self):
        response = await self.http.get('/v1/me')
        return response.json()

    async def create(self, *, order_id, amount, ttl_minutes, return_url):
        response = await self.http.post('/v1/invoices', json={
            'order_id': order_id, 'amount': amount, 'currency': 'RUB', 'ttl_minutes': ttl_minutes,
            'return_url': return_url})
        if response.status_code >= 400:
            raise MockExpressError(str(response.json().get('error', {}).get('code', 'provider')))
        return response.json()

    async def get(self, invoice_id):
        response = await self.http.get('/v1/invoices/' + invoice_id)
        return response.json()

    async def simulate(self, invoice_id, result):
        response = await self.http.post('/v1/invoices/' + invoice_id + '/simulate',
                                        json={'result': result})
        return response.json()

    def signed(self, event):
        body = json.dumps(event, separators=(',', ':')).encode()
        timestamp = int(NOW.timestamp())
        return body, {'Content-Type': 'application/json',
                      'ExpressOplata-Signature': f't={timestamp},v1={self._signature(timestamp, body)}',
                      'ExpressOplata-Event-Id': event['id']}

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
        want = self._signature(int(timestamp), body)
        return any(hmac.compare_digest(want, signature) for signature in signatures)

    async def aclose(self):
        await self.http.aclose()


async def sandbox(tmp_path, *, test=False):
    """Run one isolated scenario. Returns a redacted summary; no secrets."""
    engine = make_engine(f"sqlite:///{tmp_path / ('sandbox-test.db' if test else 'sandbox-live.db')}")
    Base.metadata.create_all(engine)
    provider = MockExpressClient(test=test)
    clock = [NOW]
    app = create_master_app(engine=engine, clock=lambda: clock[0], host_roles=HOSTS,
                            express_client=provider)
    password = token_hex(16)
    hashed = app.state.portal_auth.hasher.hash(password)
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, display_name='sandbox', telegram_chat_id='1',
                       password_hash=hashed, email='sandbox@example.org'))
        db.add(Tariff(id=1, name='Стандарт', device_limit=5, term_days=30))
    http = AsyncClient(transport=ASGITransport(app=app), base_url=PORTAL)
    report = {}
    try:
        assert (await http.post('/api/portal/login', json={'username': 'sandbox',
                                                            'password': password})).status_code == 200
        body = dict(code='standard', days=30, request_key=str(uuid4()), expected_due=30000,
                    provider='expressoplata', test=test)
        response = await http.post(ORDERS, json=body)
        assert response.status_code == 200, response.text
        row = response.json()
        assert row['provider'] == 'expressoplata' and row['test'] is test
        invoice = next(iter(provider.invoices.values()))
        # Same order_id and amount returns the very same invoice (no duplicate).
        repeated = await provider.create(order_id=invoice['order_id'],
                                         amount=express.parse_amount(invoice['amount']),
                                         ttl_minutes=14, return_url=express.RETURN_URL)
        assert repeated['id'] == invoice['id']
        assert (await provider.simulate(invoice['id'], 'fail'))['status'] == 'open'
        paid = await provider.simulate(invoice['id'], 'success')
        assert paid['status'] == 'paid'
        event = provider.events[-1]
        signed_body, headers = provider.signed(event)
        assert (await http.post(WEBHOOK, content=signed_body, headers=headers)).status_code == 200
        clock[0] += timedelta(seconds=90)
        result = await express.reconcile_once(app.state)
        assert result['processed'] + result['checked'] >= 1
        with Session(engine) as db:
            report['subscriptions'] = len(db.scalars(select(Subscription)).all())
            report['grants'] = len(db.scalars(select(BillingFulfillment)).all())
            report['node_ops'] = len(db.scalars(select(DeviceOp)).all())
            report['outcome'] = db.scalar(select(express.ExpressEvent)).outcome
            report['balance'] = dict(provider.balance)
        assert report['outcome'] == ('ignored' if test else 'granted')
        assert report['subscriptions'] == (0 if test else 1)
        assert report['grants'] == (0 if test else 1)
        # No device exists in this sandbox, so neither mode queues a node operation.
        assert report['node_ops'] == 0
        assert report['balance'] == ({'total_usdt': '0.00', 'hold_usdt': '0.00'} if test
                                     else {'total_usdt': '9.70', 'hold_usdt': '9.70'})
        return report
    finally:
        await http.aclose()
        await provider.aclose()
        engine.dispose()


@pytest.mark.parametrize('test', [False, True])
async def test_local_sandbox_is_isolated_and_runnable(tmp_path, test):
    report = await sandbox(tmp_path, test=test)
    assert set(report) == {'subscriptions', 'grants', 'node_ops', 'outcome', 'balance'}


if __name__ == '__main__':
    async def _main():
        import tempfile
        with tempfile.TemporaryDirectory(prefix='express-sandbox-') as directory:
            root = Path(directory)
            for mode in (False, True):
                outcome = await sandbox(root, test=mode)
                print(('sandbox test' if mode else 'sandbox live'),
                      json.dumps(outcome, sort_keys=True))

    asyncio.run(_main())
