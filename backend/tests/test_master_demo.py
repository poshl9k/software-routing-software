"""S2a: demo eligibility, one-time grant, 72h/3 GiB limits and terminal stop.

The fixtures use the real master app, real SQLite database and the shared
device domain; only the node bridge is faked. No live database is touched.
"""
import base64
import threading
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_master.accounts import portal_link_token, register_telegram
from vs_master import demo
from vs_master.app import create_master_app
from vs_master.bridge import BridgeError
from vs_master.models import Account, Base, DemoGrant, Device, DeviceOp, EmailProof, \
    Node, PendingRegistration, Subscription, Tariff, TrafficUsage, make_engine
from vs_master.worker import LIMIT_DEACTIVATE, process_pending, sync_traffic_usage
from vs_router.secrets import encrypt_secret

pytestmark = pytest.mark.anyio
NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
GIB = 1024 ** 3


@pytest.fixture
def anyio_backend():
    return 'asyncio'


def solve_challenge(challenge: str, difficulty: int) -> str:
    raw = base64.urlsafe_b64decode(challenge + '=' * (-len(challenge) % 4))
    for nonce in range(1, 64 * (1 << max(difficulty, 0)) + 1):
        digest = sha256(raw + str(nonce).encode()).digest()
        zeros = 0
        for byte in digest:
            if byte:
                zeros += 8 - byte.bit_length()
                break
            zeros += 8
        if zeros >= difficulty:
            return str(nonce)
    raise AssertionError('PoW challenge not solved')


class Rig:
    def __init__(self, client, engine, clock, app, ids, calls):
        self.client = client
        self.engine = engine
        self.clock = clock
        self.app = app
        self.ids = ids
        self.calls = calls

    def advance(self, **delta):
        self.clock[0] += timedelta(**delta)

    def token(self, account_id):
        return portal_link_token(self.engine, account_id, self.clock[0])

    def discover(self, account_id):
        return self.client.post('/api/client/subscriptions',
                                json={'token': self.token(account_id)})


@pytest.fixture
async def rig(monkeypatch):
    clock = [NOW]
    key = Fernet.generate_key()
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', key.decode())
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine, clock=lambda: clock[0])
    calls = []

    class FakeBridge:
        def __init__(self, base_url, token):
            self.base_url = base_url

        def device_op(self, subscriber, payload):
            calls.append(('device_op', self.base_url, payload['op']))
            if payload['op'] == 'create':
                return {'status': 'applied', 'device': {
                    'name': f'peer-{payload["operation_id"]}',
                    'public_key': f'public-{payload["operation_id"]}',
                    'private_key': 'private-material', 'preshared_key': None,
                    'allowed_ips': ['10.66.0.20/32'], 'tunnel': 'awg0'}}
            return {'status': 'applied'}

        def node_state(self):
            return {'active_devices': 0, 'server_tunnels': 1, 'tunnels': {}}

        def state(self, subscriber):
            return {'devices': [], 'subscription': None, 'tunnel': None}

        def expire(self, subscriber, payload):
            calls.append(('expire', self.base_url, payload))
            return {'status': 'applied'}

        def renew(self, subscriber, payload):
            calls.append(('renew', self.base_url, payload))
            return {'status': 'applied'}

    monkeypatch.setattr('vs_master.portal_api.BridgeClient', FakeBridge)
    with Session(engine) as db:
        demo = Tariff(name='Demo', kind='demo', device_limit=1, term_days=7,
                      daily_traffic_limit_mb=None, created_at=NOW)
        paid = Tariff(name='Base', device_limit=5, term_days=30,
                      daily_traffic_limit_mb=100, created_at=NOW)
        node = Node(name='n1', bridge_url='https://n1',
                    bridge_token=encrypt_secret('token', key),
                    capacity=5, enabled=True, state='ok', active_peers=0, created_at=NOW)
        email_account = Account(display_name='Email', telegram_chat_id='100',
                                email='email@example.test', password_hash='x',
                                status='active', created_at=NOW)
        tg_account = Account(display_name='Telegram', telegram_chat_id='200',
                             telegram_linked_chat_id='200',
                             telegram_linked_at=NOW - timedelta(minutes=5),
                             password_hash='x', status='active', created_at=NOW)
        anonymous = Account(display_name='Client', telegram_chat_id='client:abc',
                            password_hash='x', status='active', created_at=NOW)
        db.add_all([demo, paid, node, email_account, tg_account, anonymous])
        db.flush()
        db.add(Subscription(account_id=anonymous.id, tariff_id=paid.id, expires_at=NOW + timedelta(days=30),
                            status='active', updated_at=NOW))
        db.commit()
        ids = {'demo': demo.id, 'paid': paid.id, 'node': node.id,
               'email': email_account.id, 'tg': tg_account.id, 'anon': anonymous.id}
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://master.test') as client:
        result = Rig(client, engine, clock, app, ids, calls)
        yield result
    engine.dispose()


async def register_synthetic(rig):
    challenge = (await rig.client.get('/api/client/register/challenge')).json()
    body = {'display_name': 'Новичок',
            'challenge': challenge['challenge'],
            'nonce': solve_challenge(challenge['challenge'], challenge['difficulty']),
            'device_id': 'a' * 64}
    response = await rig.client.post('/api/client/register', json=body)
    assert response.status_code == 200, response.text
    return response.json()


async def test_synthetic_registration_issues_no_demo_and_no_device(rig):
    body = await register_synthetic(rig)
    assert body['subscription']['status'] == 'inactive'
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription).where(
            Subscription.account_id == body['account']['id'])) is None
        assert db.scalar(select(Device).where(
            Device.account_id == body['account']['id'])) is None
    created = await rig.client.post('/api/client/devices',
                                    json={'token': body['token'], 'label': 'Телефон'})
    assert created.status_code == 403
    assert created.json()['error']['code'] in ('portal.subscription_expired', 'demo.not_eligible')


async def test_confirmed_email_gets_demo_without_waiting_for_confirmation_timer(rig):
    discovery = await rig.discover(rig.ids['email'])
    assert discovery.status_code == 200, discovery.text
    entitlement = discovery.json()['subscription']
    assert entitlement['status'] == 'active'
    assert entitlement['tariff']['name'] == 'Demo'
    # No device yet: the 72h timer must not have started at registration or email confirmation.
    assert entitlement['expires_at'] is None
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription).where(
            Subscription.account_id == rig.ids['email'])) is None


async def test_authenticated_telegram_link_gets_demo_without_email(rig):
    discovery = await rig.discover(rig.ids['tg'])
    assert discovery.status_code == 200, discovery.text
    assert discovery.json()['subscription']['status'] == 'active'
    assert discovery.json()['subscription']['tariff']['name'] == 'Demo'
    assert discovery.json()['subscription']['expires_at'] is None


async def test_portal_eligible_to_first_device_and_spent_allowance(rig):
    account_id = rig.ids['email']
    with Session(rig.engine) as db:
        demo.claim(db, db.get(Account, account_id), NOW)
        db.commit()
    client = rig.client
    login = await client.post('/api/portal/login/link', json={'token': rig.token(account_id)})
    assert login.status_code == 200
    for _ in range(2):
        view = (await client.get('/api/portal/me')).json()
        assert view['subscription'] is None
        assert view['usage'] == {'demo_state': 'eligible', 'demo_reason': None, 'cumulative_used_bytes': 0,
                                 'cumulative_limit_bytes': 3 * GIB}
        assert (await client.get('/api/portal/devices')).json()['devices'] == []
    rig.advance(minutes=5)
    created = await client.post('/api/portal/devices', json={'label': 'Первый'})
    assert created.status_code in (200, 202)
    view = (await client.get('/api/portal/me')).json()
    assert view['usage']['demo_state'] == 'active'
    assert view['subscription']['kind'] == 'demo'
    assert view['subscription']['tariff']['device_limit'] == 1
    assert datetime.fromisoformat(view['subscription']['expires_at']) == rig.clock[0] + timedelta(hours=72)
    extra = await client.post('/api/portal/devices', json={'label': 'Второй'})
    assert extra.status_code == 403 and extra.json()['error']['code'] == 'portal.device_limit'
    with Session(rig.engine) as db:
        demo.mark_exhausted(db, account_id, db.get(DemoGrant, account_id), 'bytes', rig.clock[0])
        db.commit()
    view = (await client.get('/api/portal/me')).json()
    assert view['subscription']['status'] == 'expired'
    assert view['usage']['demo_state'] == 'exhausted'
    assert view['usage']['demo_reason'] == 'bytes'


async def test_first_device_starts_72_hour_timer(rig):
    token = rig.token(rig.ids['email'])
    created = await rig.client.post('/api/client/devices',
                                    json={'token': token, 'label': 'Первый'})
    assert created.status_code in (200, 202), created.text
    with Session(rig.engine) as db:
        subscription = db.scalar(select(Subscription).where(
            Subscription.account_id == rig.ids['email']))
        assert subscription is not None
        assert subscription.expires_at == NOW + timedelta(hours=72)
    entitlement = (await rig.discover(rig.ids['email'])).json()['subscription']
    assert entitlement['expires_at'] == (NOW + timedelta(hours=72)).isoformat()


async def test_demo_allows_only_one_device(rig):
    token = rig.token(rig.ids['tg'])
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    second = await rig.client.post('/api/client/devices',
                                   json={'token': token, 'label': 'Второй'})
    assert second.status_code == 403
    assert second.json()['error']['code'] == 'portal.device_limit'


async def test_cumulative_usage_is_exposed_to_paid_accounts(rig):
    with Session(rig.engine) as db:
        device = Device(account_id=rig.ids['anon'], node_id=rig.ids['node'],
                        node_subscriber='s-anon', label='Phone', status='active')
        db.add(device)
        db.flush()
        db.add(TrafficUsage(account_id=rig.ids['anon'], device_id=device.id,
                            day=NOW.date(), bytes=123456, rx_total=100000,
                            tx_total=23456, updated_at=NOW))
        db.commit()
    entitlement = (await rig.discover(rig.ids['anon'])).json()['subscription']
    assert entitlement['status'] == 'active'
    assert entitlement['cumulative']['used_bytes'] == 123456
    assert entitlement['cumulative']['limit_bytes'] is None


class WorkerBridge:
    def __init__(self, *, offline=False):
        self.calls = []
        self.offline = offline

    def node_state(self):
        if self.offline:
            raise BridgeError(503, 'offline')
        return {'active_devices': 0, 'server_tunnels': 1, 'tunnels': {}}

    def device_op(self, subscriber, payload):
        self.calls.append((payload['op'], payload.get('detail')))
        return {'status': 'applied'}

    def expire(self, subscriber, payload):
        self.calls.append(('expire', None))
        return {'status': 'applied'}

    def renew(self, subscriber, payload):
        self.calls.append(('renew', None))
        return {'status': 'applied'}


def seed_usage(engine, account_id, device_id, day, *, bytes_, rx, tx):
    with Session(engine) as db:
        db.add(TrafficUsage(account_id=account_id, device_id=device_id, day=day,
                            bytes=bytes_, rx_total=rx, tx_total=tx, updated_at=NOW))
        db.commit()


def device_row(engine, account_id, public_key):
    with Session(engine) as db:
        device = Device(account_id=account_id, node_id=db.scalar(select(Node.id)),
                        node_subscriber=f's{account_id}', label='Phone', status='active',
                        public_key=public_key, allowed_ips=['10.66.0.20/32'],
                        tunnel_name='awg0')
        db.add(device)
        db.commit()
        return device.id


async def test_72h_expiry_is_terminal_without_midnight_reactivation(rig):
    token = rig.token(rig.ids['email'])
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    rig.advance(hours=73)
    bridge = WorkerBridge()
    process_pending(rig.engine, lambda node: bridge, rig.clock[0])

    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, rig.ids['email'])
        assert (grant.state, grant.reason) == ('exhausted', 'time')
        subscription = db.scalar(select(Subscription).where(
            Subscription.account_id == rig.ids['email']))
        assert subscription.status == 'expired'
        ops = list(db.scalars(select(DeviceOp).where(
            DeviceOp.detail == demo.DEMO_DEACTIVATE)))
        assert len(ops) == 1 and ops[0].status == 'applied'
        device = db.scalar(select(Device).where(Device.account_id == rig.ids['email']))
        assert device.status == 'inactive'

    assert (await rig.discover(rig.ids['email'])).json()['subscription']['status'] == 'expired'
    blocked = await rig.client.post('/api/client/devices', json={'token': token, 'label': 'Новый'})
    assert blocked.status_code == 403

    rig.advance(days=1)
    process_pending(rig.engine, lambda node: bridge, rig.clock[0])
    assert ('renew', None) not in bridge.calls
    assert ('activate', demo.DEMO_DEACTIVATE) not in bridge.calls
    with Session(rig.engine) as db:
        assert not db.scalar(select(DeviceOp.id).where(
            DeviceOp.op == 'activate', DeviceOp.detail.is_not(None)))


async def test_exact_bytes_threshold_stops_demo(rig):
    token = rig.token(rig.ids['tg'])
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        key = db.scalar(select(Device.public_key).where(Device.account_id == rig.ids['tg']))
    seed_usage(rig.engine, rig.ids['tg'], device_row(rig.engine, rig.ids['tg'], key),
               NOW.date(), bytes_=demo.DEMO_LIMIT_BYTES - 100, rx=0, tx=0)
    with Session(rig.engine) as db:
        node = db.get(Node, rig.ids['node'])
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': key, 'rx_bytes': 50, 'tx_bytes': 49}]}, NOW)
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, rig.ids['tg']).state == 'active'
    entitlement = (await rig.discover(rig.ids['tg'])).json()['subscription']
    assert entitlement['cumulative']['used_bytes'] == demo.DEMO_LIMIT_BYTES - 1

    with Session(rig.engine) as db:
        node = db.get(Node, rig.ids['node'])
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': key, 'rx_bytes': 51, 'tx_bytes': 49}]}, NOW)
    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, rig.ids['tg'])
        assert (grant.state, grant.reason) == ('exhausted', 'bytes')
        assert db.scalar(select(DeviceOp.id).where(
            DeviceOp.detail == demo.DEMO_DEACTIVATE)) is not None
    assert (await rig.discover(rig.ids['tg'])).json()['subscription']['status'] == 'limit'


async def test_utc_rollover_and_counter_reset_do_not_negative_charge(rig):
    device_id = device_row(rig.engine, rig.ids['anon'], 'public-paid')
    seed_usage(rig.engine, rig.ids['anon'], device_id, NOW.date() - timedelta(days=1),
               bytes_=1000, rx=50, tx=50)
    with Session(rig.engine) as db:
        node = db.get(Node, rig.ids['node'])
        # First poll of the new UTC day carries yesterday's baselines forward.
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': 'public-paid', 'rx_bytes': 100, 'tx_bytes': 100}]}, NOW)
        assert demo.cumulative_bytes(db, rig.ids['anon']) == 1100
        # Peer was recreated: counters dropped. Re-baseline, no negative charge
        # and never a second charge for bytes already counted.
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': 'public-paid', 'rx_bytes': 10, 'tx_bytes': 10}]}, NOW)
        assert demo.cumulative_bytes(db, rig.ids['anon']) == 1100
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': 'public-paid', 'rx_bytes': 30, 'tx_bytes': 20}]}, NOW)
        assert demo.cumulative_bytes(db, rig.ids['anon']) == 1130
        assert not db.scalar(select(DeviceOp.id).where(
            DeviceOp.detail.in_((demo.DEMO_DEACTIVATE, LIMIT_DEACTIVATE))))


async def test_offline_telemetry_and_replay_charge_once(rig):
    device_id = device_row(rig.engine, rig.ids['anon'], 'public-offline')
    seed_usage(rig.engine, rig.ids['anon'], device_id, NOW.date() - timedelta(days=1),
               bytes_=0, rx=0, tx=0)
    with Session(rig.engine) as db:
        node = db.get(Node, rig.ids['node'])
        sync_traffic_usage(db, node, {}, NOW)  # node offline: nothing is charged
        assert demo.cumulative_bytes(db, rig.ids['anon']) == 0
        # Replayed counters cover the offline interval and are charged once.
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': 'public-offline', 'rx_bytes': 1000, 'tx_bytes': 1000}]}, NOW)
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': 'public-offline', 'rx_bytes': 1000, 'tx_bytes': 1000}]}, NOW)
        assert demo.cumulative_bytes(db, rig.ids['anon']) == 2000


async def test_delete_and_recreate_device_keeps_timer_and_consumed_marker(rig):
    token = rig.token(rig.ids['tg'])
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        deadline = db.get(DemoGrant, rig.ids['tg']).expires_at
        device = db.scalar(select(Device).where(Device.account_id == rig.ids['tg']))
        device.status = 'removed'
        db.commit()
    assert (await rig.discover(rig.ids['tg'])).json()['subscription']['expires_at'] ==         deadline.isoformat()
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Второй'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, rig.ids['tg'])
        assert grant.state == 'active' and grant.expires_at == deadline
        assert len(list(db.scalars(select(Device).where(
            Device.account_id == rig.ids['tg'])))) == 2

    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, rig.ids['tg'])
        demo.mark_exhausted(db, rig.ids['tg'], grant, 'bytes', rig.clock[0])
        db.commit()
    with Session(rig.engine) as db:
        for device in db.scalars(select(Device).where(Device.account_id == rig.ids['tg'])):
            device.status = 'removed'
        db.commit()
    blocked = await rig.client.post('/api/client/devices',
                                    json={'token': token, 'label': 'Третий'})
    assert blocked.status_code == 403
    assert blocked.json()['error']['code'] in ('demo.already_used', 'demo.exhausted',
                                               'portal.subscription_expired')
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, rig.ids['tg']).state == 'exhausted'


async def test_paid_subscription_after_exhausted_demo_is_not_denied(rig):
    with Session(rig.engine) as db:
        db.add(DemoGrant(account_id=rig.ids['email'], state='exhausted', reason='bytes',
                         claimed_at=NOW, expires_at=NOW + timedelta(hours=72), updated_at=NOW))
        db.add(Subscription(account_id=rig.ids['email'], tariff_id=rig.ids['paid'],
                            expires_at=NOW + timedelta(days=30), status='active',
                            kind='paid', updated_at=NOW))
        db.commit()
    token = rig.token(rig.ids['email'])
    discovery = await rig.discover(rig.ids['email'])
    assert discovery.json()['subscription']['status'] == 'active'
    assert discovery.json()['subscription']['kind'] == 'paid'
    assert discovery.json()['subscription']['cumulative']['limit_bytes'] is None
    assert discovery.json()['share']['allowed'] is True
    for label in ('Один', 'Два'):
        assert (await rig.client.post('/api/client/devices',
                                      json={'token': token, 'label': label})).status_code in (200, 202)
    # Paid daily quota is still independent and still enforced.
    device_id = device_row(rig.engine, rig.ids['email'], 'public-paid-2')
    seed_usage(rig.engine, rig.ids['email'], device_id, NOW.date(),
               bytes_=100 * 1024 * 1024, rx=0, tx=0)
    with Session(rig.engine) as db:
        node = db.get(Node, rig.ids['node'])
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': 'public-paid-2', 'rx_bytes': 1, 'tx_bytes': 1}]}, NOW)
        assert db.scalar(select(DeviceOp.id).where(
            DeviceOp.detail == LIMIT_DEACTIVATE)) is not None


async def test_legacy_demo_history_blocks_reissue_but_not_paid(rig):
    with Session(rig.engine) as db:
        db.add(DemoGrant(account_id=rig.ids['email'], state='legacy', reason='time',
                         claimed_at=NOW, expires_at=NOW + timedelta(days=7), updated_at=NOW))
        db.commit()
    entitlement = (await rig.discover(rig.ids['email'])).json()['subscription']
    assert entitlement['status'] == 'expired'
    assert entitlement['demo']['state'] == 'legacy'
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': rig.token(rig.ids['email']),
                                        'label': 'Нет'})).status_code == 403
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription).where(
            Subscription.account_id == rig.ids['email'])) is None
        db.add(Subscription(account_id=rig.ids['email'], tariff_id=rig.ids['paid'],
                            expires_at=NOW + timedelta(days=30), status='active',
                            kind='paid', updated_at=NOW))
        db.commit()
    assert (await rig.discover(rig.ids['email'])).json()['subscription']['status'] == 'active'


async def test_email_confirmation_claims_demo_and_device_starts_timer(rig):
    raw = 'confirmation-token'
    with Session(rig.engine) as db:
        pending = PendingRegistration(email='verify@example.test', display_name='Verify',
                                      password_hash='x', created_at=NOW,
                                      expires_at=NOW + timedelta(minutes=30))
        db.add(pending)
        db.flush()
        db.add(EmailProof(token_hash=sha256(raw.encode()).hexdigest(), pending_id=pending.id,
                          kind='register', email=pending.email, password_revision=0,
                          expires_at=NOW + timedelta(minutes=30)))
        db.commit()
    confirmed = await rig.client.post('/api/portal/email/register/confirm',
                                      json={'token': raw})
    assert confirmed.status_code == 204, confirmed.text
    with Session(rig.engine) as db:
        account = db.scalar(select(Account).where(Account.email == 'verify@example.test'))
        assert account is not None
        grant = db.get(DemoGrant, account.id)
        assert grant is not None and grant.state == 'eligible'
        assert grant.expires_at is None
        assert db.scalar(select(Subscription).where(Subscription.account_id == account.id)) is None

    token = rig.token(account.id)
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        deadline = db.get(DemoGrant, account.id).expires_at
    assert deadline == NOW + timedelta(hours=72)
    assert (await rig.discover(account.id)).json()['subscription']['kind'] == 'demo'


async def test_private_telegram_start_claims_demo_only_once(rig):
    message = {'text': '/start', 'chat': {'id': 555, 'type': 'private'},
               'from': {'id': 555, 'first_name': 'ТГ'}}
    first = register_telegram(rig.engine, message)
    assert first is not None and first[1] is True
    again = register_telegram(rig.engine, message)
    assert again is not None and again[0] == first[0]
    with Session(rig.engine) as db:
        grants = list(db.scalars(select(DemoGrant).where(DemoGrant.account_id == first[0])))
        assert len(grants) == 1 and grants[0].state == 'eligible'


def test_concurrent_first_claims_create_one_grant(tmp_path, monkeypatch):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    url = f"sqlite:///{tmp_path / 'concurrent-demo.db'}"
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        account = Account(display_name='Race', telegram_chat_id='777',
                          email='race@example.test', password_hash='x', status='active',
                          created_at=NOW)
        db.add(account)
        db.commit()
        account_id = account.id
    barrier = threading.Barrier(2)
    results = []
    errors = []

    def worker():
        try:
            with Session(engine) as session:
                account_row = session.get(Account, account_id)
                barrier.wait(timeout=10)
                grant = demo.claim(session, account_row, NOW)
                session.commit()
                results.append(grant.account_id if grant else None)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    assert not errors, errors
    assert results == [account_id, account_id]
    with Session(engine) as db:
        assert len(list(db.scalars(select(DemoGrant).where(
            DemoGrant.account_id == account_id)))) == 1
    engine.dispose()
