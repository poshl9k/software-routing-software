"""Host-free acceptance tests for the ADR-0035 master subscriber portal."""
import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master.accounts import COOKIE as PORTAL_COOKIE
from vs_master.accounts import portal_link_token
from vs_master.app import create_master_app
from vs_master.auth import COOKIE as ADMIN_COOKIE
from vs_master.bridge import BridgeError
from vs_master.worker import _ensure_create_material
from vs_master.models import (ClientInvite, PortalLink, Account, Base, Device, DeviceOp, DeviceSubscription, Node, RuleSet,
                              Setting, Subscription, Tariff, make_engine)
from hashlib import sha256
from vs_router.secrets import decrypt_secret, encrypt_secret

pytestmark = pytest.mark.anyio
NOW = datetime(2026, 10, 24, 12, tzinfo=timezone.utc)
PORTAL_PASSWORD = 'subscriber-password'
PRIVATE = 'private-test-material'
PRESHARED = 'preshared-test-material'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
async def master_portal(monkeypatch):
    clock = [NOW]
    secret_key = Fernet.generate_key()
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', secret_key.decode())
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine, clock=lambda: clock[0])
    states = {}
    calls = []
    pending_ops = set()

    class FakeBridgeClient:
        def __init__(self, base_url, token):
            self.base_url = base_url
            calls.append(('init', base_url, token))

        def state(self, subscriber):
            calls.append(('state', self.base_url, subscriber))
            result = states[(self.base_url, subscriber)]
            if isinstance(result, Exception):
                raise result
            return result

        def device_op(self, subscriber, payload):
            calls.append(('device_op', self.base_url, subscriber, payload.copy()))
            if payload['op'] in pending_ops:
                return {'status': 'pending'}
            if payload['op'] == 'create':
                return {'status': 'applied', 'device': {
                    'name': 'peer-created', 'public_key': 'client-public',
                    'private_key': PRIVATE, 'preshared_key': PRESHARED,
                    'allowed_ips': ['10.66.0.20/32'], 'tunnel': 'awg0'}}
            return {'status': 'applied'}

    monkeypatch.setattr('vs_master.portal_api.BridgeClient', FakeBridgeClient)
    with Session(engine) as db:
        tariff = Tariff(name='Base', device_limit=8, term_days=30, created_at=NOW)
        account = Account(display_name='Alice', telegram_chat_id='100',
                          password_hash=app.state.portal_auth.hasher.hash(PORTAL_PASSWORD),
                          status='active', created_at=NOW)
        node1 = Node(name='n1', bridge_url='https://n1',
                     bridge_token=encrypt_secret('token-one', secret_key), capacity=3,
                     enabled=True, state='ok', active_peers=0, created_at=NOW)
        node2 = Node(name='n2', bridge_url='https://n2',
                     bridge_token=encrypt_secret('token-two', secret_key), capacity=5,
                     enabled=True, state='ok', active_peers=0, created_at=NOW)
        db.add_all([tariff, account, node1, node2])
        db.flush()
        db.add(Tariff(name='Demo', kind='demo', device_limit=1, term_days=7,
                      daily_traffic_limit_mb=None, created_at=NOW))
        db.add(Subscription(account_id=account.id, tariff_id=tariff.id,
                            expires_at=NOW + timedelta(days=30), status='active',
                            updated_at=NOW))
        db.commit()
        ids = {'account': account.id, 'tariff': tariff.id,
               'node1': node1.id, 'node2': node2.id}
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://master.test') as client:
        yield client, engine, clock, secret_key, app, states, calls, pending_ops, ids
    engine.dispose()


def solve_challenge(challenge: str, difficulty: int) -> str:
    raw = base64.urlsafe_b64decode(challenge + '=' * (-len(challenge) % 4))
    # A matching nonce appears once per 2**difficulty hashes on average. Budget
    # 64x that expectation so a random challenge exhausts the search with
    # probability (1 - 2**-difficulty)**(64 * 2**difficulty) < e**-64, while
    # still proving the full production difficulty (never lowered here).
    max_nonce = 64 * (1 << max(difficulty, 0))
    for nonce in range(1, max_nonce + 1):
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


async def proof(client, device_id='a' * 64):
    response = await client.get('/api/client/register/challenge')
    assert response.status_code == 200, response.text
    body = response.json()
    return {'challenge': body['challenge'],
            'nonce': solve_challenge(body['challenge'], body['difficulty']),
            'device_id': device_id}


async def login(rig):
    response = await rig[0].post('/api/portal/login', json={
        'username': 'Alice', 'password': PORTAL_PASSWORD})
    assert response.status_code == 200, response.text
    return response


async def test_billing_preview_is_private_and_read_only(master_portal):
    from vs_master import billing
    from vs_master.models import BillingFulfillment, BillingOrder, DemoGrant

    client, engine, clock, *_, ids = master_portal
    url = '/api/portal/billing/preview'
    assert (await client.get(url)).status_code == 401
    await login(master_portal)
    with Session(engine) as db, db.begin():
        db.get(Account, ids['account']).email = 'alice@example.org'
        db.scalars(select(Subscription)).one().status = 'expired'
        for name, limit in [('Личный', 2), ('Стандарт', 5), ('Семейный', 10)]:
            db.add(Tariff(name=name, device_limit=limit, term_days=30))
    order = billing.create_order(engine, account_id=ids['account'], code='standard', days=30,
                                 request_key='first', now=NOW)
    billing.confirm_payment(engine, ref=order.ref, account_id=ids['account'], charge_id='test:first',
                            amount=order.due, currency='RUB', now=NOW)
    clock[0] += timedelta(days=15)
    response = await client.get(url + '?account_id=999&credit=99999')
    assert response.status_code == 200, response.text
    assert response.headers['cache-control'] == 'no-store'
    data = response.json()
    assert set(data) == {'offers', 'email_required', 'as_of', 'checkout_enabled', 'order'}
    assert data['checkout_enabled'] is False and data['order'] is None
    assert not data['email_required'] and datetime.fromisoformat(data['as_of']) == clock[0]
    offers = {(row['code'], row['days']): row for row in data['offers']}
    assert len(offers) == 6
    family = offers['family', 30]
    assert set(family) == {'name', 'code', 'days', 'device_limit', 'price', 'quote', 'reason'}
    assert (family['name'], family['device_limit'], family['price'], family['reason']) == ('Семейный', 10, 50000, None)
    upgrade = family['quote']
    assert (upgrade['action'], upgrade['credit'], upgrade['due']) == ('upgrade', 15000, 35000)
    assert datetime.fromisoformat(upgrade['end']) == clock[0] + timedelta(days=30)
    renewal = offers['standard', 90]['quote']
    assert (renewal['action'], renewal['credit'], renewal['due']) == ('renew', 0, 81000)
    assert datetime.fromisoformat(renewal['end']) == NOW + timedelta(days=120)
    assert offers['personal', 30]['reason'] == 'billing.downgrade'
    assert offers['personal', 30]['quote'] is None
    assert (await client.get(url)).json() == data
    assert (await client.post(url)).status_code == 405
    with Session(engine) as db:
        assert db.scalars(select(BillingOrder)).one().ref == order.ref
        assert db.scalars(select(BillingFulfillment)).one().transferred_to is None
        assert db.scalars(select(Subscription)).one().expires_at == NOW + timedelta(days=30)
        assert db.scalar(select(DemoGrant)) is None


async def test_billing_preview_handles_legacy_and_missing_tariffs(master_portal):
    client, engine, *_ = master_portal
    await login(master_portal)
    url = '/api/portal/billing/preview'
    data = (await client.get(url)).json()
    assert data['email_required'] is True
    assert all(row['quote'] is None and row['reason'] == 'billing.tariff' for row in data['offers'])
    with Session(engine) as db, db.begin():
        db.scalars(select(Subscription)).one().status = 'expired'
        db.add(Tariff(name='Стандарт', device_limit=5, term_days=30))
    offers = (await client.get(url)).json()['offers']
    assert [row['quote']['action'] for row in offers if row['quote']] == ['purchase', 'purchase']
    assert all(row['reason'] == 'billing.tariff' for row in offers if row['code'] != 'standard')


def tunnel_state(*, devices=None):
    return {'subscription': {'status': 'active'}, 'devices': devices or [],
            'tunnel': {'name': 'awg0', 'protocol': 'awg', 'public_key': 'server-public',
                       'endpoint': 'vpn.example:51820', 'dns_servers': ['10.0.0.1'],
                       'allowed_ips': ['0.0.0.0/0'], 'listen_port': 51820,
                       'subnet': '10.66.0.0/24', 'keepalive': 25,
                       'obfuscation': {'Jc': '8', 'Jmin': '25', 'Jmax': '87',
                                       'S1': '97', 'S2': '60',
                                       'H1': '462728319', 'H2': '1'}}}


def add_device(rig, *, node_key='node1', status='active', name='peer-one', label='Phone'):
    _, engine, _, key, _, _, _, _, ids = rig
    with Session(engine) as db:
        device = Device(account_id=ids['account'], node_id=ids[node_key],
                        node_subscriber=f"s{ids['account']}", name=name, label=label,
                        public_key='client-public', private_key=encrypt_secret(PRIVATE, key),
                        preshared_key=encrypt_secret(PRESHARED, key),
                        allowed_ips=['10.66.0.2/32'], status=status,
                        tunnel_name='awg0', created_at=NOW)
        db.add(device)
        db.commit()
        return device.id


async def test_criterion_1_login_valid_invalid_and_ambiguous(master_portal):
    client, engine, *_ = master_portal
    invalid = await client.post('/api/portal/login', json={
        'username': 'Alice', 'password': 'wrong'})
    assert invalid.status_code == 401
    assert invalid.json()['error']['code'] == 'auth.invalid_credentials'
    assert (await login(master_portal)).cookies.get(PORTAL_COOKIE)
    with Session(engine) as db:
        db.add(Account(display_name='Alice', telegram_chat_id='101',
                       password_hash=master_portal[4].state.portal_auth.hasher.hash(PORTAL_PASSWORD),
                       status='active', created_at=NOW))
        db.commit()
    ambiguous = await client.post('/api/portal/login', json={
        'username': 'Alice', 'password': PORTAL_PASSWORD})
    assert ambiguous.status_code == 409
    assert ambiguous.json()['error']['code'] == 'portal.name_ambiguous'


async def test_criterion_2_cookie_separation_and_me_expired_state(master_portal):
    client, engine, clock, *_ = master_portal
    assert (await client.post('/api/admin/setup', json={
        'password': 'administrator-password'})).status_code == 201
    assert (await client.post('/api/admin/login', json={
        'username': 'admin', 'password': 'administrator-password'})).status_code == 200
    await login(master_portal)
    assert client.cookies.get(ADMIN_COOKIE) and client.cookies.get(PORTAL_COOKIE)
    with Session(engine) as db:
        subscription = db.scalar(select(Subscription))
        subscription.expires_at = clock[0]
        db.commit()
    me = await client.get('/api/portal/me')
    assert me.status_code == 200
    assert me.json()['account'] == {'id': master_portal[-1]['account'],
                                    'display_name': 'Alice', 'email': None}
    assert me.json()['subscription']['status'] == 'expired'
    assert me.json()['subscription']['tariff'] == {'name': 'Base', 'device_limit': 8, 'term_days': 30}


async def test_criterion_3_list_merges_node_state(master_portal):
    client, _, _, _, _, states, calls, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = tunnel_state(devices=[{
        'name': 'peer-one', 'applied': True, 'last_handshake': 1234}])
    await login(master_portal)
    response = await client.get('/api/portal/devices')
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['devices'][0] == {
        'id': device_id, 'name': 'peer-one', 'label': 'Phone',
        'public_key': 'client-public', 'allowed_ips': ['10.66.0.2/32'],
        'status': 'active', 'last_handshake': 1234, 'applied': True}
    assert body['subscription'] == {'status': 'active'}
    assert body['tunnel']['name'] == 'awg0'
    assert ('state', 'https://n1', f"s{ids['account']}") in calls


async def test_criterion_4_bridge_failure_marks_devices_unavailable(master_portal):
    """An unreachable node hides its own devices, not the whole cabinet.

    The list stays 200 and every device of that node is reported as
    ``unavailable`` with no handshake and no export, so the subscriber sees an
    honest state instead of a dead screen; nothing is inferred as healthy.
    """
    client, _, _, _, _, states, _, _, ids = master_portal
    add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = BridgeError(503, 'node.unreachable')
    await login(master_portal)
    response = await client.get('/api/portal/devices')
    assert response.status_code == 200, response.text
    devices = response.json()['devices']
    assert [item['status'] for item in devices] == ['unavailable']
    assert devices[0]['applied'] is False
    assert devices[0]['last_handshake'] is None


async def test_criterion_5_create_picks_freest_ok_node_and_refuses_none(master_portal):
    client, engine, _, _, _, states, calls, _, ids = master_portal
    states[('https://n2', f"s{ids['account']}")] = tunnel_state()
    await login(master_portal)
    created = await client.post('/api/portal/devices', json={'label': 'Laptop'})
    assert created.status_code == 200, created.text
    with Session(engine) as db:
        device = db.get(Device, created.json()['device_id'])
        assert device.node_id == ids['node2'] and device.status == 'active'
        assert device.name == 'peer-created'
        for node in db.scalars(select(Node)):
            node.state = 'down'
        db.commit()
    assert any(call[:3] == ('device_op', 'https://n2', f"s{ids['account']}") for call in calls)
    denied = await client.post('/api/portal/devices', json={'label': 'Tablet'})
    assert denied.status_code == 409
    assert denied.json()['error']['code'] == 'master.no_node_available'


async def test_default_tunnel_from_node_setting_is_used_for_create(master_portal):
    """A node's default subscriber tunnel must be bound at create time."""
    client, engine, _, _, _, states, calls, _, ids = master_portal
    states[('https://n2', f"s{ids['account']}")] = tunnel_state()
    with Session(engine) as db:
        db.add(Setting(key=f"default_tunnel:{ids['node2']}", value='Abonent'))
        db.commit()
    await login(master_portal)
    created = await client.post('/api/portal/devices', json={'label': 'Default'})
    assert created.status_code == 200, created.text
    payloads = [call[3] for call in calls if call[0] == 'device_op'
                and call[3]['op'] == 'create']
    assert payloads and payloads[-1]['tunnel'] == 'Abonent'
    with Session(engine) as db:
        device = db.scalar(select(Device).where(Device.label == 'Default'))
        assert device.node_id == ids['node2']


async def test_criterion_6_queued_mutations_and_state_guards(master_portal):
    client, engine, _, _, _, _, _, pending_ops, _ = master_portal
    delete_id = add_device(master_portal, name='delete-me')
    deactivate_id = add_device(master_portal, name='deactivate-me', label='Laptop')
    activate_id = add_device(master_portal, status='inactive', name='activate-me', label='Tablet')
    await login(master_portal)
    pending_ops.add('delete')
    deleted = await client.delete(f'/api/portal/devices/{delete_id}')
    assert deleted.status_code == 202 and deleted.json()['status'] == 'pending'
    pending_ops.clear()
    deactivated = await client.post(f'/api/portal/devices/{deactivate_id}/deactivate')
    activated = await client.post(f'/api/portal/devices/{activate_id}/activate')
    assert deactivated.status_code == activated.status_code == 200
    assert (await client.post(f'/api/portal/devices/{deactivate_id}/deactivate')).status_code == 409
    assert (await client.post(f'/api/portal/devices/{activate_id}/activate')).status_code == 409
    assert (await client.post(f'/api/portal/devices/{delete_id}/activate')).json()[
        'error']['code'] == 'portal.operation_pending'
    with Session(engine) as db:
        assert {'delete', 'deactivate', 'activate'} <= {
            op.op for op in db.scalars(select(DeviceOp))}


async def test_criterion_7_conf_qr_amnezia_and_export_errors(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = tunnel_state()
    await login(master_portal)
    conf = await client.get(f'/api/portal/devices/{device_id}/export?format=conf')
    assert conf.status_code == 200, conf.text
    assert 'PrivateKey = ' + PRIVATE in conf.text
    assert 'PresharedKey = ' + PRESHARED in conf.text
    assert 'PublicKey = server-public' in conf.text
    assert conf.headers['Cache-Control'] == 'no-store'
    qr = await client.get(f'/api/portal/devices/{device_id}/export?format=qr')
    assert qr.status_code == 200 and qr.headers['content-type'] == 'image/png'
    amnezia = await client.get(f'/api/portal/devices/{device_id}/export?format=amnezia')
    assert amnezia.status_code == 200 and amnezia.text.startswith('vpn://')
    amnezia_qr = await client.get(f'/api/portal/devices/{device_id}/export?format=amnezia-qr')
    assert amnezia_qr.status_code == 200, amnezia_qr.text
    assert amnezia_qr.headers['content-type'] == 'image/png'
    assert 'Content-Disposition' not in amnezia_qr.headers
    assert amnezia_qr.content[:4] == bytes([0x89]) + b'PNG'

    invalid = await client.get(f'/api/portal/devices/{device_id}/export?format=txt')
    assert invalid.status_code == 422
    assert invalid.json()['error']['code'] == 'portal.export_format'
    states[('https://n1', f"s{ids['account']}")] = {
        'subscription': {'status': 'active'}, 'devices': [], 'tunnel': None}
    missing = await client.get(f'/api/portal/devices/{device_id}/export')
    assert missing.status_code == 503
    assert missing.json()['error']['code'] == 'portal.export_unavailable'


def awg31_state():
    state = tunnel_state()
    state['tunnel'].update({
        'obfuscation': {'Jc': '8', 'Jmin': '25', 'Jmax': '87', 'S1': '97', 'S2': '60',
                        'S3': '97', 'S4': '97', 'H1': '462728319', 'H2': '1',
                        'H3': '2', 'H4': '3'},
        'header_protection_key': 'hpk-secret', 'random_trailers': True,
        'disable_cookies': True, 'mtu': 1380})
    return state


async def test_mihomo_export_routes_ru_directly_and_carries_awg31(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = awg31_state()
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=mihomo')
    assert response.status_code == 200, response.text
    assert response.headers['Cache-Control'] == 'no-store'
    assert response.headers['content-type'].startswith('application/yaml')
    assert 'filename="peer-one.yaml"' in response.headers['content-disposition']
    text = response.text
    golden = (Path(__file__).parent / 'golden' / 'master-mihomo-awg31.yaml').read_text(encoding='utf-8')
    assert text == golden
    # Device identity and keys come from the master, the server key from the node.
    assert f'private-key: "{PRIVATE}"' in text
    assert f'preshared-key: "{PRESHARED}"' in text
    assert 'public-key: "server-public"' in text
    assert 'server: "vpn.example"' in text and 'port: 51820' in text
    assert 'ip: "10.66.0.2/32"' in text
    assert 'mtu: 1380' in text
    # AWG 3.1 must be selected explicitly, otherwise mihomo uses the legacy
    # implementation and rejects header protection and random trailers.
    assert 'amnezia-wg-option:' in text and 'version: 3' in text
    assert 'header-protection-key: "hpk-secret"' in text
    assert 'random-trailers: true' in text and 'disable-cookies: true' in text
    assert 'h1: 462728319' in text and 's4: 97' in text
    # Split contract: RU destinations leave through the subscriber's own
    # provider; only the rest enters the tunnel.
    assert 'enhanced-mode: "fake-ip"' in text
    assert '- "GEOIP,RU,DIRECT"' in text
    assert '- "MATCH,PROXY"' in text
    rules = text[text.index('rules:'):]
    assert rules.index('GEOIP,RU,DIRECT') < rules.index('MATCH,PROXY')


async def test_mihomo_export_pins_published_rule_providers(master_portal):
    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = tunnel_state()
    with Session(engine) as db:
        db.add(Setting(key='master_public_url', value='https://my.example'))
        db.add(RuleSet(kind='domain', source='ru-domains', version='ru-2026-11-01',
                       sha256='a' * 64, entries=2,
                       content='example.com\n+.example.net\n', created_at=NOW))
        db.add(RuleSet(kind='ipcidr', source='ru-ips', version='ru-ips-1', sha256='b' * 64,
                       entries=1, content='5.5.5.0/24\n', created_at=NOW))
        # Telegram lists are published into their own slots and must be routed
        # through the tunnel, ahead of the Russian direct rules.
        db.add(RuleSet(kind='domain', source='tg-domains', version='tg-domains-1',
                       sha256='c' * 64, entries=1, content='t.me\n', created_at=NOW))
        db.add(RuleSet(kind='ipcidr', source='tg-ips', version='tg-ips-1',
                       sha256='d' * 64, entries=1, content='91.108.56.0/22\n', created_at=NOW))
        db.commit()
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=mihomo')
    assert response.status_code == 200, response.text
    text = response.text
    assert 'rule-providers:' in text
    assert 'url: "https://my.example/api/rulesets/domain/ru-2026-11-01.yaml"' in text
    assert 'url: "https://my.example/api/rulesets/ipcidr/ru-ips-1.yaml"' in text
    assert 'url: "https://my.example/api/rulesets/domain/tg-domains-1.yaml"' in text
    assert 'url: "https://my.example/api/rulesets/ipcidr/tg-ips-1.yaml"' in text
    assert 'behavior: "domain"' in text and 'behavior: "ipcidr"' in text
    rules = text[text.index('rules:'):text.index('dns:')]
    # Telegram is forced into the tunnel before anything may send it direct.
    assert rules.index('RULE-SET,tg-domains,PROXY') < rules.index('RULE-SET,ru-domains,DIRECT')
    assert rules.index('RULE-SET,tg-ips,PROXY') < rules.index('RULE-SET,ru-ips,DIRECT')
    assert rules.index('RULE-SET,ru-domains,DIRECT') < rules.index('GEOIP,RU,DIRECT')
    assert rules.index('RULE-SET,ru-ips,DIRECT') < rules.index('MATCH,PROXY')


async def test_mihomo_export_omits_providers_without_public_url(master_portal):
    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = tunnel_state()
    with Session(engine) as db:
        db.add(RuleSet(kind='domain', version='ru-2026-11-01', sha256='a' * 64, entries=1,
                       content='example.com\n', created_at=NOW))
        db.commit()
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=mihomo')
    assert response.status_code == 200, response.text
    assert 'rule-providers' not in response.text


async def test_new_master_devices_get_no_preshared_key(master_portal):
    """mihomo (Clash Meta) cannot handshake an amneziawg-go peer that has a PSK.

    Reproduced against a local reference server: with PSK the client logs
    "invalid response message" and no handshake; without PSK it connects. So the
    master must not mint a PSK for devices it creates — otherwise the exported
    mihomo profile is dead on arrival.
    """
    _, engine, _, secret_key, _, _, _, _, ids = master_portal
    with Session(engine) as db:
        device = Device(account_id=ids['account'], node_id=1, label='psk-check',
                        node_subscriber=f"dev{ids['account']}",
                        allowed_ips=['10.66.66.250/32'], status='active')
        db.add(device)
        db.commit()
        _ensure_create_material(db, device, secret_key)
        db.commit()
        assert device.preshared_key is None
        assert device.public_key and device.private_key and device.name


async def test_stable_cabinet_link_signs_in_repeatedly_and_rotates(master_portal):
    client, engine, _, secret_key, _, _, _, _, ids = master_portal
    await login(master_portal)
    assert (await client.post('/api/portal/link/rotate')).status_code == 204

    with Session(engine) as db:
        row = db.get(PortalLink, ids['account'])
        assert row is not None
        token = decrypt_secret(row.token_secret, secret_key)
        assert row.token_hash == sha256(token.encode()).hexdigest()

    # The stored link keeps working: no single-use proof, no expiry.
    for _ in range(2):
        assert (await client.post('/api/portal/login/link',
                                  json={'token': token})).status_code == 200
    me = await client.get('/api/portal/me')
    assert me.status_code == 200 and me.json()['account']['id'] == ids['account']

    assert (await client.post('/api/portal/link/rotate')).status_code == 204
    with Session(engine) as db:
        rotated = decrypt_secret(db.get(PortalLink, ids['account']).token_secret, secret_key)
    assert rotated != token
    assert (await client.post('/api/portal/login/link',
                              json={'token': token})).status_code == 401
    assert (await client.post('/api/portal/login/link',
                              json={'token': rotated})).status_code == 200


async def test_subscription_link_is_issued_once_serves_yaml_and_is_revocable(master_portal):
    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = awg31_state()
    assert (await client.post(f'/api/portal/devices/{device_id}/subscription')).status_code == 401
    await login(master_portal)

    issued = await client.post(f'/api/portal/devices/{device_id}/subscription')
    assert issued.status_code == 201, issued.text
    url = issued.json()['url']
    assert url.startswith('https://master.test/api/portal/sub/')
    # The link is drawn as a QR for phone clients; only the issue response can
    # carry it because the master stores the token hash alone.
    assert issued.json()['qr'].startswith('data:image/png;base64,')
    assert issued.json()['clash_url'] == 'clash://install-config?url=' + url
    assert issued.json()['conf_url'] == url + '?format=conf'
    assert issued.json()['amnezia_url'] == url + '?format=amnezia'
    token = url.rsplit('/', 1)[-1]
    with Session(engine) as db:
        row = db.get(DeviceSubscription, device_id)
        assert row is not None and row.token_hash != token and len(row.token_hash) == 64

    served = await client.get(f'/api/portal/sub/{token}')
    assert served.status_code == 200, served.text
    assert served.headers['Cache-Control'] == 'no-store'
    assert 'amnezia-wg-option:' in served.text and 'GEOIP,RU,DIRECT' in served.text

    # Native Vell Client consumes the same credential with ?format=conf.
    native = await client.get(f'/api/portal/sub/{token}?format=conf')
    assert native.status_code == 200, native.text
    assert '[Interface]' in native.text and 'PrivateKey =' in native.text
    assert '[Peer]' in native.text and 'Endpoint =' in native.text
    assert 'amnezia-wg-option:' not in native.text
    amnezia = await client.get(f'/api/portal/sub/{token}?format=amnezia')
    assert amnezia.status_code == 200 and amnezia.text.startswith('vpn://')

    # The link is stable: asking again returns the same token, and the cabinet can
    # redisplay it (and its QR) because the token is stored encrypted as well.
    state = (await client.get(f'/api/portal/devices/{device_id}/subscription')).json()
    assert state['active'] is True and state['last_used_at'] is not None
    assert state['url'] == url and state['qr'].startswith('data:image/png;base64,')

    again = await client.post(f'/api/portal/devices/{device_id}/subscription')
    assert again.status_code == 200 and again.json()['created'] is False
    assert again.json()['url'] == url
    assert (await client.get(f'/api/portal/sub/{token}')).status_code == 200

    rotated = await client.post(f'/api/portal/devices/{device_id}/subscription/rotate')
    assert rotated.status_code == 200 and rotated.json()['created'] is True
    assert rotated.json()['url'] != url
    assert (await client.get(f'/api/portal/sub/{token}')).status_code == 404

    new_token = rotated.json()['url'].rsplit('/', 1)[-1]
    assert (await client.delete(f'/api/portal/devices/{device_id}/subscription')).status_code == 204
    assert (await client.get(f'/api/portal/sub/{new_token}')).status_code == 404


async def test_subscription_link_dies_with_expired_subscription_and_removed_device(master_portal):
    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = tunnel_state()
    await login(master_portal)
    token = (await client.post(
        f'/api/portal/devices/{device_id}/subscription')).json()['url'].rsplit('/', 1)[-1]
    with Session(engine) as db:
        subscription = db.scalar(select(Subscription).where(Subscription.account_id == ids['account']))
        assert subscription is not None
        subscription.expires_at = NOW - timedelta(days=1)
        db.commit()
    expired = await client.get(f'/api/portal/sub/{token}')
    assert expired.status_code == 403
    assert expired.json()['error']['code'] == 'portal.subscription_expired'
    with Session(engine) as db:
        subscription = db.scalar(select(Subscription).where(Subscription.account_id == ids['account']))
        assert subscription is not None
        subscription.expires_at = NOW + timedelta(days=30)
        device = db.get(Device, device_id)
        assert device is not None
        device.status = 'removed'
        db.commit()
    gone = await client.get(f'/api/portal/sub/{token}')
    assert gone.status_code == 404
    assert gone.json()['error']['code'] == 'portal.subscription_link_invalid'


async def test_mihomo_export_refuses_awg3_without_header_protection(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    state = awg31_state()
    state['tunnel']['header_protection_key'] = None
    states[('https://n1', f"s{ids['account']}")] = state
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=mihomo')
    assert response.status_code == 503
    assert response.json()['error']['code'] == 'portal.export_unavailable'
    assert 'hpk-secret' not in response.text


async def test_mihomo_export_plain_wireguard_has_no_awg_block(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    state = tunnel_state()
    state['tunnel']['protocol'] = 'wg'
    states[('https://n1', f"s{ids['account']}")] = state
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=mihomo')
    assert response.status_code == 200, response.text
    assert 'amnezia-wg-option' not in response.text
    assert 'type: "wireguard"' in response.text



async def test_criterion_8_expired_subscription_blocks_all_mutations_me_works(master_portal):
    client, engine, clock, *_ = master_portal
    active_id = add_device(master_portal, name='active-one')
    inactive_id = add_device(master_portal, status='inactive', name='inactive-one')
    master_portal[5][('https://n1', f"s{master_portal[-1]['account']}")] = tunnel_state()
    await login(master_portal)
    with Session(engine) as db:
        subscription = db.scalar(select(Subscription))
        subscription.expires_at = clock[0]
        db.commit()
    responses = [
        await client.post('/api/portal/devices', json={'label': 'New'}),
        await client.delete(f'/api/portal/devices/{active_id}'),
        await client.post(f'/api/portal/devices/{inactive_id}/activate'),
        await client.post(f'/api/portal/devices/{active_id}/deactivate'),
        await client.get(f'/api/portal/devices/{active_id}/export?format=conf'),
    ]
    assert responses[-1].status_code == 403, 'expired account must not retrieve private config'
    assert all(response.status_code == 403 for response in responses)
    assert all(response.json()['error']['code'] == 'portal.subscription_expired'
               for response in responses)
    assert (await client.get('/api/portal/me')).status_code == 200


async def test_criterion_9_json_gets_never_expose_secret_material(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = tunnel_state(devices=[{
        'name': 'peer-one', 'applied': True, 'last_handshake': None}])
    await login(master_portal)
    responses = [await client.get('/api/portal/me'),
                 await client.get('/api/portal/devices'),
                 await client.get('/health')]
    for response in responses:
        assert response.status_code == 200
        assert PRIVATE not in response.text and PRESHARED not in response.text
        assert 'ciphertext' not in response.text


async def test_mihomo_export_drops_the_tunnel_gateway_as_resolver(master_portal):
    """The node's tunnel gateway does not answer DNS; keeping it stalls lookups."""
    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    state = awg31_state()
    state['tunnel']['subnet'] = '10.66.66.1/24'
    state['tunnel']['dns_servers'] = ['10.66.66.1', '1.1.1.1']
    states[('https://n1', f"s{ids['account']}")] = state
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=mihomo')
    assert response.status_code == 200, response.text
    text = response.text
    nameserver = text[text.index('  nameserver:'):text.index('  proxy-server-nameserver:')]
    assert '1.1.1.1' in nameserver and '10.66.66.1' not in nameserver


async def test_vless_export_uses_the_node_inbound_and_stable_device_uuid(master_portal):
    from vs_router.generators.vless_uri import device_uuid

    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    state = awg31_state()
    state['inbound'] = {'tag': 'vless_in', 'listen_port': 443,
                        'server_name': 'www.microsoft.com',
                        'public_key': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
                        'short_ids': ['0123abcd'], 'flow': 'xtls-rprx-vision',
                        'users': ['s1_peer-one']}
    states[('https://n1', f"s{ids['account']}")] = state
    with Session(engine) as db:
        node = db.scalar(select(Node).where(Node.name == 'n1'))
        node.public_entry = '203.0.113.9:443'
        db.commit()
        public_key = db.get(Device, device_id).public_key
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=vless')
    assert response.status_code == 200, response.text
    link = response.text
    assert link.startswith(f'vless://{device_uuid(public_key)}@203.0.113.9:443?')
    assert 'security=reality' in link and 'sid=0123abcd' in link and 'flow=xtls-rprx-vision' in link
    # Nothing secret: no private key, no bridge token inside the link.
    assert 'gAAAA' not in link


async def test_subscription_link_serves_a_singbox_profile(master_portal):
    """ADR-0034 slice 4: the stable token also delivers a sing-box profile.

    The same URL the cabinet already shows selects the profile with
    ``?format=``; the default stays the mihomo YAML so existing clients are
    untouched, and the body is the base64 blob subscriptions expect.
    """
    from vs_router.generators.vless_uri import device_uuid

    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    state = awg31_state()
    state['inbound'] = {'tag': 'vless_in', 'listen_port': 443,
                        'server_name': 'www.microsoft.com',
                        'public_key': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
                        'short_ids': ['0123abcd'], 'flow': 'xtls-rprx-vision',
                        'users': ['s1_peer-one']}
    states[('https://n1', f"s{ids['account']}")] = state
    with Session(engine) as db:
        node = db.scalar(select(Node).where(Node.name == 'n1'))
        node.public_entry = '203.0.113.9:443'
        db.commit()
        public_key = db.get(Device, device_id).public_key
    await login(master_portal)

    issued = await client.post(f'/api/portal/devices/{device_id}/subscription')
    assert issued.status_code == 201, issued.text
    url = issued.json()['url']
    assert issued.json()['singbox_url'] == url + '?format=singbox'
    token = url.rsplit('/', 1)[-1]

    served = await client.get(f'/api/portal/sub/{token}?format=singbox')
    assert served.status_code == 200, served.text
    assert served.headers['Cache-Control'] == 'no-store'
    body = base64.b64decode(served.text).decode()
    assert body.startswith(f'vless://{device_uuid(public_key)}@203.0.113.9:443?')
    assert 'security=reality' in body and body.endswith('\n')
    assert 'gAAAA' not in body

    # Default profile and an unknown format keep their old behaviour.
    default = await client.get(f'/api/portal/sub/{token}')
    assert default.status_code == 200 and 'amnezia-wg-option:' in default.text
    assert (await client.get(f'/api/portal/sub/{token}?format=bogus')).status_code == 422

    # Rotation invalidates both profiles together: one token, one credential.
    rotated = await client.post(f'/api/portal/devices/{device_id}/subscription/rotate')
    assert rotated.status_code == 200
    assert (await client.get(f'/api/portal/sub/{token}?format=singbox')).status_code == 404


async def test_singbox_export_refuses_without_an_inbound(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = awg31_state()   # no inbound
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=singbox')
    assert response.status_code == 409
    assert response.json()['error']['code'] == 'portal.inbound_unavailable'


async def test_vless_export_refuses_without_an_inbound(master_portal):
    client, _, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = awg31_state()   # no 'inbound'
    await login(master_portal)
    response = await client.get(f'/api/portal/devices/{device_id}/export?format=vless')
    assert response.status_code == 409
    assert response.json()['error']['code'] == 'portal.inbound_unavailable'


async def test_native_client_discovers_subscriptions_without_telegram(master_portal):
    client, engine, _, _, _, states, _, _, ids = master_portal
    device_id = add_device(master_portal)
    states[('https://n1', f"s{ids['account']}")] = awg31_state()
    link = portal_link_token(engine, ids['account'], NOW)

    invalid = await client.post('/api/client/subscriptions', json={'token': 'nope'})
    assert invalid.status_code == 401
    assert invalid.json()['error']['code'] == 'auth.invalid_credentials'

    response = await client.post('/api/client/subscriptions', json={'token': link})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['account']['id'] == ids['account']
    assert body['subscription']['status'] == 'active'
    assert len(body['profiles']) == 1
    profile = body['profiles'][0]
    assert profile['device_id'] == device_id and profile['label'] == 'Phone'
    assert profile['url'].endswith('?format=conf')
    assert profile['qr'].startswith('data:image/png;base64,')

    # The conf link is a working native profile and the token is idempotent.
    served = await client.get(profile['url'])
    assert served.status_code == 200 and 'PrivateKey =' in served.text
    again = await client.post('/api/client/subscriptions', json={'token': link})
    assert again.json()['profiles'][0]['url'] == profile['url']

    # Expired entitlement hides devices instead of handing out dead profiles.
    with Session(engine) as db:
        subscription = db.scalar(select(Subscription).where(
            Subscription.account_id == ids['account']))
        assert subscription is not None
        subscription.expires_at = NOW - timedelta(days=1)
        db.commit()
    expired = await client.post('/api/client/subscriptions', json={'token': link})
    assert expired.status_code == 200
    assert expired.json()['subscription']['status'] == 'expired'
    assert expired.json()['profiles'] == []


async def test_admin_can_issue_client_credential_without_telegram(master_portal):
    client, engine, _, _, _, _, _, _, ids = master_portal
    assert (await client.post('/api/admin/setup', json={
        'password': 'administrator-password'})).status_code == 201
    assert (await client.post('/api/admin/login', json={
        'username': 'admin', 'password': 'administrator-password'})).status_code == 200
    issued = await client.post(f"/api/master-admin/subscribers/{ids['account']}/portal-link")
    assert issued.status_code == 200, issued.text
    token = issued.json()['token']
    assert token and issued.json()['cabinet_url'].endswith('#link=' + token)
    response = await client.post('/api/client/subscriptions', json={'token': token})
    assert response.status_code == 200 and response.json()['account']['id'] == ids['account']


async def test_native_client_registers_with_one_time_invite(master_portal):
    client, engine, _, _, _, _, _, _, ids = master_portal
    invalid = await client.post('/api/client/register',
                                json={'code': 'not-a-real-invite', 'display_name': 'Ира',
                                      **await proof(client)})
    assert invalid.status_code == 400
    assert invalid.json()['error']['code'] == 'client.invite_invalid'

    assert (await client.post('/api/admin/setup', json={
        'password': 'administrator-password'})).status_code == 201
    assert (await client.post('/api/admin/login', json={
        'username': 'admin', 'password': 'administrator-password'})).status_code == 200
    issued = await client.post('/api/master-admin/invites', json={'ttl_hours': 24})
    assert issued.status_code == 201, issued.text
    code = issued.json()['code']
    with Session(engine) as db:
        invite = db.scalar(select(ClientInvite))
        assert invite is not None and invite.token_hash != code and invite.used_at is None

    registered = await client.post('/api/client/register',
                                   json={'code': code, 'display_name': '  Новый  ',
                                         **await proof(client)})
    assert registered.status_code == 200, registered.text
    body = registered.json()
    assert body['account']['display_name'] == 'Новый'
    assert body['account']['id'] != ids['account']
    # A synthetic client registration confirms neither email nor Telegram:
    # no demo and no device until one of those proofs is supplied (S2a).
    assert body['subscription']['status'] == 'inactive'
    assert body['token']

    discovery = await client.post('/api/client/subscriptions', json={'token': body['token']})
    assert discovery.status_code == 200
    assert discovery.json()['subscription']['status'] == 'inactive'
    assert discovery.json()['profiles'] == []
    assert (await client.post('/api/portal/login/link',
                              json={'token': body['token']})).status_code == 200

    # Код одноразовый: повторная регистрация невозможна.
    again = await client.post('/api/client/register',
                              json={'code': code, 'display_name': 'ДUBL', **await proof(client)})
    assert again.status_code == 400
    assert again.json()['error']['code'] == 'client.invite_invalid'
    with Session(engine) as db:
        invite = db.scalar(select(ClientInvite))
        assert invite is not None and invite.used_at is not None


async def test_open_registration_without_invite_or_telegram(master_portal):
    client, engine, _, _, _, _, _, _, ids = master_portal
    response = await client.post('/api/client/register',
                                 json={'display_name': 'Самoreg', **await proof(client)})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['account']['id'] != ids['account']
    assert body['account']['display_name'] == 'Самoreg'
    assert body['subscription']['status'] == 'inactive'
    assert body['token']

    discovery = await client.post('/api/client/subscriptions', json={'token': body['token']})
    assert discovery.status_code == 200
    assert discovery.json()['account']['display_name'] == 'Самoreg'
    assert discovery.json()['subscription']['status'] == 'inactive'
    with Session(engine) as db:
        from vs_master.models import Subscription as _Sub
        assert db.scalar(select(_Sub).where(
            _Sub.account_id == body['account']['id'])) is None
    with Session(engine) as db:
        account = db.get(Account, body['account']['id'])
        assert account is not None
        assert account.telegram_chat_id.startswith('client:')
        assert account.telegram_linked_at is None


async def test_bad_proof_burns_challenge(master_portal):
    client, *_ = master_portal
    challenge = (await client.get('/api/client/register/challenge')).json()
    bad = await client.post('/api/client/register',
                            json={'display_name': 'X', 'challenge': challenge['challenge'],
                                  'nonce': 'definitely-wrong', 'device_id': 'a' * 64})
    assert bad.status_code == 400
    assert bad.json()['error']['code'] == 'client.pow_invalid'
    replay = await client.post('/api/client/register',
                               json={'display_name': 'X', 'challenge': challenge['challenge'],
                                     'nonce': solve_challenge(challenge['challenge'],
                                                              challenge['difficulty']),
                                     'device_id': 'a' * 64})
    assert replay.status_code == 400
    assert replay.json()['error']['code'] == 'client.pow_invalid'


async def test_daily_registration_cap_per_device(master_portal, monkeypatch):
    client, *_ = master_portal
    monkeypatch.setattr('vs_master.client_api.MAX_REGISTRATIONS_PER_DAY', 1)
    first = await client.post('/api/client/register',
                              json={'display_name': 'Первый', **await proof(client)})
    assert first.status_code == 200, first.text
    second = await client.post('/api/client/register',
                               json={'display_name': 'Второй', **await proof(client)})
    assert second.status_code == 429
    assert second.json()['error']['code'] == 'client.registration_limit'
    # Другое устройство не блокируется лимитом первого, даже с тем же IP.
    other = await client.post('/api/client/register',
                              json={'display_name': 'Другое',
                                    **await proof(client, device_id='b' * 64)})
    assert other.status_code == 200, other.text


async def test_payment_checkout_is_configurable_but_no_aggregator_yet(master_portal):
    client, engine, _, _, _, _, _, _, ids = master_portal
    device_id = add_device(master_portal)
    await login(master_portal)
    issued = await client.post(f'/api/portal/devices/{device_id}/subscription')
    token = issued.json()['url'].rsplit('/', 1)[-1]
    assert (await client.post('/api/client/checkout', json={'token': token})).status_code == 404

    assert (await client.post('/api/admin/setup', json={
        'password': 'administrator-password'})).status_code == 201
    assert (await client.post('/api/admin/login', json={
        'username': 'admin', 'password': 'administrator-password'})).status_code == 200
    bad = await client.put('/api/master-admin/payment-settings',
                           json={'checkout_url': 'http://pay.example'})
    assert bad.status_code == 422
    good = await client.put('/api/master-admin/payment-settings',
                            json={'checkout_url': 'https://pay.example/vell',
                                  'provider_name': 'later'})
    assert good.status_code == 200
    checkout = await client.post('/api/client/checkout', json={'token': token})
    assert checkout.status_code == 200
    assert checkout.json() == {'checkout_url': 'https://pay.example/vell',
                               'provider': 'later'}


async def claim_demo_for_account(engine, client, account_id, token, email):
    """Simulate a confirmed address, then claim through real discovery."""
    with Session(engine) as db:
        account = db.get(Account, account_id)
        account.email = email
        db.commit()
    response = await client.post('/api/client/subscriptions', json={'token': token})
    assert response.status_code == 200
    assert response.json()['subscription']['status'] == 'active'
    assert response.json()['subscription']['tariff']['name'] == 'Demo'
    return response



async def test_client_creates_device_and_then_sees_a_profile(master_portal):
    client, engine, _, _, _, _, _, _, _ = master_portal
    registered = await client.post('/api/client/register',
                                   json={'display_name': 'Сам', **await proof(client)})
    assert registered.status_code == 200, registered.text
    token = registered.json()['token']
    await claim_demo_for_account(engine, client, registered.json()['account']['id'], token,
                                 'samoreg@example.test')

    created = await client.post('/api/client/devices',
                                json={'token': token, 'label': 'Телефон'})
    assert created.status_code in (200, 202), created.text
    with Session(engine) as db:
        account_id = registered.json()['account']['id']
        devices = list(db.scalars(select(Device).where(Device.account_id == account_id)))
        assert len(devices) == 1

    discovery = await client.post('/api/client/subscriptions', json={'token': token})
    assert discovery.status_code == 200
    assert len(discovery.json()['profiles']) == 1


async def test_demo_tariff_allows_only_one_device(master_portal):
    client, engine, *_ = master_portal
    registered = await client.post('/api/client/register',
                                   json={'display_name': 'Демо', **await proof(client)})
    assert registered.status_code == 200, registered.text
    token = registered.json()['token']
    await claim_demo_for_account(engine, client, registered.json()['account']['id'], token,
                                 'demo@example.test')
    assert (await client.post('/api/client/devices',
                              json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    second = await client.post('/api/client/devices',
                               json={'token': token, 'label': 'Второй'})
    assert second.status_code == 403
    assert second.json()['error']['code'] == 'portal.device_limit'


async def test_demo_cannot_share_but_paid_can_join_with_scoped_token(master_portal):
    client, engine, *_ = master_portal
    registered = await client.post('/api/client/register',
                                   json={'display_name': 'Владелец', **await proof(client)})
    assert registered.status_code == 200, registered.text
    token = registered.json()['token']
    account_id = registered.json()['account']['id']
    await claim_demo_for_account(engine, client, account_id, token, 'owner@example.test')

    denied = await client.post('/api/client/share', json={'token': token})
    assert denied.status_code == 403
    assert denied.json()['error']['code'] == 'client.share_not_allowed'

    with Session(engine) as db:
        paid = Tariff(name='Paid', device_limit=5, term_days=30, created_at=NOW)
        db.add(paid)
        db.flush()
        # An eligible demo has no timer and no subscription row yet; an
        # explicit paid grant is a separate row and takes precedence.
        sub = db.scalar(select(Subscription).where(Subscription.account_id == account_id))
        assert sub is None
        db.add(Subscription(account_id=account_id, tariff_id=paid.id, kind='paid',
                            expires_at=NOW + timedelta(days=30), status='active',
                            updated_at=NOW))
        db.commit()

    assert (await client.post('/api/client/devices',
                              json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    shared = await client.post('/api/client/share', json={'token': token})
    assert shared.status_code == 200, shared.text
    code = shared.json()['code']

    joined = await client.post('/api/client/join', json={
        'code': code, 'label': 'Второй', 'device_id': 'b' * 64})
    assert joined.status_code == 200, joined.text
    joined_token = joined.json()['token']
    assert joined_token != token

    owner = await client.post('/api/client/subscriptions', json={'token': token})
    assert owner.status_code == 200
    assert owner.json()['share']['allowed'] is True
    assert len(owner.json()['profiles']) == 2
    assert [p['in_use'] for p in owner.json()['profiles']] == [False, True]

    scoped = await client.post('/api/client/subscriptions', json={'token': joined_token})
    assert scoped.status_code == 200
    assert len(scoped.json()['profiles']) == 1
    assert scoped.json()['profiles'][0]['in_use'] is False

    for path, payload in (('/api/client/share', {'token': joined_token}),
                          ('/api/client/devices', {'token': joined_token, 'label': 'x'})):
        blocked = await client.post(path, json=payload)
        assert blocked.status_code == 403
        assert blocked.json()['error']['code'] == 'client.share_not_allowed'
