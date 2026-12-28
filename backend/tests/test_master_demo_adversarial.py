"""Independent adversarial probes for S2a demo (review-only additions).

Covers gaps the implementer's suite does not exercise: tariff identity by
``kind`` rather than name, admin paid override of a demo row, the cumulative
cap across UTC days, concurrent first devices, and legacy-annulment when the
old Demo tariff was renamed before migration 0028.
"""
import threading
from datetime import timedelta

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from test_master_demo import NOW, rig  # noqa: F401 - shared fixture
from vs_master import demo
from vs_master.device_service import create_device
from vs_master.models import (Account, Base, DemoGrant, Device, DeviceOp, Node,
                              Subscription, Tariff, TrafficUsage, make_engine)
from vs_master.worker import process_pending, sync_traffic_usage
from vs_router.api.errors import APIError
from vs_router.secrets import encrypt_secret

pytestmark = pytest.mark.anyio
GIB = 1024 ** 3


class _Bridge:
    """Node stub that ACKs every operation immediately."""

    def __init__(self, base_url, token):
        self.base_url = base_url

    def device_op(self, subscriber, payload):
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
        return {'status': 'applied'}

    def renew(self, subscriber, payload):
        return {'status': 'applied'}


async def test_share_permission_follows_kind_not_tariff_name(rig):
    """Renaming tariffs must not flip demo/paid identity or share permission."""
    with Session(rig.engine) as db:
        db.get(Tariff, rig.ids['demo']).name = 'Base-renamed'
        db.get(Tariff, rig.ids['paid']).name = 'Demo-renamed'
        db.commit()
    demo_view = (await rig.discover(rig.ids['email'])).json()
    paid_view = (await rig.discover(rig.ids['anon'])).json()
    assert demo_view['subscription']['kind'] == 'demo'
    assert demo_view['share']['allowed'] is False
    assert paid_view['subscription']['kind'] == 'paid'
    assert paid_view['share']['allowed'] is True
    # The demo account still cannot mint a share code for a join.
    denied = await rig.client.post('/api/client/share', json={
        'token': rig.token(rig.ids['email'])})
    assert denied.status_code == 403
    assert denied.json()['error']['code'] == 'client.share_not_allowed'


async def test_admin_paid_override_of_demo_row_then_expiry_never_reissues(rig):
    """A paid admin renewal replaces the demo gate; demo stays consumed."""
    assert (await rig.client.post('/api/admin/setup', json={
        'password': 'administrator-password'})).status_code == 201
    assert (await rig.client.post('/api/admin/login', json={
        'username': 'admin', 'password': 'administrator-password'})).status_code == 200
    account_id = rig.ids['tg']
    token = rig.token(account_id)
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        deadline = db.get(DemoGrant, account_id).expires_at
        assert deadline == NOW + timedelta(hours=72)
    renewed = await rig.client.put(f'/api/master-admin/subscribers/{account_id}/subscription',
                                   json={'tariff_id': rig.ids['paid'], 'days': 1})
    assert renewed.status_code == 200, renewed.text
    with Session(rig.engine) as db:
        rows = list(db.scalars(select(Subscription).where(
            Subscription.account_id == account_id)))
        assert len(rows) == 1 and rows[0].kind == 'paid'
        assert rows[0].tariff_id == rig.ids['paid']
    # Admin renewal adds days to the existing deadline (72h demo + 1 day).
    rig.advance(hours=97)
    process_pending(rig.engine, None, rig.clock[0])
    # The paid row must stay paid and no demo subscription may reappear.
    with Session(rig.engine) as db:
        assert db.scalar(select(Subscription.kind).where(
            Subscription.account_id == account_id)) == 'paid'
        assert db.scalar(select(Subscription.status).where(
            Subscription.account_id == account_id)) == 'expired'
    payload = (await rig.discover(account_id)).json()
    view = payload['subscription']
    assert view['status'] == 'expired'
    assert payload['profiles'] == []
    # A lapsed paid grant is reported as paid history; the consumed demo
    # marker must not become the visible entitlement again.
    assert view['kind'] == 'paid'
    assert view['expires_at'] is not None
    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, account_id)
        assert grant.state == 'exhausted'
        assert db.scalar(select(Subscription.id).where(
            Subscription.account_id == account_id, Subscription.kind == 'demo')) is None
    blocked = await rig.client.post('/api/client/devices',
                                    json={'token': token, 'label': 'Второй'})
    assert blocked.status_code == 403


async def test_demo_3gib_cap_is_cumulative_across_utc_days(rig):
    """Day rollover must carry the baseline so spend from two days adds up."""
    account_id = rig.ids['tg']
    assert (await rig.client.post('/api/client/devices', json={
        'token': rig.token(account_id), 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        key = db.scalar(select(Device.public_key).where(Device.account_id == account_id))
    with Session(rig.engine) as db:
        db.add(TrafficUsage(account_id=account_id, device_id=db.scalar(
            select(Device.id).where(Device.account_id == account_id)),
            day=NOW.date(), bytes=2 * GIB, rx_total=2 * GIB, tx_total=0,
            updated_at=NOW))
        db.commit()
    tomorrow = NOW + timedelta(days=1)
    with Session(rig.engine) as db:
        node = db.get(Node, rig.ids['node'])
        sync_traffic_usage(db, node, {'awg0': [
            {'public_key': key, 'rx_bytes': int(3.2 * GIB), 'tx_bytes': 0}]}, tomorrow)
    with Session(rig.engine) as db:
        assert demo.cumulative_bytes(db, account_id) == pytest.approx(int(3.2 * GIB), rel=0.01)
        assert db.get(DemoGrant, account_id).state == 'exhausted'
        assert db.get(DemoGrant, account_id).reason == 'bytes'
        assert db.scalar(select(DeviceOp.id).where(
            DeviceOp.detail == demo.DEMO_DEACTIVATE)) is not None


async def test_suspended_demo_account_is_not_active_for_node(rig):
    """A suspended account must not keep demo entitlement on the node."""
    from vs_master.worker import _entitlement

    account_id = rig.ids['email']
    assert (await rig.client.post('/api/client/devices', json={
        'token': rig.token(account_id), 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        db.get(Account, account_id).status = 'disabled'
        db.commit()
    with Session(rig.engine) as db:
        value = _entitlement(db, account_id, rig.clock[0])
    assert value['status'] == 'expired'


def test_concurrent_first_devices_start_one_timer(tmp_path, monkeypatch):
    """Two simultaneous first-device calls must yield one grant and one timer."""
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    key = Fernet.generate_key()
    engine = make_engine(f"sqlite:///{tmp_path / 'race.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        demo_tariff = Tariff(name='Demo', kind='demo', device_limit=1, term_days=7,
                             daily_traffic_limit_mb=None, created_at=NOW)
        node = Node(name='n1', bridge_url='https://n1',
                    bridge_token=encrypt_secret('token', key), capacity=5, enabled=True,
                    state='ok', active_peers=0, created_at=NOW)
        account = Account(display_name='Race', email='race@example.test',
                          telegram_chat_id='email:race', password_hash='x',
                          status='active', created_at=NOW)
        db.add_all([demo_tariff, node, account])
        db.flush()
        demo.claim(db, account, NOW)
        account_id, node_id = account.id, node.id
        db.commit()

    barrier = threading.Barrier(2)
    lock = threading.Lock()
    errors, results = [], []

    def create():
        with Session(engine) as db:
            account_row = db.get(Account, account_id)
            barrier.wait(timeout=15)
            try:
                result = create_device(
                    db, account_row, 'Телефон', engine=engine,
                    node_client_factory=lambda _node: _Bridge('https://n1', 'token'),
                    device_lock=lock, now=NOW)
                results.append(result)
            except APIError as exc:
                # The losing concurrent request is denied by the one-device
                # tariff; it must never create a second timer or peer.
                errors.append(exc)
            except Exception as exc:  # noqa: BLE001 - collect race failures
                errors.append(exc)

    threads = [threading.Thread(target=create) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert len(results) == 1, results
    assert all(isinstance(exc, APIError) and exc.code == 'portal.device_limit'
               for exc in errors), errors
    with Session(engine) as db:
        grants = list(db.scalars(select(DemoGrant).where(
            DemoGrant.account_id == account_id)))
        assert len(grants) == 1
        assert grants[0].state == 'active'
        assert grants[0].expires_at == NOW + timedelta(hours=72)
        subs = list(db.scalars(select(Subscription).where(
            Subscription.account_id == account_id)))
        assert len(subs) == 1 and subs[0].kind == 'demo'
        assert subs[0].expires_at == NOW + timedelta(hours=72)
        devices = list(db.scalars(select(Device).where(
            Device.account_id == account_id)))
        assert len(devices) == 1, [d.id for d in devices]
    engine.dispose()


def test_migration_annuls_old_demo_even_if_tariff_was_renamed(tmp_path, monkeypatch):
    """O5 annulment must not depend on a mutable tariff *name*."""
    from pathlib import Path
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    url = f"sqlite:///{tmp_path / 'renamed-demo.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master' / 'alembic.ini'))
    command.upgrade(config, '0027_master_release_uploads')
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO master_nodes (id, name, bridge_url, bridge_token, capacity, "
                "enabled, active_peers, state, created_at) VALUES (1, 'n1', 'https://n1', "
                "'{\"secret\": \"x\"}', 5, 1, 0, 'ok', '2026-11-30')"))
            connection.execute(text(
                "INSERT INTO master_accounts (id, display_name, telegram_chat_id, "
                "password_hash, status, created_at) VALUES (1, 'Old', '111', 'x', 'active', "
                "'2026-11-30')"))
            # Simulate a pre-0028 operator rename of the seeded Demo tariff.
            connection.execute(text("UPDATE master_tariffs SET name = 'Демо' WHERE name = 'Demo'"))
            renamed_id = connection.scalar(text(
                "SELECT id FROM master_tariffs WHERE name = 'Демо'"))
            connection.execute(text(
                "INSERT INTO master_subscriptions (account_id, tariff_id, expires_at, status, "
                "updated_at) SELECT 1, id, '2027-01-01', 'active', '2026-11-30' "
                "FROM master_tariffs WHERE name = 'Демо'"))
        # Fail closed: no silent 'paid' default and no heuristic provenance
        # for a renamed legacy Demo; the operator must answer the preflight.
        with pytest.raises(RuntimeError,
                           match='VS_MASTER_LEGACY_DEMO_TARIFF_IDS'):
            command.upgrade(config, 'head')
        with engine.begin() as connection:
            assert connection.scalar(text(
                'SELECT version_num FROM alembic_version')) == '0027_master_release_uploads'
            assert connection.scalar(text(
                "SELECT status FROM master_subscriptions WHERE account_id = 1")) == 'active'
            # Operator restores the historical name and records the explicit audit.
            connection.execute(text("UPDATE master_tariffs SET name = 'Demo' "
                                    "WHERE name = 'Демо'"))
        monkeypatch.setenv('VS_MASTER_LEGACY_DEMO_TARIFF_IDS', str(renamed_id))
        command.upgrade(config, 'head')
        with engine.connect() as connection:
            assert connection.scalar(text('SELECT version_num FROM alembic_version')) == (
                ScriptDirectory.from_config(config).get_current_head())
            assert connection.scalar(text(
                "SELECT kind FROM master_subscriptions WHERE account_id = 1")) == 'legacy_demo'
            assert connection.scalar(text(
                "SELECT state FROM master_demo_grants WHERE account_id = 1")) == 'legacy'
    finally:
        engine.dispose()
