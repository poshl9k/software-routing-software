"""Residual S2a correctness checks: discovery provenance and lazy eligibility.

Uses the real master app/SQLite rig from ``test_master_demo``; only the node
bridge is faked. No live database is touched.
"""
import threading
from datetime import timedelta
from hashlib import sha256

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.orm import Session

from test_master_demo import NOW, anyio_backend, rig  # noqa: F401 - shared fixtures
from vs_master import demo
from vs_master.models import (Account, Audit, Base, DemoGrant, Device, DeviceOp,
                              EmailProof, Subscription, Tariff, make_engine)
from vs_master.worker import _entitlement

pytestmark = pytest.mark.anyio


async def test_expired_paid_history_does_not_fall_back_to_exhausted_demo(rig):
    """An old demo must not be reported as the current kind after paid expiry."""
    account_id = rig.ids['email']
    with Session(rig.engine) as db:
        db.add_all([
            DemoGrant(account_id=account_id, state='exhausted', reason='bytes',
                      claimed_at=NOW, first_device_at=NOW,
                      expires_at=NOW + timedelta(hours=72), updated_at=NOW),
            Subscription(account_id=account_id, tariff_id=rig.ids['demo'], kind='demo',
                         expires_at=NOW + timedelta(hours=72), status='expired',
                         updated_at=NOW),
        ])
        db.flush()
        db.add(Subscription(account_id=account_id, tariff_id=rig.ids['paid'], kind='paid',
                            expires_at=NOW - timedelta(hours=1), status='expired',
                            updated_at=NOW))
        db.commit()
    payload = (await rig.discover(account_id)).json()
    view = payload['subscription']
    assert view['kind'] == 'paid'
    assert view['status'] == 'expired'
    assert view['tariff']['id'] == rig.ids['paid']
    assert view['expires_at'] == (NOW - timedelta(hours=1)).isoformat()
    assert view['cumulative']['limit_bytes'] is None
    assert view['daily']['limit_mb'] == 100
    assert payload['share']['allowed'] is False
    assert payload['profiles'] == []
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id).state == 'exhausted'
        assert db.get(DemoGrant, account_id).reason == 'bytes'
    denied = await rig.client.post('/api/client/devices',
                                   json={'token': rig.token(account_id), 'label': 'Нет'})
    assert denied.status_code == 403


async def test_expired_paid_history_does_not_fall_back_to_legacy_demo(rig):
    """The same provenance rule applies to annulled historical Demo rows."""
    account_id = rig.ids['email']
    with Session(rig.engine) as db:
        db.add_all([
            DemoGrant(account_id=account_id, state='legacy', reason='time',
                      claimed_at=NOW, expires_at=NOW + timedelta(days=7), updated_at=NOW),
            Subscription(account_id=account_id, tariff_id=rig.ids['demo'],
                         kind='legacy_demo', expires_at=NOW + timedelta(days=7),
                         status='expired', updated_at=NOW),
        ])
        db.flush()
        db.add(Subscription(account_id=account_id, tariff_id=rig.ids['paid'], kind='paid',
                            expires_at=NOW - timedelta(days=1), status='expired',
                            updated_at=NOW))
        db.commit()
    view = (await rig.discover(account_id)).json()['subscription']
    assert view['kind'] == 'paid'
    assert view['status'] == 'expired'
    assert view['demo']['state'] is None


async def test_unused_demo_right_survives_lapsed_paid_history(rig):
    """Only *issued* demo history is overridden by a later paid grant."""
    account_id = rig.ids['email']
    with Session(rig.engine) as db:
        db.add(DemoGrant(account_id=account_id, state='eligible', claimed_at=NOW,
                         updated_at=NOW))
        db.add(Subscription(account_id=account_id, tariff_id=rig.ids['paid'], kind='paid',
                            expires_at=NOW - timedelta(days=1), status='expired',
                            updated_at=NOW))
        db.commit()
    view = (await rig.discover(account_id)).json()['subscription']
    assert view['kind'] == 'demo'
    assert view['status'] == 'active'
    assert view['expires_at'] is None
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id).state == 'eligible'
        assert db.scalar(select(Subscription.kind).where(
            Subscription.account_id == account_id)) == 'paid'


async def test_converted_demo_paid_grant_is_consumed_without_stale_active_payload(rig):
    """Admin conversion to paid must not leave a live demo entitlement behind."""
    account_id = rig.ids['tg']
    created = await rig.client.post('/api/client/devices',
                                    json={'token': rig.token(account_id), 'label': 'Первый'})
    assert created.status_code in (200, 202), created.text
    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, account_id)
        assert grant.state == 'active'
        row = db.scalar(select(Subscription).where(Subscription.account_id == account_id))
        assert row.kind == 'demo' and row.status == 'active'
        # This is the state an admin paid grant leaves after replacing the demo row.
        row.kind = 'paid'
        row.tariff_id = rig.ids['paid']
        row.expires_at = NOW + timedelta(days=1)
        db.commit()
    paid_view = (await rig.discover(account_id)).json()
    assert paid_view['subscription']['kind'] == 'paid'
    assert paid_view['subscription']['status'] == 'active'
    assert paid_view['subscription']['tariff']['id'] == rig.ids['paid']
    with Session(rig.engine) as db:
        assert _entitlement(db, account_id, rig.clock[0])['status'] == 'active'

    rig.advance(days=2)
    expired = (await rig.discover(account_id)).json()
    assert expired['subscription']['kind'] == 'paid'
    assert expired['subscription']['status'] == 'expired'
    assert expired['profiles'] == []
    with Session(rig.engine) as db:
        assert _entitlement(db, account_id, rig.clock[0])['status'] == 'expired'
        grant = db.get(DemoGrant, account_id)
        assert grant.state == 'exhausted'
        assert db.scalar(select(Subscription.id).where(
            Subscription.account_id == account_id, Subscription.kind == 'demo')) is None
    denied = await rig.client.post('/api/client/devices',
                                   json={'token': rig.token(account_id), 'label': 'Второй'})
    assert denied.status_code == 403


async def test_email_confirm_is_lazy_claim_without_demo_reissue(rig):
    """/email/confirm verifies ownership; the one-time claim happens on demand."""
    account_id = rig.ids['tg']
    raw = 'verify-token'
    with Session(rig.engine) as db:
        db.add(EmailProof(token_hash=sha256(raw.encode()).hexdigest(), account_id=account_id,
                          kind='verify', email='new@example.test', password_revision=0,
                          expires_at=NOW + timedelta(hours=1)))
        db.commit()
    confirmed = await rig.client.post('/api/portal/email/confirm', json={'token': raw})
    assert confirmed.status_code == 204, confirmed.text
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id) is None
        assert db.scalar(select(Subscription).where(
            Subscription.account_id == account_id)) is None

    first = (await rig.discover(account_id)).json()['subscription']
    assert first['kind'] == 'demo'
    assert first['status'] == 'active'
    assert first['expires_at'] is None
    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, account_id)
        assert grant.state == 'eligible' and grant.expires_at is None
    await rig.discover(account_id)
    with Session(rig.engine) as db:
        assert len(list(db.scalars(select(DemoGrant).where(
            DemoGrant.account_id == account_id)))) == 1

    with Session(rig.engine) as db:
        grant = db.get(DemoGrant, account_id)
        demo.mark_exhausted(db, account_id, grant, 'bytes', rig.clock[0])
        db.commit()
    after = (await rig.discover(account_id)).json()['subscription']
    assert after['status'] == 'limit'
    assert after['kind'] == 'demo'
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id).state == 'exhausted'
        # No device was ever created, so no demo subscription was minted and
        # the exhausted marker must not cause one to appear on discovery.
        assert db.scalar(select(Subscription.id).where(
            Subscription.kind == 'demo')) is None



async def _admin(rig):
    """Authenticate the shared rig once for direct admin subscription writes."""
    assert (await rig.client.post('/api/admin/setup', json={
        'password': 'administrator-password'})).status_code == 201
    assert (await rig.client.post('/api/admin/login', json={
        'username': 'admin', 'password': 'administrator-password'})).status_code == 200


async def test_admin_paid_conversion_consumes_issued_demo_before_discovery(rig):
    """The admin write itself consumes the marker; no discovery is required."""
    await _admin(rig)
    account_id = rig.ids['tg']
    token = rig.token(account_id)
    assert (await rig.client.post('/api/client/devices',
                                  json={'token': token, 'label': 'Первый'})).status_code in (200, 202)
    with Session(rig.engine) as db:
        device_id = db.scalar(select(Device.id).where(Device.account_id == account_id))
        assert db.get(DemoGrant, account_id).state == 'active'

    response = await rig.client.put(
        f'/api/master-admin/subscribers/{account_id}/subscription',
        json={'tariff_id': rig.ids['paid'], 'days': 30})
    assert response.status_code == 200, response.text
    assert response.json()['tariff_id'] == rig.ids['paid']
    assert response.json()['status'] == 'active'

    # Inspect the database immediately: no entitlement read has happened yet.
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id).state == 'exhausted'
        assert db.scalar(select(Subscription.kind).where(
            Subscription.account_id == account_id)) == 'paid'
        consumed = list(db.scalars(select(Audit).where(Audit.action == 'demo.consumed')))
        assert len(consumed) == 1 and consumed[0].detail == 'paid_conversion'
        # Paid now covers the existing peer: no demo deactivation was queued.
        assert db.get(Device, device_id).status == 'active'
        assert db.scalar(select(DeviceOp.id).where(
            DeviceOp.detail == demo.DEMO_DEACTIVATE)) is None

    view = (await rig.discover(account_id)).json()
    assert view['subscription']['kind'] == 'paid'
    assert view['subscription']['status'] == 'active'
    assert view['subscription']['tariff']['id'] == rig.ids['paid']
    assert view['share']['allowed'] is True
    await rig.discover(account_id)
    with Session(rig.engine) as db:
        assert len(list(db.scalars(select(Audit).where(
            Audit.action == 'demo.consumed')))) == 1


async def test_repeated_entitlement_reads_consume_once_without_duplicate_audit(rig):
    """Legacy conversions still reconcile lazily, but exactly once."""
    account_id = rig.ids['tg']
    with Session(rig.engine) as db:
        db.add(DemoGrant(account_id=account_id, state='active', claimed_at=NOW,
                         first_device_at=NOW, expires_at=NOW + timedelta(hours=72),
                         updated_at=NOW))
        db.add(Subscription(account_id=account_id, tariff_id=rig.ids['paid'], kind='paid',
                            expires_at=NOW + timedelta(days=30), status='active',
                            updated_at=NOW))
        db.commit()
    for _ in range(3):
        with Session(rig.engine) as db:
            view, active = demo.entitlement(db, account_id, NOW)
            db.commit()
        assert view['kind'] == 'paid' and active is True
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id).state == 'exhausted'
        assert len(list(db.scalars(select(Audit).where(
            Audit.action == 'demo.consumed')))) == 1


def test_concurrent_entitlement_reads_write_one_consumed_audit(tmp_path, monkeypatch):
    """Two simultaneous reads must not each persist a conversion audit."""
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    engine = make_engine(f"sqlite:///{tmp_path / 'consume-race.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all([
            Tariff(name='Demo', kind='demo', device_limit=1, term_days=7,
                   daily_traffic_limit_mb=None, created_at=NOW),
            Tariff(name='Base', device_limit=5, term_days=30,
                   daily_traffic_limit_mb=None, created_at=NOW),
            Account(display_name='Race', telegram_chat_id='777', email='race@example.test',
                    password_hash='x', status='active', created_at=NOW),
        ])
        db.flush()
        account_id = db.scalar(select(Account.id))
        paid_id = db.scalar(select(Tariff.id).where(Tariff.name == 'Base'))
        db.add(DemoGrant(account_id=account_id, state='active', claimed_at=NOW,
                         first_device_at=NOW, expires_at=NOW + timedelta(hours=72),
                         updated_at=NOW))
        db.add(Subscription(account_id=account_id, tariff_id=paid_id, kind='paid',
                            expires_at=NOW + timedelta(days=30), status='active',
                            updated_at=NOW))
        db.commit()
    barrier = threading.Barrier(2)
    errors = []

    def read():
        try:
            with Session(engine) as session:
                barrier.wait(timeout=10)
                demo.entitlement(session, account_id, NOW)
                session.commit()
        except Exception as exc:  # noqa: BLE001 - collect race failures
            errors.append(exc)

    threads = [threading.Thread(target=read) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    assert not errors, errors
    with Session(engine) as db:
        assert db.get(DemoGrant, account_id).state == 'exhausted'
        assert len(list(db.scalars(select(Audit).where(
            Audit.action == 'demo.consumed')))) == 1
    engine.dispose()


async def test_admin_paid_grant_keeps_unstarted_demo_eligibility(rig):
    """An eligible, unstarted right is not spent by an admin paid grant."""
    await _admin(rig)
    account_id = rig.ids['email']
    first = (await rig.discover(account_id)).json()['subscription']
    assert first['kind'] == 'demo' and first['expires_at'] is None
    response = await rig.client.put(
        f'/api/master-admin/subscribers/{account_id}/subscription',
        json={'tariff_id': rig.ids['paid'], 'days': 30})
    assert response.status_code == 200, response.text
    with Session(rig.engine) as db:
        assert db.get(DemoGrant, account_id).state == 'eligible'
        assert db.scalar(select(Audit.id).where(Audit.action == 'demo.consumed')) is None

    rig.advance(days=31)
    later = (await rig.discover(account_id)).json()['subscription']
    assert later['kind'] == 'demo'
    assert later['status'] == 'active'
    assert later['expires_at'] is None
