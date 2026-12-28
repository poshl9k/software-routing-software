"""S5a local checkout: no HTTP callback, provider, Telegram or node traffic."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from typing import Any

import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session

from vs_master import billing
from vs_master.models import (Account, Base, BillingFulfillment, BillingOrder, BillingRefund,
                              DemoGrant, Device, DeviceOp, Node, Subscription,
                              SubscriptionNotification, Tariff, make_engine)
from vs_router.schema import EncryptedSecret

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)


@pytest.fixture
def engine(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'billing.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db, db.begin():
        for i in (1, 2):
            db.add(Account(id=i, display_name='Test', telegram_chat_id=str(i),
                           telegram_linked_at=NOW, telegram_linked_chat_id=str(i),
                           password_hash='unused', email=f'test{i}@example.org'))
        for i, (name, limit) in enumerate([('Личный', 2), ('Стандарт', 5), ('Семейный', 10)], 1):
            db.add(Tariff(id=i, name=name, device_limit=limit, term_days=30))
    try:
        yield engine
    finally:
        engine.dispose()


def order(engine, key='a', code='standard', days=30, now=NOW, owner=1):
    return billing.create_order(engine, account_id=owner, request_key=key, code=code, days=days, now=now)


def pay(engine, row, now=NOW, **overrides):
    fields: dict[str, Any] = dict(account_id=row.account_id, ref=row.ref, amount=row.due, currency='RUB',
                                  charge_id='test:' + row.ref, now=now)
    return billing.confirm_payment(engine, **(fields | overrides))


def test_purchase_renew_and_upgrade_with_future_period(engine):
    first = order(engine)
    assert (first.action, first.price, first.credit, first.due) == ('purchase', 30000, 0, 30000)
    with Session(engine) as db:
        assert db.scalar(select(Subscription)) is None
    paid = NOW + timedelta(minutes=2)
    assert pay(engine, first, paid).end == paid + 30 * DAY
    now = paid + 15 * DAY
    second = order(engine, 'b', now=now)
    assert second.action == 'renew'
    assert pay(engine, second, now).end == now + 45 * DAY
    with pytest.raises(ValueError, match='billing.minimum'):
        order(engine, 'short', 'family', now=now)
    third = order(engine, 'c', 'family', 90, now)
    assert (third.action, third.credit, third.due) == ('upgrade', 45000, 90000)
    assert pay(engine, third, now).end == now + 90 * DAY
    with Session(engine) as db:
        assert db.get(BillingFulfillment, first.ref).transferred_to == third.ref
        assert db.get(BillingFulfillment, second.ref).transferred_to == third.ref
        assert db.scalars(select(Subscription)).one().tariff_id == 3
    with pytest.raises(ValueError, match='billing.downgrade'):
        order(engine, 'd', now=now)


def test_upgrade_twice_does_not_reuse_transferred_credit(engine):
    a = order(engine, code='personal')
    pay(engine, a)
    b = order(engine, 'b')
    assert (b.credit, b.due) == (15000, 15000)
    pay(engine, b)
    c = order(engine, 'c', 'family', now=NOW + 15 * DAY)
    assert (c.credit, c.due) == (15000, 35000)
    assert pay(engine, c, NOW + 15 * DAY).end == NOW + 45 * DAY
    with pytest.raises(ValueError, match='billing.transferred'):
        refund(engine, a, 1, 'late', NOW + 15 * DAY)


def refund(engine, row, amount, reference, now=NOW):
    return billing.record_manual_refund(engine, ref=row.ref, amount=amount, reference=reference,
                                        actor='support', now=now)


def test_manual_refunds_are_bounded_idempotent_and_invalidate_old_credit(engine):
    a = order(engine)
    pay(engine, a)
    b = order(engine, 'b', 'family')
    refund(engine, a, 5000, 'r1')
    refund(engine, a, 5000, 'r1')
    for value, key in [(0, 'zero'), (-1, 'neg'), (5001, 'r1'), (25001, 'r2'), (True, 'bool')]:
        with pytest.raises(ValueError):
            refund(engine, a, value, key)
    with pytest.raises(ValueError, match='billing.stale'):
        pay(engine, b)
    later = NOW + 15 * DAY
    c = order(engine, 'c', 'family', now=later)
    assert (c.credit, c.due) == (10000, 40000)
    with Session(engine) as db:
        assert db.scalars(select(BillingRefund)).one().amount == 5000
        assert db.scalars(select(Subscription)).one().expires_at == NOW + 30 * DAY


def test_requires_verified_email_active_account_and_matching_tariff(engine):
    with Session(engine) as db, db.begin():
        db.get(Account, 1).email = None
        db.get(Account, 2).status = 'disabled'
    for owner in (1, 2):
        with pytest.raises(ValueError, match='billing.account'):
            order(engine, owner=owner)
    with Session(engine) as db, db.begin():
        db.get(Account, 1).email = 'new@example.org'
        db.get(Tariff, 2).device_limit = 3
    with pytest.raises(ValueError, match='billing.tariff'):
        order(engine)


def test_early_admin_expiry_cannot_resurrect_old_paid_periods(engine):
    pay(engine, order(engine))
    with Session(engine) as db, db.begin():
        sub = db.scalars(select(Subscription)).one()
        sub.status = 'expired'
        sub.expires_at = NOW + DAY
    with pytest.raises(ValueError, match='billing.invalid_history'):
        order(engine, 'second', now=NOW + 2 * DAY)


def test_charge_bound_to_owner_amount_currency_and_one_order(engine):
    a = order(engine)
    other = order(engine, owner=2)
    for change in (dict(account_id=2), dict(amount=29999), dict(currency='XTR'),
                   dict(amount=30000.0), dict(charge_id=''), dict(ref='absent')):
        with pytest.raises(ValueError):
            pay(engine, a, NOW, **change)
    with Session(engine) as db:
        assert db.scalar(select(Subscription)) is None
    pay(engine, a, charge_id='internal:1')
    with pytest.raises(ValueError, match='billing.charge'):
        pay(engine, other, charge_id='internal:1')
    with pytest.raises(ValueError, match='billing.charge'):
        pay(engine, a, charge_id='internal:2')
    with pytest.raises(ValueError):
        pay(engine, a, amount=1, charge_id='internal:1')
    with Session(engine) as db:
        assert db.scalars(select(Subscription)).one().account_id == 1


def test_snapshot_and_pending_deadline(engine):
    a = order(engine)
    assert order(engine).ref == a.ref
    with pytest.raises(ValueError, match='billing.request'):
        order(engine, code='family')
    with pytest.raises(ValueError, match='billing.expired'):
        pay(engine, a, a.valid_until)
    b = order(engine, 'b', now=a.valid_until)
    with Session(engine) as db, db.begin():
        assert db.get(BillingOrder, a.ref).state == 'expired'
        db.get(Tariff, 2).price_amount = '999'
    assert pay(engine, b, a.valid_until).end == a.valid_until + DAY * 30
    assert order(engine, 'b', now=a.valid_until).state == 'paid'
    with Session(engine) as db:
        assert db.get(BillingOrder, b.ref).due == 30000


def test_changed_entitlement_does_not_get_overwritten(engine):
    a = order(engine)
    with Session(engine) as db, db.begin():
        db.add(Subscription(account_id=1, tariff_id=2, expires_at=NOW + 5 * DAY))
    with pytest.raises(ValueError, match='billing.stale'):
        pay(engine, a)
    with Session(engine) as db:
        assert db.scalars(select(Subscription)).one().expires_at == NOW + 5 * DAY


def test_gift_not_credited_and_expired_subscription_restarts_at_payment(engine):
    with Session(engine) as db, db.begin():
        db.add(Subscription(account_id=1, tariff_id=2, expires_at=NOW + 5 * DAY))
    a = order(engine, code='family')
    assert a.credit == 0
    later = NOW + 6 * DAY
    b = order(engine, 'b', now=later)
    assert pay(engine, b, later).end == later + 30 * DAY


def test_demo_transition_and_concurrent_duplicates(engine):
    with Session(engine) as db, db.begin():
        db.add(Tariff(id=4, name='Demo', kind='demo', term_days=3, device_limit=1))
        db.add(Node(id=1, name='node', bridge_url='https://node.invalid',
                    bridge_token=EncryptedSecret(ciphertext='gAAAA-demo-test')))
        db.flush()
        db.add(DemoGrant(account_id=1, state='active'))
        db.add(Subscription(account_id=1, tariff_id=4, kind='demo', expires_at=NOW + 3 * DAY))
        db.add(Device(node_id=1, account_id=1, node_subscriber='demo', label='Phone', status='active'))
    barrier = Barrier(2)

    def create(key):
        barrier.wait(timeout=10)
        try:
            return order(engine, key)
        except ValueError as exc:
            assert str(exc) == 'billing.pending'
            return None

    def confirm(row):
        barrier.wait(timeout=10)
        return pay(engine, row).end

    with ThreadPoolExecutor(max_workers=2) as pool:
        row, = [v for v in pool.map(create, ['x', 'y']) if v]
        assert row.credit == 0
        assert list(pool.map(confirm, [row, row])) == [NOW + 30 * DAY] * 2
    assert pay(engine, row, NOW + 40 * DAY).end == NOW + 30 * DAY
    with Session(engine) as db:
        assert db.scalars(select(Subscription)).one().kind == 'paid'
        assert db.scalars(select(BillingFulfillment)).one().order_ref == row.ref
        assert db.scalars(select(DeviceOp)).one().op == 'expire'
        assert db.scalars(select(SubscriptionNotification)).one().kind == 'active'
        assert db.get(DemoGrant, 1).state == 'exhausted'
        assert db.scalars(select(Device)).one().status == 'active'


def test_crash_rolls_back_grant_and_retry_recovers(engine):
    a = order(engine)

    def fail(conn, cursor, statement, params, ctx, many):
        if statement.startswith('INSERT INTO master_billing_fulfillments'):
            raise RuntimeError('simulated crash')

    event.listen(engine, 'before_cursor_execute', fail)
    try:
        with pytest.raises(RuntimeError, match='simulated crash'):
            pay(engine, a)
    finally:
        event.remove(engine, 'before_cursor_execute', fail)
    with Session(engine) as db:
        assert db.get(BillingOrder, a.ref).state == 'pending'
        assert db.scalar(select(Subscription)) is None
        assert db.scalar(select(SubscriptionNotification)) is None
    assert pay(engine, a).end == NOW + 30 * DAY
