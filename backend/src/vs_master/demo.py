"""S2a: the one-time, account-wide Demo entitlement (D6, owner decision O5).

Demo identity is a durable marker (``Tariff.kind`` / ``Subscription.kind``),
never the tariff's display name. ``DemoGrant`` is the single source of truth
for "already issued": an eligible claim has NO timer until the first device is
created, and an exhausted/legacy grant is terminal. Traffic is charged from
persisted per-device/per-UTC-day rows, so cumulative usage survives a day
boundary, a worker restart and a peer counter reset.
"""
from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from vs_router.api.errors import APIError

from .models import (Account, Audit, DemoGrant, Device, DeviceOp, Subscription, Tariff,
                     TrafficUsage, utcnow)

DEMO_TTL = timedelta(hours=72)
DEMO_LIMIT_BYTES = 3 * 1024 ** 3
DEMO_DEVICE_LIMIT = 1
DEMO_DEACTIVATE = 'demo_limit_deactivate'
TERMINAL_STATES = ('exhausted', 'legacy')


def cumulative_bytes(db, account_id):
    """All rx+tx ever charged to this account, across devices and UTC days."""
    return int(db.scalar(select(func.coalesce(func.sum(TrafficUsage.bytes), 0)).where(
        TrafficUsage.account_id == account_id)) or 0)


def daily_bytes(db, account_id, now):
    return int(db.scalar(select(func.coalesce(func.sum(TrafficUsage.bytes), 0)).where(
        TrafficUsage.account_id == account_id, TrafficUsage.day == now.date())) or 0)


def identity_eligible(account):
    """Confirmed email or an authenticated, linked Telegram identity only."""
    return bool(account and account.status == 'active' and (
        account.email is not None or (
            account.telegram_linked_at is not None
            and account.telegram_linked_chat_id == account.telegram_chat_id)))


def demo_tariff(db):
    return db.scalar(select(Tariff).where(Tariff.kind == 'demo').order_by(Tariff.id))


def _active_paid(db, account_id, now):
    sub = db.scalar(select(Subscription).where(
        Subscription.account_id == account_id, Subscription.kind == 'paid',
        Subscription.status == 'active', Subscription.expires_at > now).order_by(
            Subscription.id.desc()))
    return sub is not None


def _newest_subscription(db, account_id):
    """The account's current grant history is its newest row, not its first."""
    return db.scalar(select(Subscription).where(
        Subscription.account_id == account_id).order_by(Subscription.id.desc()))


def claim(db, account, now):
    """Claim the one-time right once; never renew an earlier grant.

    A savepoint makes concurrent first-device/discovery requests safe: the
    losing request re-reads the single durable row instead of issuing a second
    demo. Accounts that already have paid access do not spend their one right
    merely by using the paid service.
    """
    if account is None or not identity_eligible(account):
        return None
    existing = db.get(DemoGrant, account.id)
    if existing is not None:
        return existing
    if _active_paid(db, account.id, now):
        return None
    grant = DemoGrant(account_id=account.id, state='eligible', claimed_at=now, updated_at=now)
    try:
        with db.begin_nested():
            db.add(grant)
            db.flush()
    except IntegrityError:
        db.expire_all()
        return db.get(DemoGrant, account.id)
    db.add(Audit(actor=str(account.id), action='demo.claim', detail=str(account.id), at=now))
    return grant


def activate(db, account, now):
    """Start the 72h timer at the first device, in the caller's transaction."""
    grant = db.get(DemoGrant, account.id) or claim(db, account, now)
    if grant is None:
        raise APIError(403, 'demo.not_eligible')
    if grant.state == 'active':
        return grant
    if grant.state in TERMINAL_STATES:
        raise APIError(403, 'demo.already_used')
    if grant.state != 'eligible':
        raise APIError(403, 'demo.not_eligible')
    tariff = demo_tariff(db)
    if tariff is None:
        raise APIError(409, 'demo.tariff_unavailable')
    deadline = now + DEMO_TTL
    grant.state, grant.reason = 'active', None
    grant.first_device_at, grant.expires_at, grant.updated_at = now, deadline, now
    db.add(Subscription(account_id=account.id, tariff_id=tariff.id, expires_at=deadline,
                        status='active', kind='demo', updated_at=now))
    db.add(Audit(actor=str(account.id), action='demo.activate', detail=str(account.id), at=now))
    db.flush()
    return grant


def consume_for_paid(db, account_id, now):
    """Spend an already-issued demo right when a paid grant takes over.

    The compare-and-update touches only an ``active`` grant: an ``eligible``
    (unstarted) right keeps its one-time eligibility, and terminal grants are
    left alone. Devices are deliberately NOT deactivated — the paid grant now
    covers them. Only the transaction that actually flips the state writes the
    audit, so repeated or concurrent entitlement reads cannot duplicate it.
    """
    result = db.execute(
        update(DemoGrant)
        .where(DemoGrant.account_id == account_id, DemoGrant.state == 'active')
        .values(state='exhausted', reason=None, updated_at=now)
        .execution_options(synchronize_session='fetch'))
    if result.rowcount != 1:
        return False
    db.add(Audit(actor=str(account_id), action='demo.consumed',
                 detail='paid_conversion', at=now))
    return True


def _has_op(db, device_id, op, detail):
    return db.scalar(select(DeviceOp.id).where(
        DeviceOp.device_id == device_id, DeviceOp.op == op, DeviceOp.detail == detail,
        DeviceOp.status.in_(('pending', 'applied')))) is not None


def mark_exhausted(db, account_id, grant, reason, now):
    """Terminal stop: expire the grant once and durably deactivate its peers."""
    if grant.state == 'exhausted':
        return
    grant.state, grant.reason, grant.updated_at = 'exhausted', reason, now
    subscription = db.scalar(select(Subscription).where(
        Subscription.account_id == account_id, Subscription.kind == 'demo').order_by(
            Subscription.id.desc()))
    if subscription is not None and subscription.status == 'active':
        subscription.status, subscription.updated_at = 'expired', now
    for device in db.scalars(select(Device).where(
            Device.account_id == account_id, Device.status == 'active')):
        if not _has_op(db, device.id, 'deactivate', DEMO_DEACTIVATE):
            db.add(DeviceOp(account_id=account_id, node_id=device.node_id,
                            device_id=device.id, op='deactivate', status='pending',
                            detail=DEMO_DEACTIVATE, created_at=now))
    db.add(Audit(actor=str(account_id), action='demo.exhausted', detail=reason, at=now))
    db.flush()


def _tariff_view(tariff, *, demo):
    return {'id': tariff.id, 'name': tariff.name, 'device_limit': tariff.device_limit,
            'term_days': tariff.term_days,
            'daily_traffic_limit_mb': tariff.daily_traffic_limit_mb if not demo else None}


def entitlement(db, account_id, now, *, claim_right=False):
    """Return (view, active) for a demo or paid account.

    ``limit`` (bytes spent) and ``expired`` (72h elapsed) are distinct states;
    both are terminal for Demo but not for paid tariffs, whose daily quota is
    still restored by the worker on the next UTC day.
    """
    account = db.get(Account, account_id)
    if claim_right:
        claim(db, account, now)
    used = cumulative_bytes(db, account_id)
    view = {'status': 'inactive', 'expires_at': None, 'kind': None, 'tariff': None,
            'device_limit': None, 'daily': {'used_bytes': daily_bytes(db, account_id, now),
                                            'limit_mb': None},
            'cumulative': {'used_bytes': used, 'limit_bytes': None},
            'demo': {'state': None, 'first_device_at': None}}

    grant = db.get(DemoGrant, account_id)
    paid_active = db.scalar(select(Subscription).where(
        Subscription.account_id == account_id, Subscription.kind == 'paid',
        Subscription.status == 'active', Subscription.expires_at > now).order_by(
            Subscription.id.desc()))
    latest = _newest_subscription(db, account_id)
    # A paid grant that has since lapsed is still the account's latest history,
    # but it only overrides an *issued* demo right. An `eligible` grant has no
    # demo subscription and no spent time: the one-time right is still unused.
    demo_was_issued = grant is not None and grant.state != 'eligible'
    paid_history = latest is not None and latest.kind == 'paid' and demo_was_issued
    if paid_active is None and not paid_history and grant is not None and grant.state == 'legacy':
        # Annulled Demo history: consumed, but never an entitlement again.
        view.update(status='expired', kind='legacy_demo', expires_at=grant.expires_at,
                    cumulative={'used_bytes': used, 'limit_bytes': DEMO_LIMIT_BYTES},
                    demo={'state': 'legacy', 'first_device_at': grant.first_device_at})
        return view, False
    # A later paid subscription always wins over spent/expired Demo history:
    # an exhausted old demo must not deny paid service. Consume a still-live
    # demo right when an admin converted the demo row to a paid grant; unlike
    # mark_exhausted this must not deactivate devices now covered by paid.
    if paid_history and grant is not None and grant.state == 'active':
        # Legacy/concurrent reconciliation: the admin write already persists
        # this for new conversions. The atomic compare/update keeps the audit
        # idempotent when several entitlement reads race on an old row.
        consume_for_paid(db, account_id, now)
        grant = db.get(DemoGrant, account_id)
    # A disabled account must not keep a demo entitlement even when the grant
    # row and its 72h deadline are still live. The paid branch below applies
    # the same rule; demo must not be the exception (worker entitlement push
    # reads this decision as the node's authoritative status).
    if (account is not None and account.status == 'active' and paid_active is None
            and not paid_history and grant is not None and grant.state != 'legacy'):
        tariff = demo_tariff(db)
        if tariff is None:
            raise APIError(409, 'demo.tariff_unavailable')
        status = 'active'
        deadline = grant.expires_at
        if grant.state == 'eligible':
            # No device yet: no timer, by design (D6).
            deadline = None
        elif grant.state == 'active':
            # If an active grant's demo subscription was superseded by an
            # explicit paid grant, the one-time right is spent, not revived
            # when that paid subscription later lapses.
            demo_sub = db.scalar(select(Subscription.id).where(
                Subscription.account_id == account_id, Subscription.kind == 'demo',
                Subscription.status == 'active').order_by(Subscription.id.desc()))
            if demo_sub is None:
                mark_exhausted(db, account_id, grant, 'time', now)
                status = 'expired'
            elif used >= DEMO_LIMIT_BYTES:
                mark_exhausted(db, account_id, grant, 'bytes', now)
                status = 'limit'
            elif deadline is None or now >= deadline:
                mark_exhausted(db, account_id, grant, 'time', now)
                status = 'expired'
            else:
                status = 'active'
        else:
            status = 'limit' if grant.reason == 'bytes' else 'expired'
        view.update(status=status, kind='demo', expires_at=deadline,
                    device_limit=DEMO_DEVICE_LIMIT,
                    tariff=_tariff_view(tariff, demo=True),
                    cumulative={'used_bytes': used, 'limit_bytes': DEMO_LIMIT_BYTES},
                    demo={'state': grant.state, 'first_device_at': grant.first_device_at})
        return view, status == 'active'

    subscription = paid_active or latest
    if subscription is None:
        return view, False
    tariff = db.get(Tariff, subscription.tariff_id)
    if subscription.kind in ('demo', 'legacy_demo'):
        # Defensive fallback for a row written without its grant marker.
        view.update(status='expired', kind='legacy_demo' if subscription.kind ==
                    'legacy_demo' else 'demo', expires_at=subscription.expires_at,
                    cumulative={'used_bytes': used, 'limit_bytes': DEMO_LIMIT_BYTES},
                    demo={'state': 'legacy', 'first_device_at': None})
        return view, False
    if tariff is None:
        return view, False
    active = (account is not None and account.status == 'active'
              and subscription.status == 'active' and subscription.expires_at > now)
    limit_mb = tariff.daily_traffic_limit_mb
    status = 'active' if active else 'expired'
    if active and limit_mb is not None and view['daily']['used_bytes'] >= limit_mb * 1024 * 1024:
        status = 'limit'
    view.update(status=status, kind='paid', expires_at=subscription.expires_at,
                device_limit=tariff.device_limit, tariff=_tariff_view(tariff, demo=False),
                daily={'used_bytes': view['daily']['used_bytes'], 'limit_mb': limit_mb})
    return view, status == 'active'


def grant_state(db, account_id):
    """Read-only marker for authenticated account views (no claim side effect)."""
    grant = db.get(DemoGrant, account_id)
    if grant is None:
        return None
    return {'state': grant.state, 'reason': grant.reason, 'claimed_at': grant.claimed_at,
            'first_device_at': grant.first_device_at, 'expires_at': grant.expires_at,
            'used_bytes': cumulative_bytes(db, account_id), 'limit_bytes': DEMO_LIMIT_BYTES}
