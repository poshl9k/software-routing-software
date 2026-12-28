"""Internal RUB ledger. No HTTP entry point, payment provider or network calls.

Only a trusted adapter may confirm a verified payment. A redirect, browser
payload or Telegram Stars event is NOT such a confirmation. All times are
server times. Each write owns one short SQLite transaction.
"""
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from . import demo, pricing
from .models import (Account, Audit, BillingFulfillment, BillingOrder, BillingRefund,
                     Device, DeviceOp, Subscription, Tariff)
from .notifications import enqueue_subscription

QUOTE_TTL = timedelta(minutes=15)


@contextmanager
def write_transaction(engine):
    """Serialize billing checks and mutations, including provider event storage."""
    if engine.dialect.name != 'sqlite':
        raise ValueError('billing.unsupported_database')
    with Session(engine, expire_on_commit=False) as db, db.begin():
        db.execute(text('BEGIN IMMEDIATE'))
        yield db


def _utc(now: datetime) -> datetime:
    if now.utcoffset() is None:
        raise ValueError('billing.time')
    return now.astimezone(timezone.utc)


def _identifier(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit and value.strip() == value and value.isprintable()


def _require_account(db, account_id):
    account = db.get(Account, account_id) if type(account_id) is int else None
    if account is None or account.status != 'active' or not account.email:
        raise ValueError('billing.account')


def _device_count(db, account_id):
    return db.scalar(select(func.count(Device.id)).where(
        Device.account_id == account_id, Device.status != 'removed'))


def _check_tariff(tariff, terms, count):
    # Tariff prices/terms are legacy admin display fields, not the RUB catalogue.
    if (tariff is None or tariff.kind != 'paid' or tariff.name != terms.name
            or tariff.device_limit != terms.device_limit or tariff.daily_traffic_limit_mb is not None):
        raise ValueError('billing.tariff')
    if count > terms.device_limit:
        raise ValueError('billing.device_limit')


def _basis(db, account_id, at):
    """Re-read the same time slice at settlement; never spend changed credit."""
    sub = db.scalar(select(Subscription).where(
        Subscription.account_id == account_id).order_by(Subscription.id.desc()))
    if sub is None:
        return None, None, [], (), 'initial'
    snapshot = [sub.id, sub.kind, sub.status, sub.tariff_id, sub.expires_at.isoformat(),
                sub.notification_revision]
    current = None
    grants, periods = [], []
    if sub.kind == 'paid' and sub.status == 'active' and sub.expires_at > at:
        tariff = db.get(Tariff, sub.tariff_id)
        current = next((o.code for o in pricing.CATALOG if tariff and o.name == tariff.name
                        and o.device_limit == tariff.device_limit), None)
        if not tariff or not current or tariff.kind != 'paid' or tariff.daily_traffic_limit_mb is not None:
            # Never guess an equivalent tier for legacy, custom or Stars access.
            raise ValueError('billing.tariff')
        snapshot.append(current)
    # Even an expired grant may have future paid periods after an admin edit.
    # Block conflicting history rather than silently reusing it on the next upgrade.
    refunded = select(func.coalesce(func.sum(BillingRefund.amount), 0)).where(
        BillingRefund.order_ref == BillingFulfillment.order_ref).scalar_subquery()
    rows = db.execute(select(BillingFulfillment, BillingOrder, refunded).join(
        BillingOrder, BillingOrder.ref == BillingFulfillment.order_ref).where(
            BillingFulfillment.subscription_id == sub.id,
            BillingFulfillment.end > at, BillingFulfillment.transferred_to.is_(None)
        ).order_by(BillingFulfillment.start, BillingFulfillment.order_ref))
    for grant, source, returned in rows:
        if (source.account_id != account_id or source.state != 'paid' or source.code != current
                or source.tariff_id != sub.tariff_id or grant.end > sub.expires_at):
            raise ValueError('billing.invalid_history')
        grants.append(grant)
        periods.append(pricing.Period(grant.start, grant.end, source.price, returned))
        snapshot.append([source.ref, source.price, returned, grant.start.isoformat(), grant.end.isoformat()])
    basis = sha256(json.dumps(snapshot, separators=(',', ':')).encode()).hexdigest()
    return sub, current, grants, tuple(periods), basis


def preview(db: Session, account: Account, *, now: datetime) -> dict:
    """One read-only estimate for every term. No reservation or entitlement."""
    now = _utc(now)
    offers = [{**asdict(offer), 'quote': None, 'reason': None} for offer in pricing.CATALOG]
    result = {'as_of': now, 'email_required': not account.email, 'offers': offers}
    try:
        sub, current, _, periods, _ = _basis(db, account.id, now)
    except ValueError as exc:
        if str(exc) not in {'billing.tariff', 'billing.invalid_history'}:
            raise
        for row in offers:
            row['reason'] = str(exc)
        return result

    names = {offer.name for offer in pricing.CATALOG}
    tariffs = {t.name: t for t in db.scalars(select(Tariff).where(Tariff.name.in_(names)))}
    count = _device_count(db, account.id)
    for offer, row in zip(pricing.CATALOG, offers, strict=True):
        try:
            quote = pricing.quote(offer.code, offer.days, now=now, current_code=current,
                                  current_end=sub.expires_at if sub and current else None, periods=periods)
            _check_tariff(tariffs.get(offer.name), offer, count)
        except ValueError as exc:
            if str(exc) not in {'billing.tariff', 'billing.invalid_history', 'billing.device_limit',
                                'billing.minimum', 'billing.downgrade'}:
                raise
            row['reason'] = str(exc)
        else:
            row['quote'] = {'action': quote.action, 'credit': quote.credit, 'due': quote.due, 'end': quote.end}
    return result


def create_order(engine, *, account_id: int, request_key: str, code: str, days: int,
                 now: datetime) -> BillingOrder:
    """Reserve one quote per account. A retry never creates a second purchase."""
    with write_transaction(engine) as db:
        return reserve_order(db, account_id=account_id, request_key=request_key, code=code, days=days, now=now)


def reserve_order(db: Session, *, account_id: int, request_key: str, code: str, days: int,
                  now: datetime) -> BillingOrder:
    """Caller holds the write lock until both quote and optional provider attempt are stored."""
    now = _utc(now)
    if not _identifier(request_key, 64) or type(days) is not int or not isinstance(code, str):
        raise ValueError('billing.request')
    _require_account(db, account_id)
    orders = select(BillingOrder).where(BillingOrder.account_id == account_id)
    pending = db.scalar(orders.where(BillingOrder.state == 'pending'))
    if pending and pending.valid_until <= now:
        pending.state = 'expired'
        db.flush()
        pending = None
    previous = db.scalar(orders.where(BillingOrder.request_key == request_key))
    if previous:
        if (previous.code, previous.days) != (code, days):
            raise ValueError('billing.request')
        return previous
    if pending:
        raise ValueError('billing.pending')
    sub, current, _, periods, basis = _basis(db, account_id, now)
    quote = pricing.quote(code, days, now=now, current_code=current,
                          current_end=sub.expires_at if sub and current else None, periods=periods)
    offer = quote.offer
    tariff = db.scalar(select(Tariff).where(Tariff.name == offer.name))
    _check_tariff(tariff, offer, _device_count(db, account_id))
    deadline = now + QUOTE_TTL
    if sub and quote.action == 'upgrade':
        deadline = min(deadline, sub.expires_at)
    order = BillingOrder(ref=uuid4().hex, account_id=account_id, request_key=request_key,
                         tariff_id=tariff.id, code=code, name=offer.name, device_limit=offer.device_limit,
                         days=days, currency='RUB', price=offer.price, credit=quote.credit, due=quote.due,
                         action=quote.action, basis=basis, state='pending', created_at=now, valid_until=deadline)
    db.add(order)
    db.add(Audit(actor=str(account_id), action='billing.created', detail=order.ref, at=now))
    return order


def _grant(db, order, sub, now, charge_id):
    start = max(now, sub.expires_at) if order.action == 'renew' else now
    end = start + timedelta(days=order.days)
    if sub is None:
        sub = Subscription(account_id=order.account_id)
        db.add(sub)
    sub.tariff_id, sub.kind, sub.status = order.tariff_id, 'paid', 'active'
    sub.expires_at, sub.updated_at = end, now
    sub.notification_revision = (sub.notification_revision or 0) + 1
    order.state = 'paid'
    db.flush()
    demo.consume_for_paid(db, order.account_id, now)
    enqueue_subscription(db, sub, 'active', now)
    # Like Stars, refresh each affected node through the worker, not inline.
    nodes = db.scalars(select(Device.node_id).where(
        Device.account_id == order.account_id, Device.status != 'removed').distinct())
    for node_id in nodes:
        db.add(DeviceOp(account_id=order.account_id, node_id=node_id, op='expire',
                        status='pending', created_at=now))
    grant = BillingFulfillment(order_ref=order.ref, charge_id=charge_id, subscription_id=sub.id,
                               paid_at=now, start=start, end=end)
    db.add(grant)
    db.add(Audit(actor='billing', action='billing.granted', detail=order.ref, at=now))
    return grant


def confirm_payment(engine, *, ref: str, account_id: int, charge_id: str, amount: int,
                    currency: str, now: datetime) -> BillingFulfillment:
    """Trusted internal settlement. charge_id must include the adapter namespace."""
    with write_transaction(engine) as db:
        return settle(db, ref=ref, account_id=account_id, charge_id=charge_id, amount=amount,
                      currency=currency, now=now)


def settle(db: Session, *, ref: str, account_id: int, charge_id: str, amount: int,
           currency: str, now: datetime) -> BillingFulfillment:
    """Settle inside the caller's billing write transaction, alongside its event."""
    now = _utc(now)
    if not _identifier(charge_id, 128) or type(amount) is not int or type(account_id) is not int:
        raise ValueError('billing.charge')
    order = db.get(BillingOrder, ref)
    if not order or order.account_id != account_id or amount != order.due or currency != order.currency:
        raise ValueError('billing.mismatch')
    grant = db.get(BillingFulfillment, ref)
    if grant:
        if grant.charge_id != charge_id:
            raise ValueError('billing.charge')
        return grant
    if db.scalar(select(BillingFulfillment.order_ref).where(BillingFulfillment.charge_id == charge_id)):
        raise ValueError('billing.charge')
    if order.state != 'pending' or not order.created_at <= now < order.valid_until:
        raise ValueError('billing.expired')
    _require_account(db, account_id)
    _check_tariff(db.get(Tariff, order.tariff_id), order, _device_count(db, account_id))
    sub, _, grants, _, basis = _basis(db, account_id, order.created_at)
    if basis != order.basis:
        raise ValueError('billing.stale')
    if order.action == 'upgrade':
        for previous in grants:
            previous.transferred_to = ref
    return _grant(db, order, sub, now, charge_id)


def record_manual_refund(engine, *, ref: str, reference: str, amount: int, actor: str,
                         now: datetime) -> BillingRefund:
    """Record an already executed manual refund, never issue or revoke anything."""
    now = _utc(now)
    if (type(amount) is not int or amount <= 0 or not _identifier(actor, 64)
            or not _identifier(reference, 128)):
        raise ValueError('billing.refund')
    with write_transaction(engine) as db:
        prior = db.get(BillingRefund, reference)
        if prior:
            if (prior.order_ref, prior.amount) != (ref, amount):
                raise ValueError('billing.refund')
            return prior
        grant = db.get(BillingFulfillment, ref)
        if not grant or grant.paid_at > now:
            raise ValueError('billing.refund')
        if grant.transferred_to:
            raise ValueError('billing.transferred')
        returned = db.scalar(select(func.coalesce(func.sum(BillingRefund.amount), 0)).where(
            BillingRefund.order_ref == ref))
        if returned + amount > db.get(BillingOrder, ref).due:
            raise ValueError('billing.refund')
        row = BillingRefund(reference=reference, order_ref=ref, amount=amount, actor=actor, recorded_at=now)
        db.add(row)
        db.add(Audit(actor=actor, action='billing.refund_recorded', detail=ref, at=now))
        return row
