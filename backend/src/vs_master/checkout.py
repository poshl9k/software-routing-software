"""Reserve locally before I/O. Only a trusted create response may bind an invoice."""
import asyncio
from datetime import timedelta

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from vs_router.api.errors import APIError

from . import billing, express
from .models import (Account, Audit, BillingFulfillment, BillingOrder, ExpressAttempt,
                     OnePlatAttempt, OnePlatBinding, OnePlatEvent, OnePlatRelease, SupportTicket)
from .oneplat_client import INVALID, PAY_URL, UNCERTAIN, InvoiceError

# A cancelled task/process cannot clear a reservation. Surface it for manual review.
CREATE_TIMEOUT = 15
STALE_AFTER = timedelta(seconds=30)


def _status(db, order, now, *, enabled, express_enabled=False):
    if db.get(ExpressAttempt, order.ref) is not None:
        return express._status(db, order, now, enabled=express_enabled)
    attempt = db.get(OnePlatAttempt, order.ref)
    binding = db.get(OnePlatBinding, order.ref)
    event = db.scalar(select(OnePlatEvent.fingerprint).where(
        OnePlatEvent.order_ref == order.ref, OnePlatEvent.outcome == 'review').limit(1))
    link = None
    if order.state == 'paid':
        state = 'paid'
    elif event:
        state = 'review'
    elif db.get(OnePlatRelease, order.ref):
        state = 'review' if binding else 'expired'
    elif attempt and attempt.reason:
        state = 'review'
    elif not binding:
        state = 'creating' if attempt and order.created_at + STALE_AFTER > now else 'review'
    elif order.state == 'expired' or now >= order.valid_until:
        state = 'expired'
    else:
        state = 'pending'
        if enabled:
            link = PAY_URL + binding.guid
    return dict(ref=order.ref, name=order.name, days=order.days, due=order.due, currency=order.currency,
                created_at=order.created_at, valid_until=order.valid_until, state=state, payment_url=link)


def latest(db, account_id, now, *, enabled, express_enabled=False):
    order = db.scalar(select(BillingOrder)
                      .outerjoin(OnePlatAttempt, OnePlatAttempt.order_ref == BillingOrder.ref)
                      .outerjoin(ExpressAttempt, ExpressAttempt.order_ref == BillingOrder.ref)
                      .where(BillingOrder.account_id == account_id,
                             or_(OnePlatAttempt.order_ref.is_not(None),
                                 ExpressAttempt.order_ref.is_not(None)))
                      .order_by(BillingOrder.created_at.desc(), BillingOrder.ref.desc()).limit(1))
    return _status(db, order, now, enabled=enabled,
                   express_enabled=express_enabled) if order else None


def _reserve(engine, account_id, body, now):
    with billing.write_transaction(engine) as db:
        account = db.get(Account, account_id)
        if not account or account.status != 'active' or not account.email:
            raise APIError(409, 'billing.account')
        previous = db.scalar(select(BillingOrder).where(BillingOrder.account_id == account_id,
                                                        BillingOrder.request_key == body.request_key))
        if previous:
            if ((previous.code, previous.days, previous.due) != (body.code, body.days, body.expected_due)
                    or db.get(OnePlatAttempt, previous.ref) is None):
                raise APIError(409, 'billing.request')
            return _status(db, previous, now, enabled=True), None
        # An invoice with unknown outcome may exist even past the quote deadline.
        unresolved = db.scalar(select(BillingOrder.ref).join(OnePlatAttempt).outerjoin(OnePlatBinding)
            .outerjoin(OnePlatRelease, OnePlatRelease.order_ref == BillingOrder.ref).where(
            BillingOrder.account_id == account_id, BillingOrder.state != 'paid',
            or_(and_(OnePlatRelease.order_ref.is_(None),
                     or_(OnePlatBinding.order_ref.is_(None), OnePlatAttempt.reason.is_not(None))),
                and_(OnePlatRelease.order_ref.is_not(None), OnePlatBinding.order_ref.is_not(None)),
                select(OnePlatEvent.fingerprint).where(OnePlatEvent.order_ref == BillingOrder.ref,
                                                        OnePlatEvent.outcome == 'review').exists())).limit(1))
        if unresolved:
            raise APIError(409, 'billing.review')
        try:
            order = billing.reserve_order(db, account_id=account_id, request_key=body.request_key,
                                          code=body.code, days=body.days, now=now)
        except ValueError as exc:
            if not str(exc).startswith('billing.'):
                raise
            raise APIError(409, str(exc)) from None
        if order.due != body.expected_due:
            raise APIError(409, 'billing.price_changed')
        if order.due % 100:
            raise APIError(409, 'billing.fractional')
        db.flush()
        db.add(OnePlatAttempt(order_ref=order.ref))
        return None, dict(ref=order.ref, account_id=account.id, amount_rub=order.due // 100, email=account.email)


def _finish(engine, ref, invoice, reason, now):
    with billing.write_transaction(engine) as db:
        order = db.get(BillingOrder, ref)
        attempt = db.get(OnePlatAttempt, ref)
        if invoice is not None:
            try:
                with db.begin_nested():
                    db.add(OnePlatBinding(order_ref=ref, payment_id=invoice.payment_id, guid=invoice.guid))
            except IntegrityError:
                # A provider identifier already belongs to a different order.
                attempt.reason = 'invoice_invalid'
        else:
            attempt.reason = reason
        account = db.get(Account, order.account_id)
        return _status(db, order, now, enabled=account.status == 'active' and bool(account.email))


async def create(state, account_id, body):
    if getattr(body, 'provider', '1plat') == 'expressoplata':
        return await express.create(state, account_id, body)
    client = state.oneplat_client
    if client is None:
        raise APIError(503, 'billing.unavailable')
    existing, fields = await run_in_threadpool(_reserve, state.engine, account_id, body, state.portal_auth.now())
    if existing is not None:
        return existing
    assert fields is not None
    invoice, reason = None, None
    try:
        async with asyncio.timeout(CREATE_TIMEOUT):
            invoice = await client.create(**fields)
    except TimeoutError:
        reason = 'invoice_timeout'
    except InvoiceError as exc:
        reason = INVALID if str(exc) == INVALID else UNCERTAIN
    return await run_in_threadpool(_finish, state.engine, fields['ref'], invoice, reason, state.portal_auth.now())


def _releasable(now):
    # A signed observation (even a draft) or a known invoice requires escalation.
    # Reuse the same predicate for the UI hint and the locked write.
    return and_(OnePlatAttempt.order_ref.is_not(None), OnePlatBinding.order_ref.is_(None),
                BillingOrder.state.in_(('pending', 'expired')), BillingOrder.valid_until <= now,
                BillingOrder.created_at <= now - STALE_AFTER,
                ~select(OnePlatEvent.fingerprint).where(OnePlatEvent.order_ref == BillingOrder.ref).exists(),
                ~select(BillingFulfillment.order_ref).where(BillingFulfillment.order_ref == BillingOrder.ref).exists())


def release_unpaid(engine, ref, ticket_id, actor, now):
    """Record an operator's verification; never contact the provider or replay checkout."""
    with billing.write_transaction(engine) as db:
        order = db.scalar(select(BillingOrder).join(OnePlatAttempt).outerjoin(OnePlatBinding).where(
            BillingOrder.ref == ref, _releasable(now)))
        if not order:
            raise APIError(409, 'billing.review_changed')
        prior = db.get(OnePlatRelease, ref)
        if prior:
            if prior.ticket_id != ticket_id:
                raise APIError(409, 'billing.review_changed')
            return dict(ref=ref, ticket_id=ticket_id, at=prior.at)
        ticket = db.get(SupportTicket, ticket_id)
        if not ticket or ticket.account_id != order.account_id or ticket.status != 'open':
            raise APIError(409, 'billing.review_ticket')
        order.state = 'expired'
        db.add(OnePlatRelease(order_ref=ref, ticket_id=ticket_id, at=now))
        db.add(Audit(actor=actor, action='billing.unpaid_released', detail=f'{ref}:{ticket_id}', at=now))
        return dict(ref=ref, ticket_id=ticket_id, at=now)


def reconciliation(db, now, *, review_only, limit, offset, scoped=True):
    """One row per reference, including events not linked to any local order."""
    order, attempt, binding, event = BillingOrder, OnePlatAttempt, OnePlatBinding, OnePlatEvent
    # Always retain a discrepancy, even if a later non-payment notification arrives.
    ranked = select(event.order_ref, event.outcome, event.amount_rub, event.reason, event.received_at,
                    func.row_number().over(partition_by=event.order_ref, order_by=(
                        (event.outcome == 'review').desc(), event.received_at.desc(),
                        event.fingerprint.desc())).label('rank')).subquery()
    refs = select(attempt.order_ref).union(select(binding.order_ref), select(event.order_ref)).subquery()
    stale = and_(binding.order_ref.is_(None), order.created_at <= now - STALE_AFTER)
    released = OnePlatRelease.order_ref.is_not(None)
    reason = case((ranked.c.outcome == 'review', ranked.c.reason),
                  (and_(released, binding.order_ref.is_not(None)), 'invoice_uncertain'),
                  (released, None),
                  (attempt.reason.is_not(None), attempt.reason), (stale, 'invoice_timeout'))
    state = case((or_(reason.is_not(None), ranked.c.outcome == 'review'), 'review'),
                 (released, 'expired'),
                 (order.state == 'paid', 'paid'), (binding.order_ref.is_(None), 'creating'),
                 (or_(order.state == 'expired', order.valid_until <= now), 'expired'), else_='pending')
    at = func.coalesce(ranked.c.received_at, order.created_at)
    query = (select(refs.c.order_ref.label('ref'), order.account_id, order.name, order.days, order.due,
                    (ranked.c.amount_rub * 100).label('received'), state.label('state'),
                    reason.label('reason'), at.label('at'), _releasable(now).label('eligible'),
                    OnePlatRelease.ticket_id, OnePlatRelease.at.label('resolved_at')).select_from(refs)
             .outerjoin(order, order.ref == refs.c.order_ref)
             .outerjoin(attempt, attempt.order_ref == refs.c.order_ref)
             .outerjoin(binding, binding.order_ref == refs.c.order_ref)
             .outerjoin(OnePlatRelease, OnePlatRelease.order_ref == refs.c.order_ref)
             .outerjoin(ranked, and_(ranked.c.order_ref == refs.c.order_ref, ranked.c.rank == 1)))
    if review_only:
        query = query.where(state == 'review')
    rows = db.execute(query.order_by(at.desc(), refs.c.order_ref).limit(limit + 1).offset(offset)).mappings().all()
    items = []
    for row in rows[:limit]:
        item = dict(row)
        eligible, ticket, resolved = item.pop('eligible'), item.pop('ticket_id'), item.pop('resolved_at')
        if ticket is not None:
            item['resolution'] = {'ticket_id': ticket, 'at': resolved}
        elif scoped and eligible:
            item['can_release'] = True
        items.append(item)
    return {'items': items, 'has_more': len(rows) > limit}
