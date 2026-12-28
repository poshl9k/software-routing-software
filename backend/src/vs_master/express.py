"""ExpressOplata provider integration: reservation, durable inbox and GET reconciliation.

No token, pay URL, provider payload or payer identity is logged. The provider
adapter (``express_client.py``) is injected into app state; only its canonical
SBP URL validator is imported here so a legacy weak link is never re-issued.
"""
import asyncio
from datetime import timedelta, timezone
import json
import logging
import re

from fastapi import APIRouter, Request, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from vs_router.api.errors import APIError

from . import billing
from .express_client import ExpressError, INVALID, safe_sbp_url
from .models import (Account, BillingFulfillment, BillingOrder, ExpressAttempt,
                     ExpressBinding, ExpressCheck, ExpressEvent, OnePlatAttempt,
                     OnePlatBinding)

router = APIRouter()
WEBHOOK = '/api/portal/billing/expressoplata/webhook'
PROVIDER = 'expressoplata'
RETURN_URL = 'https://my.vell-serv.xyz/portal?payment=return'
MAX_BODY = 16 * 1024
CREATE_TIMEOUT = 15
STALE_AFTER = timedelta(seconds=30)
POLL_DELAY = timedelta(seconds=60)
LEASE = timedelta(seconds=20)
RETRY_DELAY = timedelta(minutes=5)
MAX_ATTEMPTS = 288
AMOUNT = re.compile(r'^(\d{1,9})(?:\.(\d{1,2}))?$')
INVOICE_ID = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
EVENT_ID = re.compile(r'^evt_[A-Za-z0-9_-]{1,63}$')
REASONS = frozenset({'invoice_timeout', 'invoice_invalid', 'invoice_uncertain',
                     'sbp_unavailable', 'ttl_short'})
SETTLE_ERRORS = frozenset({'billing.charge', 'billing.mismatch', 'billing.expired',
                           'billing.account', 'billing.tariff', 'billing.device_limit',
                           'billing.invalid_history', 'billing.stale'})
logger = logging.getLogger(__name__)


def parse_amount(value):
    """Provider money string to exact kopeks; no float ever enters billing."""
    if not isinstance(value, str):
        return None
    match = AMOUNT.fullmatch(value)
    if match is None:
        return None
    cents = int(match.group(1)) * 100 + int((match.group(2) or '').ljust(2, '0'))
    return cents if 0 < cents <= 200_000_000 else None


def format_cents(cents):
    if type(cents) is not int or cents <= 0:
        raise ValueError('billing.amount')
    return f'{cents // 100}.{cents % 100:02d}'


def _safe_stored_url(url):
    """Re-check a persisted link with the canonical rule before issuing it.

    A binding written by an older, weaker validator must never be handed out
    as a payment URL; an unsafe stored link is reported as no link at all.
    """
    return safe_sbp_url({'pay_urls': {'sbp': url}})


def _clients(state):
    return getattr(state, 'express_clients', None) or {}


def _client(state, test):
    return _clients(state).get(bool(test))


def _now(state):
    value = state.portal_auth.now()
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('billing.time')
    return value.astimezone(timezone.utc)


def _valid_invoice(invoice, *, ref, cents, test, paid=False):
    """Compare an authenticated provider object with the immutable order."""
    if not isinstance(invoice, dict):
        return 'invoice_invalid'
    if not isinstance(invoice.get('id'), str) or not INVOICE_ID.fullmatch(invoice['id']):
        return 'invoice_invalid'
    if invoice.get('order_id') != ref:
        return 'order_mismatch'
    if invoice.get('test') is not test:
        return 'mode_mismatch'
    if invoice.get('currency') != 'RUB':
        return 'currency_mismatch'
    if parse_amount(invoice.get('amount')) != cents:
        return 'amount_mismatch'
    if not paid:
        return None
    if invoice.get('status') != 'paid':
        return 'status_mismatch'
    if invoice.get('refund') is not None:
        return 'refunded'
    if invoice.get('payment_method') != 'sbp':
        return 'method_mismatch'
    payment = invoice.get('payment')
    if not isinstance(payment, dict) or payment.get('paid_currency') != 'RUB':
        return 'payment_mismatch'
    paid_cents = payment.get('paid_cents')
    if type(paid_cents) is not int or paid_cents < cents:
        return 'payment_amount_mismatch'
    return None


def _status(db, order, now, *, enabled):
    attempt = db.get(ExpressAttempt, order.ref)
    binding = db.get(ExpressBinding, order.ref)
    review = db.scalar(select(ExpressEvent.outcome).where(
        ExpressEvent.order_ref == order.ref, ExpressEvent.outcome == 'review').limit(1))
    if order.state == 'paid':
        state = 'paid'
    elif review or (attempt and attempt.reason):
        state = 'review'
    elif binding is None:
        state = 'creating' if attempt and attempt.created_at + STALE_AFTER > now else 'review'
    elif order.state == 'expired' or now >= order.valid_until:
        state = 'expired'
    else:
        state = 'pending'
    return dict(ref=order.ref, name=order.name, days=order.days, due=order.due,
                currency=order.currency, created_at=order.created_at,
                valid_until=order.valid_until, state=state,
                payment_url=(_safe_stored_url(binding.pay_url)
                             if binding and state == 'pending' and enabled else None),
                provider=PROVIDER, test=bool(attempt and attempt.test))


def _reserve(engine, account_id, body, now, return_url):
    with billing.write_transaction(engine) as db:
        account = db.get(Account, account_id)
        if not account or account.status != 'active' or not account.email:
            raise APIError(409, 'billing.account')
        previous = db.scalar(select(BillingOrder).where(
            BillingOrder.account_id == account_id, BillingOrder.request_key == body.request_key))
        if previous:
            attempt = db.get(ExpressAttempt, previous.ref)
            if (attempt is None or attempt.test != bool(body.test)
                    or (previous.code, previous.days, previous.due)
                    != (body.code, body.days, body.expected_due)):
                raise APIError(409, 'billing.request')
            return _status(db, previous, now, enabled=True), None
        newer_express = db.scalar(select(BillingOrder.ref).join(
            ExpressAttempt, ExpressAttempt.order_ref == BillingOrder.ref).where(
            BillingOrder.account_id == account_id, BillingOrder.state != 'paid',
            or_(ExpressAttempt.reason.is_not(None),
                ~select(ExpressBinding.order_ref).where(
                    ExpressBinding.order_ref == BillingOrder.ref).exists(),
                select(ExpressCheck.order_ref).where(
                    ExpressCheck.order_ref == BillingOrder.ref,
                    ExpressCheck.state == 'pending').exists())).limit(1))
        older_oneplat = db.scalar(select(BillingOrder.ref).join(
            OnePlatAttempt, OnePlatAttempt.order_ref == BillingOrder.ref).where(
            BillingOrder.account_id == account_id, BillingOrder.state != 'paid',
            or_(OnePlatAttempt.reason.is_not(None),
                ~select(OnePlatBinding.order_ref).where(
                    OnePlatBinding.order_ref == BillingOrder.ref).exists())).limit(1))
        if newer_express or older_oneplat:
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
        ttl_minutes = int((order.valid_until - now).total_seconds() // 60) - 1
        if ttl_minutes < 5:
            raise APIError(409, 'billing.ttl_short')
        db.add(ExpressAttempt(order_ref=order.ref, test=bool(body.test), order_id=order.ref,
                              created_at=now))
        db.add(ExpressCheck(order_ref=order.ref, test=bool(body.test), state='pending',
                            attempts=0, next_attempt_at=now + POLL_DELAY))
        # The adapter owns the wire format: it receives exact integer kopeks.
        return None, dict(order_id=order.ref, amount=order.due,
                          ttl_minutes=ttl_minutes, return_url=return_url)


def _finish(engine, ref, invoice, reason, now):
    with billing.write_transaction(engine) as db:
        order, attempt = db.get(BillingOrder, ref), db.get(ExpressAttempt, ref)
        if invoice is None:
            attempt.reason = reason or 'invoice_uncertain'
        else:
            invalid = _valid_invoice(invoice, ref=ref, cents=order.due, test=attempt.test)
            url = None if invalid else safe_sbp_url(invoice)
            if invalid is None and url is None:
                invalid = 'sbp_unavailable'
            if invalid is None:
                try:
                    with db.begin_nested():
                        db.add(ExpressBinding(order_ref=ref, invoice_id=invoice['id'],
                                              test=attempt.test, pay_url=url))
                except IntegrityError:
                    invalid = 'invoice_invalid'
            if invalid is not None:
                attempt.reason = invalid if invalid in REASONS else 'invoice_invalid'
        return _status(db, order, now, enabled=True)


async def create(state, account_id, body):
    """Reserve first, then call the provider once; never retry with a new ID."""
    test = bool(getattr(body, 'test', False))
    client = _client(state, test)
    if client is None:
        raise APIError(503, 'billing.unavailable')
    now = _now(state)
    existing, fields = await run_in_threadpool(
        _reserve, state.engine, account_id, body, now, state.express_return_url)
    if existing is not None:
        return existing
    invoice, reason = None, None
    try:
        async with asyncio.timeout(CREATE_TIMEOUT):
            invoice = await client.create(**fields)
    except TimeoutError:
        reason = 'invoice_timeout'
    except ExpressError as exc:
        reason = 'invoice_invalid' if str(exc) == INVALID else 'invoice_uncertain'
    except Exception:
        # Provider errors are deliberately not logged: bodies can carry URLs
        # or identifiers. An unknown outcome may still have created an invoice.
        reason = 'invoice_uncertain'
    return await run_in_threadpool(_finish, state.engine, fields['order_id'], invoice,
                                   reason, _now(state))


def _event_from_json(raw, event_id_header):
    if not isinstance(raw, dict) or not isinstance(raw.get('id'), str):
        return None
    if not EVENT_ID.fullmatch(raw['id']) or raw['id'] != event_id_header:
        return None
    if type(raw.get('test')) is not bool or type(raw.get('created')) is not int:
        return None
    kind = raw.get('type')
    if not isinstance(kind, str) or len(kind) > 32 or not isinstance(raw.get('data'), dict):
        return None
    if kind == 'invoice.paid':
        data = raw['data']
        if not isinstance(data.get('id'), str) or not INVOICE_ID.fullmatch(data['id']):
            return None
        if not isinstance(data.get('order_id'), str) or not 0 < len(data['order_id']) <= 64:
            return None
    return raw


def _queue_check(db, ref, now, test):
    check = db.get(ExpressCheck, ref) if ref else None
    if check is None and ref is not None:
        db.add(ExpressCheck(order_ref=ref, test=test, state='pending',
                            attempts=0, next_attempt_at=now, reason=None))
    elif check is not None:
        check.state = 'pending'
        check.next_attempt_at = min(check.next_attempt_at, now)


def _record(engine, event, now):
    with billing.write_transaction(engine) as db:
        if db.get(ExpressEvent, event['id']) is not None:
            return db.get(ExpressEvent, event['id']).outcome
        data, kind = event['data'], event['type']
        ref = data.get('order_id') if kind == 'invoice.paid' else None
        if not isinstance(ref, str) or db.get(BillingOrder, ref) is None:
            ref = None
        invoice_id = data.get('id') if isinstance(data.get('id'), str) else None
        if event['test'] or kind == 'webhook.test':
            outcome, status, reason = 'ignored', 'done', 'test_event'
        elif kind in ('refund.succeeded', 'refund.failed'):
            outcome, status, reason = 'review', 'done', 'refund_observed'
        elif kind == 'invoice.paid' and ref and db.get(ExpressAttempt, ref):
            # A signed event is checked before it can enqueue a grant. The GET
            # reconciliation re-checks the authoritative invoice afterwards.
            # The event carries ``test`` at the top level, not inside ``data``.
            observation = dict(data, test=event['test'])
            mismatch = _valid_invoice(observation, ref=ref, cents=db.get(BillingOrder, ref).due,
                                      test=event['test'], paid=True)
            if mismatch is None:
                outcome, status, reason = 'pending', 'pending', None
            else:
                outcome, status, reason = 'review', 'done', mismatch
        elif kind == 'invoice.paid':
            outcome, status, reason = 'review', 'done', 'unbound'
        else:
            outcome, status, reason = 'ignored', 'done', 'ignored_type'
        db.add(ExpressEvent(event_id=event['id'], type=kind, test=event['test'],
                            created=event['created'], received_at=now, order_ref=ref,
                            invoice_id=invoice_id, outcome=outcome, reason=reason,
                            status=status, attempts=0, next_attempt_at=now))
        if status == 'pending':
            _queue_check(db, ref, now, event['test'])
        return outcome


@router.get(WEBHOOK, include_in_schema=False)
async def reject_browser_return():
    # The SPA catch-all would otherwise answer a GET with a false 200.
    return Response(status_code=405, headers={'Allow': 'POST'})


@router.post(WEBHOOK)
async def webhook(request: Request):
    state = request.app.state
    clients = _clients(state)
    if not clients:
        return Response(status_code=503)
    if 'origin' in request.headers or 'sec-fetch-site' in request.headers:
        return Response(status_code=403)
    if request.headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/json':
        return Response(status_code=415)
    header = request.headers.get('expressoplata-signature', '')
    event_id = request.headers.get('expressoplata-event-id', '')
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            return Response(status_code=413)
        body.extend(chunk)
    raw = bytes(body)
    now = _now(state)
    verified = set()
    for test, client in clients.items():
        try:
            if client.verify(header, raw, int(now.timestamp())):
                verified.add(test)
        except Exception:
            continue
    if not verified:
        return Response(status_code=403)
    try:
        event = _event_from_json(json.loads(raw), event_id)
    except (ValueError, TypeError):
        return Response(status_code=400)
    if event is None:
        return Response(status_code=400)
    if event['test'] and True not in verified:
        return Response(status_code=403)
    if not event['test'] and False not in verified:
        return Response(status_code=403)
    # The event and its task are durable before this answer; a review stays
    # visible to the operator instead of provoking needless provider retries.
    await run_in_threadpool(_record, state.engine, event, now)
    return Response(status_code=200)


def _claim(engine, now, limit):
    with billing.write_transaction(engine) as db:
        events = db.scalars(select(ExpressEvent).where(
            ExpressEvent.status == 'pending', ExpressEvent.next_attempt_at <= now)
            .order_by(ExpressEvent.next_attempt_at, ExpressEvent.event_id).limit(limit)).all()
        checks = db.execute(select(ExpressCheck, ExpressBinding.invoice_id).outerjoin(
            ExpressBinding, ExpressBinding.order_ref == ExpressCheck.order_ref).where(
            ExpressCheck.state == 'pending', ExpressCheck.next_attempt_at <= now)
            .order_by(ExpressCheck.next_attempt_at, ExpressCheck.order_ref).limit(limit)).all()
        event_rows = []
        for row in events:
            row.attempts += 1
            row.next_attempt_at = now + LEASE
            event_rows.append(dict(kind='event', id=row.event_id, test=row.test,
                                   order_ref=row.order_ref, invoice_id=row.invoice_id,
                                   attempts=row.attempts))
        check_rows = []
        for row, invoice_id in checks:
            row.attempts += 1
            row.next_attempt_at = now + LEASE
            check_rows.append(dict(kind='check', id=row.order_ref, test=row.test,
                                   order_ref=row.order_ref, invoice_id=invoice_id,
                                   attempts=row.attempts))
        return event_rows, check_rows


def _task_row(db, task):
    if task['kind'] == 'event':
        return db.get(ExpressEvent, task['id'])
    return db.get(ExpressCheck, task['id'])


def _finish_task(engine, task, *, outcome, reason, now, done):
    with billing.write_transaction(engine) as db:
        row = _task_row(db, task)
        if row is None:
            return
        if task['kind'] == 'event':
            row.outcome = outcome
            row.reason = reason
            row.status = 'done' if done else 'pending'
        else:
            row.state = 'done' if done else 'pending'
            row.reason = reason


def _retry_task(engine, task, *, reason, now):
    with billing.write_transaction(engine) as db:
        row = _task_row(db, task)
        if row is None:
            return
        row.reason = reason
        row.next_attempt_at = now + RETRY_DELAY
        if row.attempts >= MAX_ATTEMPTS:
            if task['kind'] == 'event':
                row.outcome = 'review'
                row.status = 'done'
            else:
                row.state = 'review'


def _settle_verified(engine, task, invoice, now):
    """One transaction: trusted observation, ledger grant and inbox result."""
    with billing.write_transaction(engine) as db:
        ref = task['order_ref']
        order, attempt = db.get(BillingOrder, ref), db.get(ExpressAttempt, ref)
        binding = db.get(ExpressBinding, ref) if ref else None
        if (order is None or attempt is None or binding is None
                or binding.invoice_id != task['invoice_id'] or binding.test != attempt.test
                or attempt.test != bool(invoice.get('test'))):
            return 'review', 'invoice_mismatch'
        mismatch = _valid_invoice(invoice, ref=ref, cents=order.due, test=attempt.test, paid=True)
        if mismatch:
            return 'review', mismatch
        if attempt.test:
            # A sandbox payment is journal only: no subscription, no node op.
            order.state = 'paid'
            result, reason = 'ignored', 'test_event'
        else:
            existing = db.get(BillingFulfillment, ref)
            charge = f'express:{invoice["id"]}'
            try:
                with db.begin_nested():
                    billing.settle(db, ref=ref, account_id=order.account_id, charge_id=charge,
                                   amount=order.due, currency='RUB', now=now)
            except ValueError as exc:
                if str(exc) not in SETTLE_ERRORS:
                    return 'review', 'settle_failed'
                return 'review', str(exc)
            result = 'granted' if existing is None else 'confirmed'
            reason = None
        row = _task_row(db, task)
        if row is not None:
            if task['kind'] == 'event':
                row.outcome, row.reason, row.status = result, reason, 'done'
            else:
                row.state, row.reason = 'done', reason
        return result, reason


async def _process(state, task, clients, now):
    client = clients.get(task['test'])
    if client is None:
        await run_in_threadpool(_finish_task, state.engine, task, outcome='review',
                                reason='provider_disabled', now=now, done=True)
        return 'review'
    if not task['invoice_id']:
        await run_in_threadpool(_finish_task, state.engine, task, outcome='review',
                                reason='unbound', now=now, done=True)
        return 'review'
    try:
        invoice = await client.get(task['invoice_id'])
    except Exception:
        await run_in_threadpool(_retry_task, state.engine, task, reason='provider_unavailable', now=now)
        return 'pending'
    if not isinstance(invoice, dict) or 'error' in invoice:
        await run_in_threadpool(_retry_task, state.engine, task, reason='provider_error', now=now)
        return 'pending'
    status = invoice.get('status')
    if status == 'paid':
        result, _ = await run_in_threadpool(_settle_verified, state.engine, task, invoice, now)
        return result
    if status == 'expired':
        await run_in_threadpool(_finish_task, state.engine, task, outcome='ignored',
                                reason='invoice_expired', now=now, done=True)
        return 'ignored'
    await run_in_threadpool(_retry_task, state.engine, task, reason='invoice_open', now=now)
    return 'pending'


async def reconcile_once(state, *, limit=10):
    """Claim due rows locally, then fetch providers asynchronously (bounded)."""
    clients = _clients(state)
    if not clients:
        return {'processed': 0, 'checked': 0, 'granted': 0}
    now = _now(state)
    events, checks = await run_in_threadpool(_claim, state.engine, now, limit)
    semaphore = asyncio.Semaphore(4)

    async def guarded(task):
        async with semaphore:
            return await _process(state, task, clients, now)

    results = await asyncio.gather(*(guarded(task) for task in events + checks))
    return {'processed': len(events), 'checked': len(checks),
            'granted': results.count('granted')}


async def background(state, *, interval=30, sleep=asyncio.sleep):
    while True:
        try:
            await reconcile_once(state)
        except Exception as exc:
            # Log the class only: provider errors may carry URLs or identifiers.
            logger.error('Express reconciliation pass failed (%s)', type(exc).__name__)
        await sleep(interval)


def admin_ledger(db, now, *, limit=50, offset=0):
    rows = db.execute(select(BillingOrder, ExpressAttempt).join(
        ExpressAttempt, ExpressAttempt.order_ref == BillingOrder.ref)
        .order_by(BillingOrder.created_at.desc(), BillingOrder.ref.desc())
        .limit(limit).offset(offset)).all()
    return {'items': [dict(ref=order.ref, state=_status(db, order, now, enabled=False)['state'],
                           amount=order.due, test=bool(attempt.test))
                      for order, attempt in rows]}


def preview_provider(state, latest=None):
    if not _clients(state):
        return None
    if latest and latest.get('provider') == PROVIDER:
        return dict(provider=PROVIDER, test=bool(latest.get('test')))
    client = _clients(state).get(False) or _clients(state).get(True)
    return dict(provider=PROVIDER, test=bool(getattr(client, 'test', False)))
