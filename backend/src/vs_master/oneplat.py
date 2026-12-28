"""1Plat server notifications. Only a verified, pre-bound payment can settle."""
from dataclasses import astuple
from hashlib import sha256
import json

from fastapi import APIRouter, Request, Response
from starlette.concurrency import run_in_threadpool

from . import billing
from .models import BillingFulfillment, BillingOrder, OnePlatAttempt, OnePlatBinding, OnePlatEvent, OnePlatRelease
from .oneplat_signature import Payment, verify

router = APIRouter()
CALLBACK = '/api/portal/billing/1plat/callback'
MAX_BODY = 16 * 1024


def _apply(db, payment: Payment, now) -> tuple[str, str | None]:
    binding = db.get(OnePlatBinding, payment.ref)
    if binding is None:
        # A draft notification can race the HTTP create response. It is not a
        # payment and must neither grant nor become the trusted invoice binding.
        if (payment.status in (-1, 0) and db.get(OnePlatAttempt, payment.ref)
                and not db.get(OnePlatRelease, payment.ref)):
            draft = db.get(BillingOrder, payment.ref)
            if draft and (draft.account_id, draft.due, draft.currency) == (
                    payment.account_id, payment.amount * 100, 'RUB'):
                return 'ignored', None
        return 'review', 'unbound'
    if (binding.payment_id, binding.guid) != (payment.payment_id, payment.guid):
        return 'review', 'invoice_mismatch'
    order = db.get(BillingOrder, payment.ref)
    # amount is the nominal RUB amount, not the net payout after commission.
    amount = payment.amount * 100
    if not order or (order.account_id, order.due, order.currency) != (payment.account_id, amount, 'RUB'):
        return 'review', 'order_mismatch'
    if payment.status in (-2, -1, 0):
        return 'ignored', None
    charge = f'1plat:{payment.payment_id}'
    if payment.status == 2:
        grant = db.get(BillingFulfillment, payment.ref)
        if grant and grant.charge_id == charge and order.state == 'paid':
            return 'confirmed', None
        return 'review', 'closed_without_grant'
    if payment.status != 1:
        return 'review', 'unexpected_status'
    try:
        # Preserve the event but never a partial grant on a business rejection.
        with db.begin_nested():
            billing.settle(db, ref=payment.ref, account_id=payment.account_id, charge_id=charge,
                           amount=amount, currency='RUB', now=now)
    except ValueError as exc:
        if str(exc) not in {'billing.charge', 'billing.mismatch', 'billing.expired', 'billing.account',
                             'billing.tariff', 'billing.device_limit', 'billing.invalid_history', 'billing.stale'}:
            raise
        return 'review', str(exc)
    return 'granted', None


def _record(engine, payment: Payment, now) -> str:
    # Deduplicate the authenticated identity and facts, not wire formatting or HMAC.
    fingerprint = sha256(json.dumps(astuple(payment), separators=(',', ':')).encode()).hexdigest()
    with billing.write_transaction(engine) as db:
        previous = db.get(OnePlatEvent, fingerprint)
        if previous is not None:
            return previous.outcome
        outcome, reason = _apply(db, payment, now)
        db.add(OnePlatEvent(fingerprint=fingerprint, order_ref=payment.ref, payment_id=payment.payment_id,
                            status=payment.status, amount_rub=payment.amount, outcome=outcome,
                            reason=reason, received_at=now))
        return outcome


@router.get(CALLBACK, include_in_schema=False)
async def reject_browser_return() -> Response:
    # Otherwise the catch-all GET route serves index.html with a false 200.
    return Response(status_code=405, headers={'Allow': 'POST'})


@router.post(CALLBACK)
async def callback(request: Request) -> Response:
    state = request.app.state
    if not state.oneplat_secret:
        return Response(status_code=503)
    if 'origin' in request.headers or 'sec-fetch-site' in request.headers:
        return Response(status_code=403)
    if request.headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/json':
        return Response(status_code=415)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            return Response(status_code=413)
        body.extend(chunk)
    try:
        payment = verify(bytes(body), state.oneplat_secret)
    except ValueError:
        return Response(status_code=403)
    outcome = await run_in_threadpool(_record, state.engine, payment, state.portal_auth.now())
    return Response(status_code=409 if outcome == 'review' else 200)
