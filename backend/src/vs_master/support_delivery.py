"""S4b1/S4b2: durable support outbox delivery, owned by the master worker/bot.

No AccountEmailProof foreign key is involved: operator replies travel through
this independent outbox. A row is claimed under a short SQLite write lock, the
SMTP/Bot API call happens outside that lock, and the ACK is applied only if the
same claim token still holds an unexpired lease. A crash or a lost ACK therefore
leaves the row pending for a later pass (at-least-once delivery).

Email rows are delivered by the worker. Telegram rows are delivered by the bot
loop and only for a ticket whose original ``SupportBotReceipt`` carries that
bot's identity; a different bot can neither claim nor acknowledge the row.
Recipients, message bodies, chat IDs and SMTP/HTTP exception text are never
logged; only an exception type name is emitted.
"""
import logging
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from .mail import begin_write, decrypt_body, load_config, send_mail
from .models import (SupportBotReceipt, SupportDelivery, SupportMessage,
                     SupportTicket)

logger = logging.getLogger(__name__)

SUPPORT_SUBJECT = 'VS Portal support reply'
MAX_ATTEMPTS = 5
LEASE = timedelta(minutes=2)
BASE_BACKOFF = timedelta(seconds=30)
MAX_BACKOFF = timedelta(minutes=5)
# Bounded lookahead so a handful of permanently undeliverable rows at the head
# of the due queue cannot consume every claim slot in a pass.
MAX_CLAIM_BATCHES = 20


def clock(now):
    return now() if callable(now) else (
        now if now is not None else datetime.now(timezone.utc))


def private_chat_id(value):
    """Canonical positive private chat ID, never a username or group ID."""
    return (isinstance(value, str) and value.isascii() and value.isdecimal()
            and len(value) <= 16 and value[0] != '0')


def receipt_bot_id(value):
    """Exact numeric Telegram bot identity; truncating it merges two bots' receipts."""
    return (value if isinstance(value, str) and value.isascii() and value.isdecimal()
            and 1 <= len(value) <= 64 else None)


def claim_delivery(engine, *, channel, bot_id=None, now=None, limit=5):
    """Claim one due row under a short writer transaction, then release the DB.

    Returns ``(claim_token, row_id, destination, encrypted_body)`` or ``None``.
    Telegram candidates are additionally bound to a verified original receipt
    for this bot and to the ticket's exact reply-chat snapshot. A malformed
    Telegram destination is permanently undeliverable: it is quarantined as
    ``failed`` under the writer lock (encrypted body dropped, lease/claim
    cleared, journal message untouched) so the bounded lookahead makes durable
    progress instead of rescanning the same head on every bot loop.
    """
    timestamp = clock(now)
    key = receipt_bot_id(bot_id) if channel == 'telegram' else None
    if channel == 'telegram' and key is None:
        return None
    with Session(engine) as db:
        begin_write(db)
        statement = select(SupportDelivery).where(
            SupportDelivery.status == 'pending',
            SupportDelivery.channel == channel,
            SupportDelivery.attempts < MAX_ATTEMPTS,
            SupportDelivery.next_attempt_at <= timestamp,
            or_(SupportDelivery.claim_token.is_(None),
                SupportDelivery.lease_until <= timestamp),
        ).order_by(SupportDelivery.next_attempt_at, SupportDelivery.id)
        if channel == 'telegram':
            owned = select(SupportBotReceipt.ticket_id).where(
                SupportBotReceipt.bot_id == key,
                SupportBotReceipt.origin.is_(True))
            statement = (statement.join(
                SupportMessage, SupportDelivery.message_id == SupportMessage.id).join(
                SupportTicket, SupportMessage.ticket_id == SupportTicket.id).where(
                SupportTicket.source == 'telegram',
                SupportTicket.reply_chat_id == SupportDelivery.destination,
                SupportTicket.id.in_(owned)))
        # An undeliverable destination cannot be sent by any bot pass. Mark it
        # failed under this writer lock rather than leaving it pending: a bare
        # cursor would rescan the same MAX_CLAIM_BATCHES*limit rows on every
        # loop and starve valid replies behind a large malformed head forever.
        # The journal message is immutable and keeps the reply text; only the
        # encrypted outbox copy is dropped, and no claim/lease is retained.
        row = None
        last_at = last_id = None
        quarantined = False
        for _ in range(MAX_CLAIM_BATCHES):
            batch = statement
            if last_id is not None:
                batch = batch.where(or_(
                    SupportDelivery.next_attempt_at > last_at,
                    and_(SupportDelivery.next_attempt_at == last_at,
                         SupportDelivery.id > last_id)))
            candidates = db.scalars(batch.with_for_update().limit(limit)).all()
            if not candidates:
                break
            for candidate in candidates:
                last_at, last_id = candidate.next_attempt_at, candidate.id
                if channel != 'telegram' or private_chat_id(candidate.destination):
                    row = candidate
                    break
                candidate.status = 'failed'
                candidate.body_secret = None
                candidate.claim_token = None
                candidate.lease_until = None
                quarantined = True
            if row is not None:
                break
        if row is None:
            # Commit quarantined rows even when this pass found nothing to
            # send; otherwise Session.close() rolls back the progress and the
            # next loop starts at the same malformed head again.
            if quarantined:
                db.commit()
            return None
        claim = secrets.token_hex(16)
        row.claim_token = claim
        row.lease_until = timestamp + LEASE
        row.next_attempt_at = timestamp + LEASE
        row.attempts += 1
        payload = (claim, row.id, row.destination, row.body_secret)
        db.commit()
        return payload


def finish_delivery(engine, row_id, claim_token, *, now=None, delivered=False):
    """Only the current lease owner may ACK or reschedule a delivery."""
    with Session(engine) as db:
        begin_write(db)
        row = db.get(SupportDelivery, row_id)
        if row is None or row.claim_token != claim_token:
            # Another worker owns this delivery now; never ACK its send.
            return False
        if row.lease_until is None or row.lease_until <= clock(now):
            # Lease lost to a restart: release our stale claim, no false ACK.
            row.claim_token = None
            row.lease_until = None
            db.commit()
            return False
        row.claim_token = None
        row.lease_until = None
        if delivered:
            row.status = 'delivered'
            row.body_secret = None
            row.ack_at = clock(now)
        elif row.attempts >= MAX_ATTEMPTS:
            row.status = 'failed'
            row.body_secret = None
        else:
            row.next_attempt_at = clock(now) + min(
                MAX_BACKOFF, BASE_BACKOFF * 2 ** min(row.attempts - 1, 4))
        db.commit()
        return True


def process_support_deliveries(engine, *, now=None, limit=20, sender=None):
    """Deliver due email replies; leave everything untouched without SMTP."""
    try:
        config = load_config()
    except Exception:
        # Missing SMTP must not consume attempts, leases or encrypted bodies.
        return

    dispatch = sender or (lambda cfg, destination, body, subject: send_mail(
        cfg, destination, body, subject=subject))

    for _ in range(limit):
        claim = claim_delivery(engine, channel='email', now=now)
        if claim is None:
            return
        claim_token, row_id, destination, secret = claim
        try:
            body = decrypt_body(secret)
            dispatch(config, destination, body, SUPPORT_SUBJECT)
            delivered = True
        except Exception as exc:
            # SMTP responses can carry addresses or message content: type only.
            logger.warning('Support mail delivery failed (%s)', type(exc).__name__)
            delivered = False
        finish_delivery(engine, row_id, claim_token, now=now, delivered=delivered)
