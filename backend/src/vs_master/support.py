"""S4a: single master-owned support journal for guest, cabinet and Telegram intake.

The journal is written in the same transaction as its first message; no SMTP or
Telegram delivery is attempted here, so a broken channel can never erase a
conversation. Guest submissions are throttled by hashed normalized-address and
body buckets plus a shared hourly ceiling in the master database (no untrusted
forwarded IP) and receive one generic receipt for valid, honeypot-filled and
throttled requests. Expired buckets are swept so varying keys cannot grow the
table without bound. Journal reads are page-limited. Cabinet readers only ever
see tickets linked to their own account. Bot updates are deduplicated by the
durable (bot id, update_id) receipt, independent of the poller's in-memory
offset; unsafe control characters in bot text are stripped rather than raising
into the poller's retry loop.

S4b owns replies, outbound delivery queues and admin notifications: nothing in
this module sends a message to a user or stores credentials/addresses in audit.
"""
from datetime import timedelta
from hashlib import sha256
import re

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictStr, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vs_router.api.errors import APIError
from vs_router.schema import Model

from .auth import current_admin, get_db
from .accounts import current_account
from .mail import begin_write, encrypt_body, normalize_email
from .support_delivery import receipt_bot_id
from .support_alerts import enqueue_alert
from .models import (Account, Audit, SupportBotReceipt, SupportDelivery, SupportMessage,
                     SupportRateLimit, SupportTicket)

public_router = APIRouter(prefix='/api/support')
portal_router = APIRouter(prefix='/api/portal/support',
                          dependencies=[Depends(current_account)])
admin_router = APIRouter(prefix='/api/master-admin/support',
                         dependencies=[Depends(current_admin)])

ACCEPTED = {'status': 'accepted'}
GUEST_LIMIT = 3
BODY_LIMIT = 3
GUEST_GLOBAL_LIMIT = 100  # shared ceiling when both per-key buckets are varied
BUCKET_SWEEP = 64  # expired buckets removed per guest request
MAX_BODY = 8000
MAX_SUMMARY = 200
MAX_PAGE = 100
MAX_PAGE_LIMIT = 200
MAX_MESSAGES = 200
MAX_ID = 2**63 - 1  # SQLite INTEGER range for cursor ids
MAX_REPLY = 4000
MIN_KEY = 8
MAX_KEY = 128
WINDOW = timedelta(hours=1)
REPLY_KEY = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]*\Z')
SOURCE_PORTAL = 'portal'
SOURCES = frozenset({'guest', SOURCE_PORTAL, 'telegram'})
STATUSES = frozenset({'open', 'closed'})
UNSAFE_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


class GuestBody(Model):
    email: str = Field(min_length=3, max_length=254)
    message: StrictStr = Field(min_length=1, max_length=MAX_BODY)
    # Hidden field: real browsers leave it empty; a bot that fills it receives
    # the same receipt as everyone else but no ticket is created.
    website: StrictStr = Field(default='', max_length=200)

    @field_validator('email')
    @classmethod
    def email_is_normalized(cls, value):
        try:
            return normalize_email(value)
        except ValueError:
            raise ValueError('support.email_invalid') from None

    @field_validator('message')
    @classmethod
    def message_is_clean(cls, value):
        return clean_body(value)


class PortalMessageBody(Model):
    message: StrictStr = Field(min_length=1, max_length=MAX_BODY)

    @field_validator('message')
    @classmethod
    def message_is_clean(cls, value):
        return clean_body(value)


class FollowupBody(Model):
    message: StrictStr = Field(min_length=1, max_length=MAX_REPLY)

    @field_validator('message')
    @classmethod
    def message_is_clean(cls, value):
        return plain_text(value)


class ReplyBody(Model):
    message: StrictStr = Field(min_length=1, max_length=MAX_REPLY)
    idempotency_key: StrictStr = Field(min_length=MIN_KEY, max_length=MAX_KEY)

    @field_validator('message')
    @classmethod
    def message_is_clean(cls, value):
        return plain_text(value)

    @field_validator('idempotency_key')
    @classmethod
    def key_is_safe(cls, value):
        if not REPLY_KEY.fullmatch(value):
            raise ValueError('support.idempotency_key_invalid')
        return value


class SummaryBody(Model):
    status: StrictStr | None = None
    summary: StrictStr | None = Field(default=None, max_length=MAX_SUMMARY)

    @field_validator('summary')
    @classmethod
    def summary_is_safe(cls, value):
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or UNSAFE_CONTROL.search(cleaned) or '<' in cleaned or '>' in cleaned:
            raise ValueError('support.summary_invalid')
        return cleaned


def clean_body(value):
    cleaned = value.strip()
    if not cleaned or UNSAFE_CONTROL.search(cleaned):
        raise ValueError('support.message_invalid')
    return cleaned


def plain_text(value):
    """Bounded plain text for outbound replies: no markup and no control bytes."""
    cleaned = value.strip()
    if (not cleaned or len(cleaned) > MAX_REPLY or UNSAFE_CONTROL.search(cleaned)
            or '<' in cleaned or '>' in cleaned):
        raise ValueError('support.message_invalid')
    return cleaned


def check_open(ticket):
    """A closed conversation is history; reopen it explicitly to continue."""
    if ticket.status != 'open':
        raise APIError(409, 'support.closed')


def reply_channel(ticket):
    """Original channel snapshot; cabinet tickets stay in the master journal."""
    if ticket.source == 'guest':
        return 'email', ticket.reply_email
    if ticket.source == 'telegram':
        return 'telegram', ticket.reply_chat_id
    return None, None


def stamp(request):
    value = request.app.state.portal_auth.now()
    return value.replace(tzinfo=None) if value.tzinfo is None else value


def bucket(db, namespace, value, maximum, now):
    """Durable per-key counter under the caller's write reservation."""
    key = sha256(f'{namespace}:{value}'.encode()).hexdigest()
    row = db.get(SupportRateLimit, key)
    if row is None:
        row = SupportRateLimit(key=key, count=0, expires_at=now + WINDOW)
        db.add(row)
    elif row.expires_at <= now:
        row.count, row.expires_at = 0, now + WINDOW
    row.count += 1
    return row.count <= maximum


def sweep_buckets(db, now, limit=BUCKET_SWEEP):
    """Reclaim expired bucket rows; callers hold the write reservation."""
    keys = list(db.scalars(select(SupportRateLimit.key).where(
        SupportRateLimit.expires_at <= now).limit(limit)))
    if keys:
        db.execute(delete(SupportRateLimit).where(SupportRateLimit.key.in_(keys)))
    return len(keys)


def page_limit(value):
    if type(value) is not int or not 1 <= value <= MAX_PAGE_LIMIT:
        raise APIError(422, 'support.limit_invalid')
    return value


def add_ticket(db, source, body, now, *, account_id=None, reply_email=None, reply_chat_id=None):
    ticket = SupportTicket(source=source, status='open', account_id=account_id,
                           reply_email=reply_email, reply_chat_id=reply_chat_id,
                           created_at=now, updated_at=now)
    db.add(ticket)
    db.flush()
    db.add(SupportMessage(ticket_id=ticket.id, author='user', body=body, created_at=now))
    db.add(Audit(actor=source, action='support.ticket.create', detail=str(ticket.id), at=now))
    enqueue_alert(db, ticket.id, now)
    return ticket


def delivery_view(ticket_id, db):
    rows = db.scalars(select(SupportDelivery).join(
        SupportMessage, SupportDelivery.message_id == SupportMessage.id).where(
        SupportMessage.ticket_id == ticket_id).order_by(SupportDelivery.id)).all()
    statuses = [row.status for row in rows]
    if not statuses:
        status = 'none'
    elif 'pending' in statuses:
        status = 'pending'
    elif 'failed' in statuses:
        status = 'failed'
    else:
        status = 'delivered'
    views = [{'id': row.id, 'channel': row.channel, 'status': row.status,
              'attempts': row.attempts,
              'next_attempt_at': row.next_attempt_at.isoformat(),
              'ack_at': row.ack_at.isoformat() if row.ack_at else None}
             for row in rows]
    return status, views


def ticket_view(ticket, db=None):
    result = {'id': ticket.id, 'source': ticket.source, 'status': ticket.status,
              'summary': ticket.summary, 'account_id': ticket.account_id,
              'created_at': ticket.created_at.isoformat(),
              'updated_at': ticket.updated_at.isoformat()}
    if db is not None:
        result['message_count'] = db.scalar(select(func.count()).select_from(
            SupportMessage).where(SupportMessage.ticket_id == ticket.id))
        result['delivery_status'], _ = delivery_view(ticket.id, db)
    return result


def reply_response(message, channel, db, status):
    delivery = db.scalar(select(SupportDelivery).where(
        SupportDelivery.message_id == message.id))
    return JSONResponse(status_code=status, content={
        'id': message.id, 'ticket_id': message.ticket_id, 'author': 'operator',
        'message': message.body, 'channel': channel,
        'status': delivery.status if delivery else 'none',
        'created_at': message.created_at.isoformat(),
        'duplicate': status == 200})


def replay_reply(existing, ticket_id, message, db):
    """Return an idempotent replay only for the same ticket *and* same body.

    A key reused for another ticket (or with a different body) is a generic
    conflict: the stored reply text, its destination and its delivery state
    belong to the other conversation and must not be echoed back. ``channel``
    is the delivery channel, never the recipient address (the original 201
    response puts the channel there too).
    """
    if existing.ticket_id != ticket_id or existing.body != message:
        raise APIError(409, 'support.idempotency_conflict')
    channel, _ = reply_channel(find_ticket(db, ticket_id))
    return reply_response(existing, channel, db, 200)


def messages_page(db, ticket_id, limit=MAX_MESSAGES, before_message_id=None):
    """Return ``(messages, has_older)`` for the newest ``limit`` rows.

    Reading one extra row detects an older sibling without a second query.
    Cursor pages keep the same chronological order and the same item shape;
    ``has_older`` is reported separately so callers can add it at the top
    level only when it is true.
    """
    statement = select(SupportMessage).where(SupportMessage.ticket_id == ticket_id)
    if before_message_id is not None:
        statement = statement.where(SupportMessage.id < before_message_id)
    rows = db.scalars(statement.order_by(
        SupportMessage.id.desc()).limit(limit + 1)).all()
    has_older = len(rows) > limit
    messages = [{'id': row.id, 'author': row.author, 'body': row.body,
                 'created_at': row.created_at.isoformat()}
                for row in reversed(rows[:limit])]
    return messages, has_older


def messages_view(db, ticket_id, limit=MAX_MESSAGES):
    return messages_page(db, ticket_id, limit)[0]


def find_ticket(db, ticket_id, *, account_id=None):
    ticket = db.get(SupportTicket, ticket_id)
    if ticket is None or (account_id is not None and ticket.account_id != account_id):
        raise APIError(404, 'support.not_found')
    return ticket


def bot_body(value):
    """Keep one malformed bot update from stalling the whole poller."""
    cleaned = UNSAFE_CONTROL.sub('', value).strip()
    return cleaned[:MAX_BODY] or None


def record_bot_message(engine, bot_id, update_id, chat_id, text, now):
    """Persist one bot intake exactly once; return ``(ticket_id, created)``.

    The receipt is inserted in the ticket's transaction. A replay or a restart
    with an older offset sees the receipt and creates no second ticket. Failures
    leave the poller's offset untouched so the update can be retried. A ticket
    id of ``None`` means the text was empty after sanitizing: no ticket and no
    receipt are stored, but the update is safe to consume.
    """
    key = receipt_bot_id(bot_id)
    if (key is None or type(update_id) is not int
            or update_id < 0 or type(chat_id) is not int or chat_id <= 0
            or not isinstance(text, str)):
        raise APIError(422, 'support.bot_update_invalid')
    body = bot_body(text)
    if body is None:
        return None, False
    for _ in range(3):
        with Session(engine) as db:
            begin_write(db)
            existing = db.get(SupportBotReceipt, (key, update_id))
            if existing is not None:
                return existing.ticket_id, False
            ticket = add_ticket(db, 'telegram', body, now, reply_chat_id=str(chat_id))
            db.add(SupportBotReceipt(bot_id=key, update_id=update_id,
                                     ticket_id=ticket.id, received_at=now, origin=True))
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                continue
            return ticket.id, True
    raise APIError(409, 'support.duplicate')


def record_bot_followup(engine, bot_id, update_id, ticket_id, chat_id, text, now):
    """Append one durable followup to an existing bot-owned open ticket.

    The ``(bot_id, update_id)`` receipt is committed with the message, so a
    replay after a restart cannot append the text twice. A foreign, closed or
    wrong-chat ticket is rejected without a receipt: another bot never gains a
    delivery association with a ticket it did not originate. Returns
    ``(ticket_id, created)``; ``None`` means the sanitized text was empty.
    """
    key = receipt_bot_id(bot_id)
    if (key is None or type(update_id) is not int
            or update_id < 0 or type(ticket_id) is not int or ticket_id <= 0
            or type(chat_id) is not int or chat_id <= 0 or not isinstance(text, str)):
        raise APIError(422, 'support.bot_update_invalid')
    body = bot_body(text)
    if body is None:
        return None, False
    for _ in range(3):
        with Session(engine) as db:
            begin_write(db)
            existing = db.get(SupportBotReceipt, (key, update_id))
            if existing is not None:
                return existing.ticket_id, False
            ticket = db.get(SupportTicket, ticket_id)
            if (ticket is None or ticket.source != 'telegram'
                    or ticket.reply_chat_id != str(chat_id)):
                raise APIError(404, 'support.not_found')
            check_open(ticket)
            owned = db.scalar(select(SupportBotReceipt).where(
                SupportBotReceipt.bot_id == key,
                SupportBotReceipt.ticket_id == ticket_id,
                SupportBotReceipt.origin.is_(True)).limit(1))
            if owned is None:
                raise APIError(404, 'support.not_found')
            message = SupportMessage(ticket_id=ticket.id, author='user', body=body,
                                     created_at=now)
            db.add(message)
            ticket.updated_at = now
            db.flush()
            db.add(Audit(actor='telegram', action='support.ticket.followup',
                         detail=str(ticket.id), at=now))
            db.add(SupportBotReceipt(bot_id=key, update_id=update_id,
                                     ticket_id=ticket.id, received_at=now, origin=False))
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                continue
            return ticket.id, True
    raise APIError(409, 'support.duplicate')


@public_router.post('/guest', status_code=202)
def guest_ticket(body: GuestBody, request: Request):
    now = stamp(request)
    with Session(request.app.state.engine) as db:
        begin_write(db)
        sweep_buckets(db, now)
        # Buckets are charged even for honeypot traffic; the response is always
        # identical so the endpoint cannot be used to probe addresses.
        # A distinct email AND body each get fresh per-key buckets, so a shared
        # ceiling is the only bound available without trusting a proxy IP header.
        global_ok = bucket(db, 'guest:global', 'all', GUEST_GLOBAL_LIMIT, now)
        email_ok = bucket(db, 'guest:email', body.email, GUEST_LIMIT, now)
        body_ok = bucket(db, 'guest:body', sha256(body.message.encode()).hexdigest(),
                         BODY_LIMIT, now)
        if not body.website and global_ok and email_ok and body_ok:
            add_ticket(db, 'guest', body.message, now, reply_email=body.email)
        db.commit()
    return ACCEPTED


@portal_router.post('/tickets', status_code=201)
def create_portal_ticket(body: PortalMessageBody, request: Request,
                         account: Account = Depends(current_account)):
    now = stamp(request)
    with Session(request.app.state.engine) as db:
        begin_write(db)
        owner = db.get(Account, account.id)
        if owner is None or owner.status != 'active':
            raise APIError(401, 'auth.required')
        ticket = add_ticket(db, SOURCE_PORTAL, body.message, now, account_id=owner.id)
        db.commit()
        return {'id': ticket.id, 'status': ticket.status,
                'created_at': ticket.created_at.isoformat()}


@portal_router.post('/tickets/{ticket_id}/messages', status_code=201)
def portal_followup(ticket_id: int, body: FollowupBody, request: Request,
                    account: Account = Depends(current_account)):
    """Append the owner's continued conversation to the master journal."""
    now = stamp(request)
    with Session(request.app.state.engine) as db:
        begin_write(db)
        owner = db.get(Account, account.id)
        if owner is None or owner.status != 'active':
            raise APIError(401, 'auth.required')
        ticket = find_ticket(db, ticket_id, account_id=owner.id)
        check_open(ticket)
        message = SupportMessage(ticket_id=ticket.id, author='user', body=body.message,
                                 created_at=now)
        db.add(message)
        ticket.updated_at = now
        db.flush()
        db.add(Audit(actor='portal', action='support.ticket.followup',
                     detail=str(ticket.id), at=now))
        db.commit()
        return {'id': message.id, 'author': message.author, 'body': message.body,
                'status': ticket.status, 'created_at': message.created_at.isoformat()}


@portal_router.get('/tickets')
def list_portal_tickets(account: Account = Depends(current_account),
                        db: Session = Depends(get_db), limit: int = MAX_PAGE,
                        before_id: int | None = Query(default=None, ge=1, le=MAX_ID)):
    statement = select(SupportTicket).where(SupportTicket.account_id == account.id)
    if before_id is not None:
        statement = statement.where(SupportTicket.id < before_id)
    rows = db.scalars(statement.order_by(
        SupportTicket.id.desc()).limit(page_limit(limit))).all()
    return [ticket_view(ticket) for ticket in rows]


@portal_router.get('/tickets/{ticket_id}')
def read_portal_ticket(ticket_id: int, account: Account = Depends(current_account),
                       db: Session = Depends(get_db),
                       before_message_id: int | None = Query(
                           default=None, ge=1, le=MAX_ID)):
    ticket = find_ticket(db, ticket_id, account_id=account.id)
    messages, has_older = messages_page(db, ticket.id,
                                        before_message_id=before_message_id)
    result = {'ticket': ticket_view(ticket), 'messages': messages}
    if has_older:
        result['has_older'] = True
    return result


@admin_router.get('/tickets')
def admin_tickets(status: str | None = None, source: str | None = None,
                  limit: int = MAX_PAGE,
                  before_id: int | None = Query(default=None, ge=1, le=MAX_ID),
                  db: Session = Depends(get_db)):
    if status is not None and status not in STATUSES:
        raise APIError(422, 'support.status_invalid')
    if source is not None and source not in SOURCES:
        raise APIError(422, 'support.source_invalid')
    statement = select(SupportTicket)
    if status is not None:
        statement = statement.where(SupportTicket.status == status)
    if source is not None:
        statement = statement.where(SupportTicket.source == source)
    if before_id is not None:
        statement = statement.where(SupportTicket.id < before_id)
    rows = db.scalars(statement.order_by(
        SupportTicket.id.desc()).limit(page_limit(limit))).all()
    return [ticket_view(ticket, db) for ticket in rows]


@admin_router.get('/tickets/{ticket_id}')
def admin_ticket(ticket_id: int, db: Session = Depends(get_db),
                 before_message_id: int | None = Query(
                     default=None, ge=1, le=MAX_ID)):
    ticket = find_ticket(db, ticket_id)
    result = ticket_view(ticket, db)
    # Channel snapshots stay in the admin journal: replies use them verbatim.
    result['reply_email'] = ticket.reply_email
    result['reply_chat_id'] = ticket.reply_chat_id
    status, result['deliveries'] = delivery_view(ticket.id, db)
    result['delivery_status'] = status
    result['messages'], has_older = messages_page(
        db, ticket.id, before_message_id=before_message_id)
    if has_older:
        result['has_older'] = True
    return result


@admin_router.post('/tickets/{ticket_id}/replies', status_code=201)
def admin_reply(ticket_id: int, body: ReplyBody, request: Request):
    """Append an operator reply and queue it for the original channel.

    The client-owned key makes repeated POSTs (including concurrent ones) a
    single journal entry. Nothing is sent here: delivery is a worker's job.
    """
    now = stamp(request)
    with Session(request.app.state.engine) as db:
        begin_write(db)
        existing = db.scalar(select(SupportMessage).where(
            SupportMessage.reply_key == body.idempotency_key))
        if existing is not None:
            return replay_reply(existing, ticket_id, body.message, db)
        ticket = find_ticket(db, ticket_id)
        check_open(ticket)
        channel, destination = reply_channel(ticket)
        message = SupportMessage(ticket_id=ticket.id, author='operator', body=body.message,
                                 created_at=now, reply_key=body.idempotency_key)
        db.add(message)
        db.flush()
        if destination:
            db.add(SupportDelivery(message_id=message.id, channel=channel,
                                   status='pending', destination=destination,
                                   body_secret=encrypt_body(body.message),
                                   next_attempt_at=now))
        ticket.updated_at = now
        db.add(Audit(actor='admin', action='support.ticket.reply',
                     detail=f'{ticket.id}:{channel}', at=now))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            with Session(request.app.state.engine) as retry_db:
                existing = retry_db.scalar(select(SupportMessage).where(
                    SupportMessage.reply_key == body.idempotency_key))
                if existing is None:
                    raise APIError(409, 'support.duplicate') from None
                return replay_reply(existing, ticket_id, body.message, retry_db)
        return reply_response(message, channel, db, 201)


@admin_router.patch('/tickets/{ticket_id}')
def update_ticket(ticket_id: int, body: SummaryBody, request: Request):
    if body.status is None and body.summary is None:
        raise APIError(422, 'support.empty_update')
    if body.status is not None and body.status not in STATUSES:
        raise APIError(422, 'support.status_invalid')
    now = stamp(request)
    with Session(request.app.state.engine) as db:
        begin_write(db)
        ticket = find_ticket(db, ticket_id)
        changed = []
        if body.status is not None:
            ticket.status = body.status
            changed.append('status')
        if body.summary is not None:
            ticket.summary = body.summary
            changed.append('summary')
        ticket.updated_at = now
        # Never copy an address, a chat ID or a message body into the audit row.
        db.add(Audit(actor='admin', action='support.ticket.update',
                     detail=f'{ticket.id}:{",".join(changed)}', at=now))
        db.commit()
        return ticket_view(ticket)
