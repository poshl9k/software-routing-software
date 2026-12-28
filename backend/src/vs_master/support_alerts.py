"""Opt-in new-ticket signals. No user text or contact details leave the journal."""
from hashlib import sha256
import os
import re
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from .host_guard import load_host_roles
from .mail import begin_write
from .models import Account, SupportAlert, SupportTicket
from .support_delivery import BASE_BACKOFF, LEASE, MAX_ATTEMPTS, MAX_BACKOFF, private_chat_id

OPERATOR = 'VS_MASTER_SUPPORT_OPERATOR'
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
SOURCES = {'guest': 'Сайт', 'portal': 'Кабинет', 'telegram': 'Telegram'}
# Only reviewed topic labels are safe to relay, never an arbitrary edited summary.
TOPICS = frozenset({'Оплата', 'Подключение', 'Доступ', 'Устройства', 'Подписка'})


def _address():
    bot, _, chat = os.environ.get(OPERATOR, '').partition(':')
    if private_chat_id(bot) and private_chat_id(chat):
        return bot, chat
    return None


def enabled(bot_id):
    address = _address()
    return address is not None and address[0] == bot_id


def _route(db):
    address = _address()
    if address is None:
        return None
    bot, chat = address
    try:
        hosts = [host for host, role in load_host_roles().items() if role == 'admin']
    except (TypeError, ValueError):
        return None
    if len(hosts) != 1:
        return None
    host = hosts[0]
    if (len(host) > 253 or '.' not in host or host.split('.')[-1].isdigit()
            or not all(LABEL.fullmatch(label) for label in host.split('.'))):
        return None
    # The deployment nominates the operator. /start alone grants no privileges.
    account = db.scalar(select(Account).where(
        Account.telegram_chat_id == chat, Account.telegram_linked_chat_id == chat,
        Account.telegram_linked_at.is_not(None), Account.status == 'active'))
    if account is None:
        return None
    identity = f'{bot}:{chat}:{host}:{account.id}:{account.telegram_linked_at.isoformat()}'
    return sha256(identity.encode()).hexdigest(), int(chat), host


def enqueue_alert(db, ticket_id, now):
    route = _route(db)
    if route is not None:
        db.add(SupportAlert(ticket_id=ticket_id, route_hash=route[0], next_attempt_at=now))


def claim_alert(engine, bot_id, clock):
    """Reserve one send; next_attempt_at doubles as the lease deadline."""
    if not enabled(bot_id):
        return None
    with Session(engine) as db:
        begin_write(db)
        now = clock()
        rows = db.execute(select(SupportAlert, SupportTicket).join(SupportTicket).where(
            SupportAlert.status == 'pending', SupportAlert.next_attempt_at <= now
        ).order_by(SupportAlert.next_attempt_at, SupportAlert.ticket_id).limit(16).with_for_update()).all()
        if not rows:
            return None
        route = _route(db)
        for row, ticket in rows:
            row.claim_token = None
            if (route is None or row.route_hash != route[0] or ticket.status != 'open'
                    or not 1 <= ticket.id <= 2**53 - 1):
                row.status = 'suppressed'
                continue
            if row.attempts >= MAX_ATTEMPTS:  # last sender crashed before ACK
                row.status = 'failed'
                continue
            _, chat, host = route
            topic = ticket.summary if ticket.summary in TOPICS else SOURCES[ticket.source]
            button = {'text': 'Открыть обращение', 'url': f'https://{host}/?ticket={ticket.id}'}
            payload = {'chat_id': chat, 'text': f'Новое обращение №{ticket.id} · {topic}',
                       'reply_markup': {'inline_keyboard': [[button]]}}
            row.attempts += 1
            row.next_attempt_at = now + LEASE
            row.claim_token = secrets.token_hex(16)
            result = ticket.id, row.claim_token, payload
            db.commit()
            return result
        db.commit()
        return None


def finish_alert(engine, ticket_id, lease, clock, delivered):
    with Session(engine) as db:
        begin_write(db)
        row = db.get(SupportAlert, ticket_id, with_for_update=True)
        now = clock()
        if (row is None or row.status != 'pending' or not lease or row.claim_token != lease
                or row.next_attempt_at <= now):
            return False
        row.claim_token = None
        if delivered:
            row.status = 'delivered'
            row.ack_at = now
        elif row.attempts >= MAX_ATTEMPTS:
            row.status = 'failed'
        else:
            row.next_attempt_at = now + min(MAX_BACKOFF, BASE_BACKOFF * 2 ** (row.attempts - 1))
        db.commit()
        return True
