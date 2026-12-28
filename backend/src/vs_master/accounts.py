"""Subscriber authentication for the master-owned public portal."""
import secrets
import time
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from threading import RLock

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vs_router.api.errors import APIError

from . import billing, checkout, demo, express
from .mail import normalize_email
from .models import Account, Audit, MagicLogin, PortalLink, Subscription, Tariff

COOKIE = 'vs_master_portal_session'
# A verified Telegram account keeps its session for a month; the cookie still
# has to pass the origin and SameSite checks on every request.
TTL = 30 * 24 * 60 * 60
LOGIN_WINDOW = 15 * 60
MAGIC_TTL = 10 * 60
router = APIRouter()


class Payload(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Credentials(Payload):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=1024)


class MagicProof(Payload):
    token: SecretStr = Field(min_length=1, max_length=128)


class LinkProof(Payload):
    token: SecretStr = Field(min_length=1, max_length=128)


def register_telegram(engine, message, *, clock=None):
    """Accept only a private Bot API message whose sender owns its chat ID."""
    if not isinstance(message, dict) or message.get('text') != '/start':
        return None
    chat, sender = message.get('chat'), message.get('from')
    if not isinstance(chat, dict) or not isinstance(sender, dict):
        return None
    identity = chat.get('id')
    if (chat.get('type') != 'private' or type(identity) is not int or identity <= 0
            or type(sender.get('id')) is not int or sender['id'] != identity):
        return None
    parts = [sender.get('first_name'), sender.get('last_name')]
    display = ' '.join(part.strip() for part in parts if isinstance(part, str) and part.strip())
    if not display:
        username = sender.get('username')
        display = username.strip() if isinstance(username, str) and username.strip() else f'tg{identity}'
    with Session(engine) as db:
        if db.get_bind().dialect.name == 'sqlite':
            db.execute(text('BEGIN IMMEDIATE'))
        now = clock() if clock is not None else datetime.now(timezone.utc)
        account = db.scalar(select(Account).where(Account.telegram_chat_id == str(identity)))
        if account is not None:
            if account.status != 'active':
                return None
            if account.telegram_linked_at is None or account.telegram_linked_chat_id != str(identity):
                account.telegram_linked_at = now
                account.telegram_linked_chat_id = str(identity)
                demo.claim(db, account, now)
                db.commit()
            return account.id, False
        account = Account(display_name=display[:64], telegram_chat_id=str(identity),
                          telegram_linked_at=now, telegram_linked_chat_id=str(identity),
                          password_hash=PasswordHasher(type=Type.ID).hash(secrets.token_urlsafe(32)))
        db.add(account)
        db.flush()
        # A verified private /start is the Telegram-side identity proof (D6):
        # eligible for the one-time demo, but no timer without a first device.
        demo.claim(db, account, now)
        db.add(Audit(actor=str(identity), action='portal.telegram.register', detail=str(account.id)))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            existing = db.scalar(select(Account).where(Account.telegram_chat_id == str(identity)))
            return (existing.id, False) if existing is not None and existing.status == 'active' else None
        return account.id, True


def issue_magic_token(engine, account_id: int, now: datetime) -> str:
    """Create one proof for a verified Telegram identity; never store raw tokens."""
    with Session(engine) as db:
        if db.get_bind().dialect.name == 'sqlite':
            db.execute(text('BEGIN IMMEDIATE'))
        account = db.get(Account, account_id)
        if account is None or account.status != 'active':
            db.rollback()
            raise APIError(403, 'auth.forbidden')
        token = secrets.token_urlsafe(32)
        db.execute(delete(MagicLogin).where(MagicLogin.account_id == account.id))
        db.add(MagicLogin(token_hash=sha256(token.encode()).hexdigest(),
                          account_id=account.id, expires_at=now + timedelta(seconds=MAGIC_TTL)))
        db.commit()
        return token


def portal_link_token(engine, account_id: int, now: datetime, rotate: bool = False) -> str:
    """Return the account's stable cabinet token, creating or replacing it on demand."""
    from vs_portal.security import get_secret_key
    from vs_router.secrets import decrypt_secret, encrypt_secret
    from cryptography.fernet import InvalidToken

    with Session(engine) as db:
        if db.get_bind().dialect.name == 'sqlite':
            db.execute(text('BEGIN IMMEDIATE'))
        account = db.get(Account, account_id)
        if account is None or account.status != 'active':
            db.rollback()
            raise APIError(403, 'auth.forbidden')
        row = db.get(PortalLink, account.id)
        if row is not None and not rotate:
            try:
                token = decrypt_secret(row.token_secret, get_secret_key())
            except (InvalidToken, ValueError):
                token = None
            if token:
                db.rollback()
                return token
        token = secrets.token_urlsafe(32)
        secret = encrypt_secret(token, get_secret_key())
        digest = sha256(token.encode()).hexdigest()
        if row is None:
            db.add(PortalLink(account_id=account.id, token_hash=digest,
                              token_secret=secret, created_at=now))
        else:
            row.token_hash = digest
            row.token_secret = secret
            row.created_at = now
            row.last_used_at = None
        db.add(Audit(actor=str(account.id), action='portal.link.rotate', detail='1' if rotate else '0'))
        db.commit()
        return token


class AuthState:
    def __init__(self, clock=None):
        self.clock = clock or time.monotonic
        self.lock = RLock()
        self.sessions = {}
        self.failures = {}
        self.hasher = PasswordHasher(type=Type.ID)
        self.dummy_hash = self.hasher.hash(secrets.token_urlsafe(32))

    def tick(self):
        value = self.clock()
        return value.timestamp() if isinstance(value, datetime) else value

    def now(self):
        value = self.clock()
        if isinstance(value, datetime):
            return value.replace(tzinfo=timezone.utc) if value.tzinfo is None \
                else value.astimezone(timezone.utc)
        return datetime.now(timezone.utc)

    def prune(self):
        now = self.tick()
        self.sessions = {token: entry for token, entry in self.sessions.items()
                         if entry[1] > now}
        self.failures = {key: entry for key, entry in self.failures.items()
                         if entry[1] > now}

    def revoke(self, account_id):
        with self.lock:
            self.sessions = {token: entry for token, entry in self.sessions.items()
                             if entry[0] != account_id}


def get_db(request: Request):
    with Session(request.app.state.engine) as db:
        yield db


def current_account(request: Request, db: Session = Depends(get_db)):
    state = request.app.state.portal_auth
    with state.lock:
        state.prune()
        entry = state.sessions.get(request.cookies.get(COOKIE))
    account = db.get(Account, entry[0]) if entry else None
    if (account is None or account.status != 'active' or entry is None
            or len(entry) != 4 or entry[2] != account.password_revision
            or entry[3] != account.session_revision):
        raise APIError(401, 'auth.required')
    return account


def public_account(account):
    return {'id': account.id, 'display_name': account.display_name}


def _audit(db, actor, action, detail, state):
    db.add(Audit(actor=str(actor)[:64], action=action, detail=detail, at=state.now()))


@router.post('/login')
def login(body: Credentials, request: Request, response: Response,
          db: Session = Depends(get_db)):
    state = request.app.state.portal_auth
    address = request.client.host if request.client else 'unknown'
    key = (body.username, address)
    with state.lock:
        state.prune()
        count, deadline = state.failures.get(key, (0, state.tick() + LOGIN_WINDOW))
        if count >= 5:
            _audit(db, body.username, 'portal.login.failure', 'rate_limited', state)
            db.commit()
            raise APIError(429, 'auth.rate_limited')

        # An address is a verified login identifier; everything else keeps the
        # historical display-name path (Telegram and native client:* accounts).
        try:
            email = normalize_email(body.username)
        except ValueError:
            email = None
        password = body.password.get_secret_value()
        if email is not None:
            accounts = list(db.scalars(select(Account).where(
                Account.email == email, Account.status == 'active').order_by(
                    Account.id).limit(2)))
            matches = []
            if accounts:
                if accounts[0].password_hash:
                    try:
                        state.hasher.verify(accounts[0].password_hash, password)
                        matches.append(accounts[0])
                    except (VerificationError, InvalidHashError):
                        pass
            else:
                # Keep failed lookups as expensive as a real verification.
                try:
                    state.hasher.verify(state.dummy_hash, password)
                except (VerificationError, InvalidHashError):
                    pass
        else:
            # Display names are deliberately non-unique (ADR-0035). A name is
            # therefore not an identity by itself: disambiguate the candidates
            # by password instead of locking every holder out with a 409.
            # Oldest first and bounded, so a later colliding signup can never
            # displace an established account from its own name.
            accounts = list(db.scalars(select(Account).where(
                Account.display_name == body.username, Account.status == 'active').order_by(
                    Account.id).limit(8)))
            matches = []
            for candidate in accounts:
                if not candidate.password_hash:
                    continue
                try:
                    state.hasher.verify(candidate.password_hash, password)
                except (VerificationError, InvalidHashError):
                    continue
                matches.append(candidate)
            if not accounts:
                try:
                    state.hasher.verify(state.dummy_hash, password)
                except (VerificationError, InvalidHashError):
                    pass
        # Only a genuinely indistinguishable pair (same name *and* password)
        # stays ambiguous; a colliding registration with another password does
        # not deny either account its login.
        if len(matches) > 1:
            _audit(db, body.username, 'portal.login.failure', 'name_ambiguous', state)
            state.failures[key] = (count + 1, deadline)
            db.commit()
            raise APIError(409, 'portal.name_ambiguous')
        account = matches[0] if matches else None
        _audit(db, account.id if account else body.username,
               'portal.login.success' if account else 'portal.login.failure', None, state)
        if account is None:
            state.failures[key] = (count + 1, deadline)
            db.commit()
            raise APIError(401, 'auth.invalid_credentials')
        state.failures.pop(key, None)
        if state.hasher.check_needs_rehash(account.password_hash):
            account.password_hash = state.hasher.hash(password)
        password_revision, session_revision = account.password_revision, account.session_revision
        db.commit()
        state.sessions.pop(request.cookies.get(COOKIE), None)
        token = secrets.token_urlsafe(32)
        state.sessions[token] = (account.id, state.tick() + TTL,
                                 password_revision, session_revision)
    response.set_cookie(COOKIE, token, max_age=TTL, httponly=True, secure=True,
                        samesite='lax', path='/')
    return public_account(account)


@router.post('/login/magic')
def login_magic(body: MagicProof, request: Request, response: Response,
                db: Session = Depends(get_db)):
    state = request.app.state.portal_auth
    address = request.client.host if request.client else 'unknown'
    rate_key = ('magic', address)
    with state.lock:
        state.prune()
        count, deadline = state.failures.get(rate_key, (0, state.tick() + LOGIN_WINDOW))
        if count >= 5:
            raise APIError(429, 'auth.rate_limited')
        if db.get_bind().dialect.name == 'sqlite':
            db.execute(text('BEGIN IMMEDIATE'))
        now = state.now()
        digest = sha256(body.token.get_secret_value().encode()).hexdigest()
        proof = db.get(MagicLogin, digest)
        account = db.get(Account, proof.account_id) if proof else None
        if (proof is None or proof.consumed_at is not None or proof.expires_at <= now
                or account is None or account.status != 'active'):
            db.rollback()
            state.failures[rate_key] = (count + 1, deadline)
            raise APIError(401, 'auth.invalid_credentials')
        proof.consumed_at = now
        _audit(db, account.id, 'portal.login.magic', None, state)
        password_revision, session_revision = account.password_revision, account.session_revision
        db.commit()
        state.failures.pop(rate_key, None)
        state.sessions.pop(request.cookies.get(COOKIE), None)
        session = secrets.token_urlsafe(32)
        state.sessions[session] = (account.id, state.tick() + TTL,
                                   password_revision, session_revision)
    response.set_cookie(COOKIE, session, max_age=TTL, httponly=True, secure=True,
                        samesite='lax', path='/')
    return public_account(account)


@router.post('/login/link')
def login_link(body: LinkProof, request: Request, response: Response,
               db: Session = Depends(get_db)):
    """Sign in with the account's stable link; repeat visits reuse the same token."""
    state = request.app.state.portal_auth
    address = request.client.host if request.client else 'unknown'
    rate_key = ('link', address)
    with state.lock:
        state.prune()
        count, deadline = state.failures.get(rate_key, (0, state.tick() + LOGIN_WINDOW))
        if count >= 5:
            raise APIError(429, 'auth.rate_limited')
        now = state.now()
        digest = sha256(body.token.get_secret_value().encode()).hexdigest()
        row = db.scalar(select(PortalLink).where(PortalLink.token_hash == digest))
        account = db.get(Account, row.account_id) if row is not None else None
        if account is None or account.status != 'active':
            state.failures[rate_key] = (count + 1, deadline)
            raise APIError(401, 'auth.invalid_credentials')
        row.last_used_at = now
        _audit(db, account.id, 'portal.login.link', None, state)
        password_revision, session_revision = account.password_revision, account.session_revision
        db.commit()
        state.failures.pop(rate_key, None)
        state.sessions.pop(request.cookies.get(COOKIE), None)
        session = secrets.token_urlsafe(32)
        state.sessions[session] = (account.id, state.tick() + TTL,
                                   password_revision, session_revision)
    response.set_cookie(COOKIE, session, max_age=TTL, httponly=True, secure=True,
                        samesite='lax', path='/')
    return public_account(account)


@router.post('/link/rotate', status_code=204)
def rotate_link(request: Request, account: Account = Depends(current_account)):
    """Replace the stable link; the previous URL stops working immediately."""
    portal_link_token(request.app.state.engine, account.id,
                      request.app.state.portal_auth.now(), rotate=True)


@router.post('/logout', status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    state = request.app.state.portal_auth
    with state.lock:
        entry = state.sessions.pop(request.cookies.get(COOKIE), None)
    if entry:
        _audit(db, entry[0], 'portal.logout', None, state)
        db.commit()
    response.delete_cookie(COOKIE, httponly=True, secure=True, samesite='lax', path='/')


class CheckoutRequest(Payload):
    code: str = Field(min_length=1, max_length=32)
    days: int = Field(strict=True, gt=0, le=3650)
    request_key: str = Field(pattern=r'^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$')
    expected_due: int = Field(strict=True, gt=0)
    # Omitted means the original 1Plat contract and its exact JSON shape.
    provider: str = Field(default='1plat', pattern=r'^(1plat|expressoplata)$')
    test: bool = Field(default=False, strict=True)


@router.get('/billing/preview')
def billing_preview(request: Request, account: Account = Depends(current_account),
                    db: Session = Depends(get_db)):
    now = request.app.state.portal_auth.now()
    state = request.app.state
    oneplat = state.oneplat_client is not None and bool(account.email)
    eo = bool(state.express_clients) and bool(account.email)
    order = checkout.latest(db, account.id, now, enabled=oneplat, express_enabled=eo)
    result = {**billing.preview(db, account, now=now), 'checkout_enabled': oneplat or eo,
              'order': order}
    provider = express.preview_provider(state, order)
    if provider is not None:
        result.update(provider)
    return result


@router.get('/billing/orders/latest')
def latest_order(request: Request, account: Account = Depends(current_account), db: Session = Depends(get_db)):
    state = request.app.state
    enabled = state.oneplat_client is not None and bool(account.email)
    express_enabled = bool(state.express_clients) and bool(account.email)
    return {'order': checkout.latest(db, account.id, state.portal_auth.now(),
                                     enabled=enabled, express_enabled=express_enabled)}


def _checkout_account(account: Account = Depends(current_account), db: Session = Depends(get_db)):
    # Release the session's connection before the network call and independent write transactions.
    identity = account.id
    db.close()
    return identity


@router.post('/billing/orders')
async def checkout_order(body: CheckoutRequest, request: Request, account_id: int = Depends(_checkout_account)):
    return await checkout.create(request.app.state, account_id, body)


@router.get('/me')
def me(request: Request, account: Account = Depends(current_account),
       db: Session = Depends(get_db)):
    subscription = db.scalar(select(Subscription).where(
        Subscription.account_id == account.id).order_by(Subscription.id.desc()))
    # Stable, read-only usage fields for every account, paid or demo. Never
    # claim a demo from a GET: only device/discovery/verified identity can.
    grant = demo.grant_state(db, account.id) or {
        'state': None, 'claimed_at': None, 'first_device_at': None, 'expires_at': None}
    usage = {'cumulative_used_bytes': grant['used_bytes'] if 'used_bytes' in grant
             else demo.cumulative_bytes(db, account.id),
             'cumulative_limit_bytes': grant.get('limit_bytes'),
             'demo_state': grant['state'], 'demo_reason': grant.get('reason')}
    if subscription is None:
        return {'account': {**public_account(account), 'email': account.email},
                'subscription': None, 'usage': usage}
    tariff = db.get(Tariff, subscription.tariff_id)
    expired = (subscription.status != 'active' or subscription.expires_at <=
               request.app.state.portal_auth.now() or tariff is None)
    return {'account': {**public_account(account), 'email': account.email},
            'subscription': {'kind': subscription.kind, 'status': 'expired' if expired else 'active',
                             'expires_at': subscription.expires_at,
                             'tariff': {'name': tariff.name, 'device_limit': tariff.device_limit,
                                        'term_days': tariff.term_days} if tariff is not None else None},
            'usage': usage}
