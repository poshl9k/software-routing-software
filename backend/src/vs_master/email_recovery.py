"""Verified email and recovery for subscribers, never administrator credentials.

Reset revokes web sessions via the persisted password revision. Permanent cabinet
links and client/device credentials are separate credentials and remain unchanged.

Slice boundary: self-registration creates an account only after its address is
confirmed, so no unverified signup can reach a session, a Demo or a paid order.
Account merging (email↔Telegram) and bot-side signup are S1b work; the money
order gate on ``Account.email`` belongs to S5 and is not implemented here.
"""
from datetime import timedelta
from hashlib import sha256
import secrets
import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import Field, SecretStr, field_validator
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from vs_portal.security import get_secret_key
from vs_router.api.errors import APIError
from vs_router.secrets import encrypt_secret
from . import demo
from .accounts import COOKIE, Payload, current_account
from .mail import (EMAIL_REGISTER_PATH, EMAIL_RESET_PATH, EMAIL_TTL, EMAIL_VERIFY_PATH,
                   begin_write, load_config, normalize_email)
from .models import (Account, Audit, EmailOutbox, EmailProof, EmailRateLimit,
                     MagicLogin, PendingRegistration)

router = APIRouter()
ACCEPTED = {'status': 'accepted'}


class EmailBody(Payload):
    email: str = Field(min_length=3, max_length=256)

    @field_validator('email')
    @classmethod
    def validate_email(cls, value):
        return normalize_email(value)


class ProofBody(Payload):
    token: SecretStr = Field(min_length=1, max_length=128)


class ResetBody(ProofBody):
    password: SecretStr = Field(min_length=12, max_length=1024)


class RegisterBody(Payload):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=12, max_length=1024)

    @field_validator('email')
    @classmethod
    def validate_email(cls, value):
        return normalize_email(value)


def configuration():
    try:
        return load_config()
    except Exception:
        raise APIError(503, 'portal.email_unavailable') from None


def rate(db, namespace, value, maximum, now):
    digest = sha256(f'{namespace}:{value}'.encode()).hexdigest()
    row = db.get(EmailRateLimit, digest)
    if row is None:
        row = EmailRateLimit(key=digest, count=0, expires_at=now + timedelta(hours=1))
        db.add(row)
    elif row.expires_at <= now:
        row.count, row.expires_at = 0, now + timedelta(hours=1)
    row.count += 1
    return row.count <= maximum


def enqueue(db, account, email, kind, now, config):
    db.execute(delete(EmailProof).where(EmailProof.account_id == account.id, EmailProof.kind == kind))
    token = secrets.token_urlsafe(32)
    digest = sha256(token.encode()).hexdigest()
    proof = EmailProof(token_hash=digest, account_id=account.id, kind=kind, email=email,
                       password_revision=account.password_revision, expires_at=now + EMAIL_TTL)
    db.add(proof)
    db.flush()
    path = EMAIL_VERIFY_PATH if kind == 'verify' else EMAIL_RESET_PATH
    purpose = 'Verify your subscriber email' if kind == 'verify' else 'Reset your subscriber password'
    body = (f'{purpose}:\n{config.origin}{path}#token={token}\n\n'
            'This one-use link expires in 30 minutes. If you did not request it, ignore this email.\n')
    db.add(EmailOutbox(token_hash=digest, body_secret=encrypt_secret(body, get_secret_key()),
                       next_attempt_at=now))
    db.add(Audit(actor=str(account.id), action=f'portal.email.{kind}.requested', at=now))


def enqueue_registration(db, pending, now, config):
    """Issue a one-use proof and an encrypted outbox row for a signup."""
    token = secrets.token_urlsafe(32)
    digest = sha256(token.encode()).hexdigest()
    proof = EmailProof(token_hash=digest, pending_id=pending.id, kind='register', email=pending.email,
                       password_revision=0, expires_at=now + EMAIL_TTL)
    db.add(proof)
    db.flush()
    body = (f'Verify your subscriber email:\n'
            f'{config.origin}{EMAIL_REGISTER_PATH}#token={token}\n\n'
            'This one-use link expires in 30 minutes. If you did not request it, ignore this email.\n')
    db.add(EmailOutbox(token_hash=digest, body_secret=encrypt_secret(body, get_secret_key()),
                       next_attempt_at=now))
    db.add(Audit(actor='register', action='portal.register.requested', detail=str(pending.id), at=now))


@router.post('/email/register', status_code=202)
def register(body: RegisterBody, request: Request):
    # Configuration is checked before any address lookup: an unconfigured host
    # must not reveal which addresses are already known.
    config = configuration()
    state = request.app.state.portal_auth
    now = state.now()
    address = request.client.host if request.client else 'unknown'
    name = body.display_name.strip()
    if not name:
        raise APIError(422, 'client.display_name_required')
    with Session(request.app.state.engine) as db:
        begin_write(db)
        email_ok = rate(db, 'register:email', body.email, 3, now)
        peer_ok = rate(db, 'register:peer', address, 10, now)
        if not email_ok or not peer_ok:
            db.commit()
            raise APIError(429, 'auth.rate_limited')
        known = db.scalar(select(Account.id).where(Account.email == body.email))
        if known is not None:
            # Same receipt as a fresh request: no account enumeration.
            db.commit()
            return {'status': 'queued'}
        previous = db.scalar(select(PendingRegistration).where(PendingRegistration.email == body.email))
        if previous is not None:
            # Rotating invalidates the earlier link and cascades its outbox row.
            db.delete(previous)
            db.flush()
        pending = PendingRegistration(email=body.email, display_name=name[:64],
                                      password_hash=state.hasher.hash(body.password.get_secret_value()),
                                      created_at=now, expires_at=now + EMAIL_TTL)
        db.add(pending)
        db.flush()
        enqueue_registration(db, pending, now, config)
        db.commit()
    return {'status': 'queued'}


@router.post('/email/register/confirm', status_code=204)
def confirm_registration(body: ProofBody, request: Request):
    state = request.app.state.portal_auth
    now = state.now()
    with Session(request.app.state.engine) as db:
        begin_write(db)
        digest = sha256(body.token.get_secret_value().encode()).hexdigest()
        proof = db.get(EmailProof, digest)
        pending = db.get(PendingRegistration, proof.pending_id) if proof else None
        if (proof is None or proof.kind != 'register' or proof.consumed_at is not None
                or proof.expires_at <= now or pending is None or pending.consumed_at is not None
                or pending.expires_at <= now or pending.email != proof.email):
            db.commit()
            raise APIError(400, 'portal.email_token_invalid')
        if db.scalar(select(Account.id).where(Account.email == proof.email)) is not None:
            proof.consumed_at, pending.consumed_at = now, now
            db.commit()
            raise APIError(400, 'portal.email_token_invalid')
        # The address is written to Account only here, after proof of ownership.
        account = Account(display_name=pending.display_name, email=proof.email,
                          telegram_chat_id=f'email:{uuid.uuid4().hex}',
                          password_hash=pending.password_hash, password_revision=0,
                          status='active', created_at=now)
        db.add(account)
        db.flush()
        proof.consumed_at, pending.consumed_at = now, now
        # Only a confirmed address may claim the one-time demo, and the claim
        # has no timer until the subscriber actually creates a first device.
        demo.claim(db, account, now)
        db.add(Audit(actor=str(account.id), action='portal.register.confirmed', at=now))
        db.commit()


@router.post('/email/request', status_code=202)
def request_email(body: EmailBody, request: Request, account: Account = Depends(current_account)):
    config = configuration()
    state = request.app.state.portal_auth
    now = state.now()
    account_id = account.id
    # Re-read after acquiring the write reservation: a simultaneous reset must
    # not let a now-revoked browser session bind another address.
    with Session(request.app.state.engine) as db:
        begin_write(db)
        account = db.get(Account, account_id)
        with state.lock:
            entry = state.sessions.get(request.cookies.get(COOKIE))
        if (account is None or account.status != 'active' or not entry
                or len(entry) != 4 or entry[2] != account.password_revision
                or entry[3] != account.session_revision):
            raise APIError(401, 'auth.required')
        account_ok = rate(db, 'verify:account', account.id, 3, now)
        email_ok = rate(db, 'verify:email', body.email, 3, now)
        if not account_ok or not email_ok:
            db.commit()
            raise APIError(429, 'auth.rate_limited')
        enqueue(db, account, body.email, 'verify', now, config)
        db.commit()
    return {'status': 'queued'}


@router.post('/password/forgot', status_code=202)
def forgot_password(body: EmailBody, request: Request):
    # Precheck for *every* address so a broken configuration cannot enumerate users.
    config = configuration()
    now = request.app.state.portal_auth.now()
    with Session(request.app.state.engine) as db:
        begin_write(db)
        email_ok = rate(db, 'forgot:email', body.email, 3, now)
        account = db.scalar(select(Account).where(Account.email == body.email, Account.status == 'active'))
        account_ok = rate(db, 'forgot:account', account.id, 3, now) if account else False
        if account is not None and email_ok and account_ok:
            enqueue(db, account, body.email, 'reset', now, config)
        db.commit()
    # Accepted is NOT a claim that mail was sent, nor that this account exists.
    return ACCEPTED


def valid_proof(db, body, kind, now):
    digest = sha256(body.token.get_secret_value().encode()).hexdigest()
    proof = db.get(EmailProof, digest)
    # A register proof belongs to a pending signup and has no account at all;
    # never ask the identity map for a NULL primary key (SQLAlchemy warns that
    # this will become an error). Reject it generically below instead.
    account = db.get(Account, proof.account_id) if proof and proof.account_id is not None else None
    if (proof is None or proof.kind != kind or proof.account_id is None
            or proof.consumed_at is not None or proof.expires_at <= now or account is None
            or account.status != 'active' or proof.password_revision != account.password_revision
            or (kind == 'reset' and account.email != proof.email)):
        # Persist invalid-attempt throttling too.
        db.commit()
        raise APIError(400, 'portal.email_token_invalid')
    return proof, account


@router.post('/email/confirm', status_code=204)
def confirm_email(body: ProofBody, request: Request):
    now = request.app.state.portal_auth.now()
    with Session(request.app.state.engine) as db:
        begin_write(db)
        proof, account = valid_proof(db, body, 'verify', now)
        owner = db.scalar(select(Account.id).where(Account.email == proof.email, Account.id != account.id))
        if owner is not None:
            proof.consumed_at = now
            db.commit()
            raise APIError(400, 'portal.email_token_invalid')
        account.email = proof.email
        proof.consumed_at = now
        # A reset sent to a former address must not survive an address change.
        db.execute(delete(EmailProof).where(EmailProof.account_id == account.id, EmailProof.kind == 'reset'))
        db.add(Audit(actor=str(account.id), action='portal.email.verified', at=now))
        db.commit()


@router.post('/password/reset', status_code=204)
def reset_password(body: ResetBody, request: Request):
    state = request.app.state.portal_auth
    now = state.now()
    with Session(request.app.state.engine) as db:
        begin_write(db)
        proof, account = valid_proof(db, body, 'reset', now)
        account.password_hash = state.hasher.hash(body.password.get_secret_value())
        account.password_revision += 1
        account_id = account.id
        # Invalidate all outstanding recovery/binding proofs and short-lived logins.
        # Stable cabinet links and client tokens deliberately remain untouched.
        db.execute(delete(EmailProof).where(EmailProof.account_id == account.id))
        db.execute(delete(MagicLogin).where(MagicLogin.account_id == account.id))
        db.add(Audit(actor=str(account.id), action='portal.password.reset', at=now))
        db.commit()
    state.revoke(account_id)
