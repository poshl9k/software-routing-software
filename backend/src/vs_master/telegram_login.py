"""S1b: one-use, bot-issued portal login codes (backend only).

The eight-digit code is easy to type but low-entropy, so only an HMAC digest
under the product key is stored. It is bound to the account's exact verified
private-link snapshot and expires quickly; guessing is bounded both per code
and per peer. The stable cabinet link and the older magic proof are untouched.
"""
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import new as hmac_new
import secrets

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from vs_portal.security import get_secret_key
from vs_router.api.errors import APIError

from . import accounts
from .email_recovery import rate
from .mail import begin_write
from .models import Account, Audit, TelegramLoginCode

router = APIRouter()
CODE_LENGTH = 8
CODE_TTL = timedelta(minutes=2)
MAX_CODE_GUESSES = 5
MAX_IP_ATTEMPTS = 10
MAX_ISSUES = 5
MAX_COLLISION_RETRIES = 8


class CodeProof(BaseModel):
    model_config = ConfigDict(extra='forbid')
    code: str = Field(min_length=CODE_LENGTH, max_length=CODE_LENGTH, pattern=r'^[0-9]{8}$')


def new_digits():
    """Eight decimal digits, leading zeroes included."""
    return f'{secrets.randbelow(10 ** CODE_LENGTH):0{CODE_LENGTH}d}'


def code_digest(code: str) -> str:
    # A plain digest would allow an offline brute force of the 10^8 space with
    # only a database dump; the product key is required to check a guess.
    return hmac_new(get_secret_key(), code.encode('ascii'), sha256).hexdigest()


def _verified_account(db: Session, identity):
    if type(identity) is int:
        identity = str(identity)
    if not isinstance(identity, str) or not identity.isdecimal() or len(identity) > 64:
        raise APIError(403, 'auth.forbidden')
    account = db.scalar(select(Account).where(
        Account.telegram_chat_id == identity, Account.status == 'active',
        Account.telegram_linked_chat_id == identity,
        Account.telegram_linked_at.is_not(None)))
    if account is None:
        raise APIError(403, 'auth.forbidden')
    return account


def issue_code(engine, identity, now: datetime) -> str:
    """Issue a fresh private code; only its keyed digest reaches the database."""
    with Session(engine) as db:
        begin_write(db)
        account = _verified_account(db, identity)
        if not rate(db, 'botlogin:issue', account.id, MAX_ISSUES, now):
            db.commit()
            raise APIError(429, 'auth.rate_limited')
        # A new request invalidates every earlier code; no unbounded pile of
        # unexpired proofs can build up for one account.
        db.execute(delete(TelegramLoginCode).where(TelegramLoginCode.account_id == account.id))
        for _ in range(MAX_COLLISION_RETRIES):
            code = new_digits()
            digest = code_digest(code)
            if db.get(TelegramLoginCode, digest) is None:
                db.add(TelegramLoginCode(
                    code_hash=digest, account_id=account.id,
                    linked_chat_id=account.telegram_linked_chat_id,
                    linked_at=account.telegram_linked_at,
                    created_at=now, expires_at=now + CODE_TTL))
                db.add(Audit(actor=str(account.id), action='portal.telegram.code.issued', at=now))
                db.commit()
                return code
        db.rollback()
        raise APIError(503, 'auth.temporarily_unavailable')


def _peer(request):
    return request.client.host if request.client else 'unknown'


@router.post('/login/telegram')
def login_telegram(body: CodeProof, request: Request, response: Response,
                   db: Session = Depends(accounts.get_db)):
    """Exchange a privately issued code for a portal session cookie."""
    state = request.app.state.portal_auth
    peer = _peer(request)
    with state.lock:
        state.prune()
        begin_write(db)
        now = state.now()
        if not rate(db, 'botlogin:peer', peer, MAX_IP_ATTEMPTS, now):
            db.commit()
            raise APIError(429, 'auth.rate_limited')
        digest = code_digest(body.code)
        proof = db.get(TelegramLoginCode, digest)
        account = db.get(Account, proof.account_id) if proof else None
        valid = (proof is not None and proof.consumed_at is None
                 and proof.expires_at > now and proof.attempts < MAX_CODE_GUESSES
                 and account is not None and account.status == 'active'
                 and account.telegram_linked_at is not None
                 and account.telegram_chat_id == proof.linked_chat_id
                 and account.telegram_linked_chat_id == proof.linked_chat_id
                 and account.telegram_linked_at == proof.linked_at)
        if not valid:
            # Wrong codes have no matching hash, so guesses are bounded by the
            # durable per-peer bucket above. A *matched* but unusable proof
            # (expired, relinked, disabled) also gets its own retry ceiling.
            if (proof is not None and proof.consumed_at is None
                    and proof.attempts < MAX_CODE_GUESSES):
                proof.attempts += 1
                # A burned proof cannot be retried even before it expires.
                if proof.attempts >= MAX_CODE_GUESSES:
                    proof.consumed_at = now
            db.commit()
            raise APIError(401, 'auth.invalid_credentials')
        proof.consumed_at = now
        # The increment and the code consumption share one write transaction,
        # so two workers cannot both redeem the same code and every worker
        # sees the new revision on its next authenticated request.
        account.session_revision += 1
        _audit(db, account.id, 'portal.login.telegram', now)
        password_revision, session_revision = account.password_revision, account.session_revision
        db.commit()
        # The code is one use and one session: the durable session revision
        # revokes earlier sessions for this account in every worker, while the
        # password revision used by email proofs stays untouched. The standing
        # cabinet link and client tokens are separate credentials as well.
        session = secrets.token_urlsafe(32)
        state.sessions[session] = (account.id, state.tick() + accounts.TTL,
                                   password_revision, session_revision)
    response.set_cookie(accounts.COOKIE, session, max_age=accounts.TTL, httponly=True,
                        secure=True, samesite='lax', path='/')
    return accounts.public_account(account)


def _audit(db, account_id, action, now):
    db.add(Audit(actor=str(account_id), action=action, at=now))

