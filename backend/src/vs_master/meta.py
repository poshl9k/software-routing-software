"""Public identity of the installation: which Telegram bot to talk to.

The cabinet login screen tells visitors to get an eight-digit code in the bot,
but it cannot guess the bot's public name. The admin panel knows the token; the
username is resolved from Telegram once and cached in settings, so a public
request never calls out to the network and never sees the token.
"""
from json import loads
from urllib.request import Request as UrlRequest, urlopen

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .accounts import get_db
from .models import Setting

router = APIRouter()
TIMEOUT = 8


def fetch_bot_username(token: str) -> str | None:
    """Ask Telegram which bot this token belongs to; ``None`` on any failure."""
    if not token or len(token) > 256:
        return None
    request = UrlRequest(f'https://api.telegram.org/bot{token}/getMe',
                         headers={'Accept': 'application/json'})
    try:
        with urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310 - fixed https origin
            payload = loads(response.read(4096))
    except Exception:
        return None
    name = payload.get('result', {}).get('username') if payload.get('ok') else None
    if not isinstance(name, str) or not name or len(name) > 64:
        return None
    if not all(char.isalnum() or char == '_' for char in name):
        return None
    return name


def store_username(db: Session, name: str | None) -> None:
    row = db.get(Setting, 'master_bot_username')
    if name is None:
        if row is not None:
            db.delete(row)
        return
    if row is None:
        db.add(Setting(key='master_bot_username', value=name))
    else:
        row.value = name


@router.get('/api/public/meta')
def public_meta(db: Session = Depends(get_db)):
    """Bot name and link for the sign-in screens; empty when unknown."""
    row = db.get(Setting, 'master_bot_username')
    if row is None or not row.value:
        return {'bot_username': None, 'bot_url': None}
    return {'bot_username': row.value, 'bot_url': f'https://t.me/{row.value}'}
