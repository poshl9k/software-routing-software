"""Store the bot's public username for the installation.

Run once after configuring the bot, or whenever the token changes:

    set -a; . /etc/vs-router/master.env; set +a
    export VS_MASTER_DATABASE_URL=sqlite:////var/lib/vs-router/master/vs-master.db
    /opt/vs-master/venv/bin/python -m vs_master.bot_identity

The token is never printed: only the resulting ``@name`` is reported. Without a
configured token the command exits non-zero and keeps the stored value.
"""
import os
import sys

from sqlalchemy.orm import Session

from vs_portal.security import get_secret_key
from vs_router.secrets import EncryptedSecret, decrypt_secret

from .meta import fetch_bot_username, store_username
from .models import Setting, make_engine


def main(argv=None):
    del argv
    url = os.environ.get('VS_MASTER_DATABASE_URL', '').strip()
    if not url:
        print('Set VS_MASTER_DATABASE_URL to the master service database first.',
              file=sys.stderr)
        return 2
    engine = make_engine(url)
    with Session(engine) as db:
        row = db.get(Setting, 'master_bot_token')
        if row is None or not row.value.startswith('enc:'):
            print('Bot token is not configured; nothing to resolve.', file=sys.stderr)
            return 1
        try:
            token = decrypt_secret(EncryptedSecret(ciphertext=row.value[4:]),
                                   get_secret_key())
        except Exception:
            print('Stored bot token cannot be decrypted with this key.', file=sys.stderr)
            return 1
        name = fetch_bot_username(token)
        if name is None:
            print('Telegram did not answer with a bot name; kept the stored value.',
                  file=sys.stderr)
            return 1
        store_username(db, name)
        db.commit()
    print(f'bot username: @{name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
