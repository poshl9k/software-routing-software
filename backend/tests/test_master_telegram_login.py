"""S1b: one-use, bot-issued human code for portal login (backend only).

The Telegram side is a real ``Bot.poll`` with a synthetic Bot API transport; the
portal side uses the actually mounted HTTP routes against a disposable SQLite
database. No live Telegram, SMTP, deployment or phone number is involved.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from importlib import import_module
import json
import re

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_master import telegram_login
from vs_master.accounts import issue_magic_token, portal_link_token
from vs_master.app import create_master_app
from vs_master.models import Account, Audit, Base, EmailProof, TelegramLoginCode, make_engine
from vs_router.api.errors import APIError

NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
ENDPOINT = '/api/portal/login/telegram'
COOKIE = 'vs_master_portal_session'
CHAT = 12345
OTHER_CHAT = 67890


@pytest.fixture
def rig(monkeypatch):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    clock = [NOW]
    app = create_master_app(engine=engine, clock=lambda: clock[0])
    yield engine, clock, app
    engine.dispose()


@pytest.fixture
def anyio_backend():
    return 'asyncio'


def client(app, host='https://my.example', **kwargs):
    return TestClient(app, base_url=host, **kwargs)


def add_account(engine, chat=CHAT, display='Ира', linked=True, status='active', revision=0):
    with Session(engine) as db:
        account = Account(display_name=display, telegram_chat_id=str(chat), password_hash='unusable',
                          telegram_linked_at=NOW if linked else None,
                          telegram_linked_chat_id=str(chat) if linked else None,
                          status=status, password_revision=revision)
        db.add(account)
        db.commit()
        return account.id


def code_rows(engine):
    with engine.connect() as connection:
        return list(connection.execute(text(
            'SELECT code_hash, account_id, linked_chat_id, expires_at, attempts, consumed_at '
            'FROM master_telegram_login_codes')))


def stored_digest(engine, code):
    return telegram_login.code_digest(code)


def test_code_is_hashed_bounded_and_single_use(rig):
    engine, clock, app = rig
    account_id = add_account(engine)
    code = telegram_login.issue_code(engine, CHAT, NOW)
    assert re.fullmatch(r'\d{8}', code)

    rows = code_rows(engine)
    assert len(rows) == 1
    digest, owner, linked_chat, expires, attempts, consumed = rows[0]
    assert digest == stored_digest(engine, code)
    assert code not in digest
    assert digest != sha256(code.encode()).hexdigest(), 'low-entropy codes need a keyed digest'
    assert (owner, linked_chat, attempts, consumed) == (account_id, str(CHAT), 0, None)
    with Session(engine) as db:
        proof = db.get(TelegramLoginCode, digest)
        assert proof.expires_at == NOW + telegram_login.CODE_TTL

    response = client(app).post(ENDPOINT, json={'code': code})
    assert response.status_code == 200, response.text
    assert response.json() == {'id': account_id, 'display_name': 'Ира'}
    assert all(flag in response.headers['set-cookie'] for flag in
               ('Secure', 'HttpOnly', 'SameSite=lax'))
    assert 'phone' not in response.text.lower() and 'телефон' not in response.text.lower()
    logged = client(app)
    assert logged.post(ENDPOINT, json={'code': code}).status_code == 401
    assert 'set-cookie' not in logged.post(ENDPOINT, json={'code': code}).headers

    with Session(engine) as db:
        codes = [audit.action for audit in db.scalars(select(Audit))]
        assert 'portal.login.telegram' in codes
        assert code not in ' '.join(codes)


def test_login_requires_verified_private_link_and_current_link_snapshot(rig):
    engine, clock, app = rig
    add_account(engine, chat=CHAT, linked=False)
    with pytest.raises(APIError) as unverified:
        telegram_login.issue_code(engine, CHAT, NOW)
    assert unverified.value.code == 'auth.forbidden'
    assert code_rows(engine) == []

    with Session(engine) as db:
        db.get(Account, 1).status = 'disabled'
        db.commit()
    with pytest.raises(APIError) as disabled:
        telegram_login.issue_code(engine, CHAT, NOW)
    assert disabled.value.code == 'auth.forbidden'

    with Session(engine) as db:
        account = db.get(Account, 1)
        account.status = 'active'
        account.telegram_linked_at = NOW
        account.telegram_linked_chat_id = str(CHAT)
        db.commit()
    code = telegram_login.issue_code(engine, CHAT, NOW)
    # A relink after issuance must not let an old code follow the identity.
    with Session(engine) as db:
        db.get(Account, 1).telegram_linked_chat_id = str(OTHER_CHAT)
        db.commit()
    denied = client(app).post(ENDPOINT, json={'code': code})
    assert denied.status_code == 401
    assert 'set-cookie' not in denied.headers


def test_expiry_guesses_and_peer_rate_limit_are_bounded(rig):
    engine, clock, app = rig
    add_account(engine)
    code = telegram_login.issue_code(engine, CHAT, NOW)
    late = client(app, client=('198.51.100.6', 50000))
    clock[0] = NOW + telegram_login.CODE_TTL + timedelta(seconds=1)
    assert late.post(ENDPOINT, json={'code': code}).status_code == 401
    assert 'set-cookie' not in late.post(ENDPOINT, json={'code': code}).headers

    # Wrong codes have no matching hash: the durable per-peer bucket is the
    # bound on guessing, and it also blocks a later correct guess from that peer.
    clock[0] = NOW
    code = telegram_login.issue_code(engine, CHAT, NOW)
    attempts = client(app)
    for _ in range(telegram_login.MAX_IP_ATTEMPTS):
        assert attempts.post(ENDPOINT, json={'code': '00000000'}).status_code == 401
    limited = attempts.post(ENDPOINT, json={'code': code})
    assert limited.status_code == 429
    assert 'set-cookie' not in limited.headers
    assert attempts.get('/api/portal/me').status_code == 401
    # A different peer is a different bucket, not permanently denied.
    elsewhere = client(app, client=('198.51.100.7', 50000))
    code = telegram_login.issue_code(engine, CHAT, NOW)
    assert elsewhere.post(ENDPOINT, json={'code': code}).status_code == 200

    # A matched but unusable proof (here: expired) has its own retry ceiling.
    stale = telegram_login.issue_code(engine, CHAT, NOW)
    fresh_peer = client(app, client=('198.51.100.8', 50000))
    clock[0] = NOW + telegram_login.CODE_TTL + timedelta(seconds=1)
    for _ in range(telegram_login.MAX_CODE_GUESSES):
        assert fresh_peer.post(ENDPOINT, json={'code': stale}).status_code == 401
    with Session(engine) as db:
        proof = db.get(TelegramLoginCode, telegram_login.code_digest(stale))
        assert proof is not None and proof.attempts == telegram_login.MAX_CODE_GUESSES
        assert proof.consumed_at is not None, 'resubmitting a dead proof burns it'
    assert fresh_peer.post(ENDPOINT, json={'code': stale}).status_code == 401


def test_login_revokes_sessions_but_not_stable_link_or_magic(rig):
    engine, clock, app = rig
    first = add_account(engine, CHAT)
    add_account(engine, OTHER_CHAT, display='Борис')
    other_client = client(app)
    other_code = telegram_login.issue_code(engine, OTHER_CHAT, NOW)
    assert other_client.post(ENDPOINT, json={'code': other_code}).status_code == 200

    own_client = client(app)
    own_code = telegram_login.issue_code(engine, CHAT, NOW)
    assert own_client.post(ENDPOINT, json={'code': own_code}).status_code == 200
    assert own_client.get('/api/portal/me').json()['account']['id'] == first

    # A second code login for the SAME account revokes its earlier session,
    # while a different account's session is left alone.
    new_client = client(app)
    newer_code = telegram_login.issue_code(engine, CHAT, NOW)
    assert new_client.post(ENDPOINT, json={'code': newer_code}).status_code == 200
    assert own_client.get('/api/portal/me').status_code == 401
    assert new_client.get('/api/portal/me').json()['account']['id'] == first
    assert other_client.get('/api/portal/me').json()['account']['display_name'] == 'Борис'

    with Session(engine) as db:
        db.get(Account, first).password_revision += 1
        db.commit()
    assert new_client.get('/api/portal/me').status_code == 401
    assert other_client.get('/api/portal/me').status_code == 200

    # Credentials unrelated to the password revision keep working.
    link = portal_link_token(engine, first, NOW)
    assert client(app).post('/api/portal/login/link', json={'token': link}).status_code == 200
    magic = issue_magic_token(engine, first, NOW)
    assert client(app).post('/api/portal/login/magic', json={'token': magic}).status_code == 200


def test_issuance_rotates_bounds_collisions_and_refuses_exhaustion(rig, monkeypatch):
    engine, clock, app = rig
    first = add_account(engine, CHAT)
    second = add_account(engine, OTHER_CHAT, display='Борис')
    values = iter(['11111111', '22222222'])
    monkeypatch.setattr(telegram_login, 'new_digits', lambda: next(values))
    with Session(engine) as db:
        db.add(telegram_login.TelegramLoginCode(
            code_hash=telegram_login.code_digest('11111111'), account_id=second,
            linked_chat_id=str(OTHER_CHAT), linked_at=NOW,
            created_at=NOW, expires_at=NOW + telegram_login.CODE_TTL))
        db.commit()
    code = telegram_login.issue_code(engine, CHAT, NOW)
    assert code == '22222222'
    assert {row[0] for row in code_rows(engine)} == {
        telegram_login.code_digest(code), telegram_login.code_digest('11111111')}

    monkeypatch.setattr(telegram_login, 'new_digits', lambda: '11111111')
    with pytest.raises(APIError) as exhausted:
        telegram_login.issue_code(engine, CHAT, NOW)
    assert exhausted.value.code == 'auth.temporarily_unavailable'
    assert len(code_rows(engine)) == 2

    monkeypatch.setattr(telegram_login, 'new_digits', lambda: '33333333')
    rotated = telegram_login.issue_code(engine, CHAT, NOW)
    assert rotated != code
    assert len(code_rows(engine)) == 2, 'older codes are invalidated on rotation'
    assert client(app).post(ENDPOINT, json={'code': code}).status_code == 401
    assert client(app).post(ENDPOINT, json={'code': rotated}).status_code == 200
    assert first == 1


def test_bot_sends_code_privately_without_url_or_phone(rig):
    engine, clock, app = rig
    add_account(engine)
    Bot = import_module('vs_master.telegram_bot').Bot
    updates = [
        {'update_id': 1, 'message': {
            'message_id': 10, 'chat': {'id': CHAT, 'type': 'private'},
            'from': {'id': CHAT, 'first_name': 'Ира'}, 'text': '/login-code'}},
        {'update_id': 2, 'message': {
            'message_id': 11, 'chat': {'id': -100, 'type': 'supergroup'},
            'from': {'id': CHAT, 'first_name': 'Ира'}, 'text': '/login-code'}},
        {'update_id': 3, 'message': {
            'message_id': 12, 'chat': {'id': CHAT, 'type': 'private'},
            'from': {'id': 999, 'first_name': 'Чужой'}, 'text': '/login-code'}},
        {'update_id': 4, 'message': {
            'message_id': 13, 'chat': {'id': 777, 'type': 'private'},
            'from': {'id': 777, 'first_name': 'Нет'}, 'text': '/login-code'}},
    ]
    calls = []

    def api(request):
        method = request.url.path.rsplit('/', 1)[-1]
        payload = json.loads(request.content)
        calls.append((method, payload))
        return httpx.Response(200, json={'ok': True,
            'result': updates if method == 'getUpdates' else True})

    import asyncio
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as http:
            bot = Bot(engine, http, public_url='https://my.example', clock=lambda: NOW)
            await bot.poll('test-token')
            return bot

    bot = asyncio.run(run())
    assert bot.offset == 5
    messages = [payload for method, payload in calls if method == 'sendMessage']
    assert len(messages) == 2, messages
    assert all(message['chat_id'] in (CHAT, 777) for message in messages)
    private = messages[0]
    assert private['chat_id'] == CHAT
    match = re.search(r'\b(\d{8})\b', private['text'])
    assert match, private['text']
    code = match.group(1)
    assert 'http' not in private['text'] and '+' not in private['text']
    assert 'phone' not in private['text'].lower() and 'телефон' not in private['text'].lower()
    assert code_rows(engine)[0][0] == telegram_login.code_digest(code)
    assert client(app).post(ENDPOINT, json={'code': code}).status_code == 200
    assert re.search(r'\d{8}', messages[1]['text']) is None, 'unverified chat gets no code'


def test_login_is_reachable_on_public_and_portal_hosts_only(rig):
    engine, clock, app = rig
    roles = {'vell-serv.xyz': 'public', 'my.vell-serv.xyz': 'portal',
             'admin.vell-serv.xyz': 'admin'}
    gated = create_master_app(engine=engine, clock=lambda: clock[0], host_roles=roles)
    add_account(engine)
    first = telegram_login.issue_code(engine, CHAT, NOW)
    public = client(gated, 'https://vell-serv.xyz')
    allowed = public.post(ENDPOINT, json={'code': first},
                          headers={'origin': 'https://vell-serv.xyz'})
    assert allowed.status_code == 200, allowed.text
    assert allowed.headers['cache-control'] == 'no-store'

    second = telegram_login.issue_code(engine, CHAT, NOW)
    admin = client(gated, 'https://admin.vell-serv.xyz')
    denied = admin.post(ENDPOINT, json={'code': second},
                        headers={'origin': 'https://admin.vell-serv.xyz'})
    assert denied.status_code == 404
    assert denied.json()['error']['code'] == 'host.route_not_allowed'


def test_endpoint_accepts_only_a_code_not_a_phone_or_account_hint(rig):
    engine, clock, app = rig
    add_account(engine)
    code = telegram_login.issue_code(engine, CHAT, NOW)
    visitor = client(app)
    assert visitor.post(ENDPOINT, json={'code': '+79991234567'}).status_code == 422
    assert visitor.post(ENDPOINT, json={'code': code, 'account_id': 1}).status_code == 422
    assert visitor.post(ENDPOINT, json={'phone': '+79991234567'}).status_code == 422
    assert visitor.post(ENDPOINT, json={'code': code}).status_code == 200


def test_concurrent_redemption_grants_exactly_one_session(rig):
    from concurrent.futures import ThreadPoolExecutor

    engine, clock, app = rig
    add_account(engine)
    code = telegram_login.issue_code(engine, CHAT, NOW)

    def redeem(_):
        visitor = client(app)
        outcome = visitor.post(ENDPOINT, json={'code': code})
        return outcome.status_code, visitor

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(redeem, range(2)))
    assert sorted(status for status, _ in results) == [200, 401]
    winners = [visitor for status, visitor in results if status == 200]
    assert len(winners) == 1
    assert winners[0].get('/api/portal/me').status_code == 200
    with Session(engine) as db:
        proof = db.get(TelegramLoginCode, telegram_login.code_digest(code))
        assert proof is not None and proof.consumed_at is not None


def test_start_menu_advertises_the_code_command_without_a_phone(rig):
    engine, clock, app = rig
    add_account(engine)
    Bot = import_module('vs_master.telegram_bot').Bot
    bot = Bot(engine, None, public_url='https://my.example', clock=lambda: NOW)
    message = {'chat': {'id': CHAT, 'type': 'private'},
               'from': {'id': CHAT, 'first_name': 'Ира'}, 'text': '/start'}
    text, markup = bot.reply(CHAT, 'start', message)
    assert '/login-code' in text
    assert 'phone' not in text.lower() and 'телефон' not in text.lower()
    assert 'Личный кабинет' in str(markup), 'old persistent keyboard is preserved'


def test_existing_stable_link_and_magic_paths_are_unchanged(rig):
    engine, clock, app = rig
    add_account(engine)
    Bot = import_module('vs_master.telegram_bot').Bot
    bot = Bot(engine, None, public_url='https://my.example', clock=lambda: NOW)
    text, markup = bot.reply(CHAT, 'login')
    url = markup['inline_keyboard'][0][0]['url']
    assert url.startswith('https://my.example/portal/login#link=')
    assert '#token=' not in url and '/login-code' not in url
    assert 'Постоянная ссылка' in text


def test_code_login_revokes_another_worker_session_without_rotating_password(rig):
    engine, clock, app = rig
    account_id = add_account(engine)
    other_id = add_account(engine, OTHER_CHAT, display='Борис')

    # Two independently constructed apps model two master workers: a session
    # created in one lives only in that worker's in-memory table.
    stale_worker = create_master_app(engine=engine, clock=lambda: clock[0])
    stale = client(stale_worker)
    stale_link = portal_link_token(engine, account_id, NOW)
    assert stale.post('/api/portal/login/link', json={'token': stale_link}).status_code == 200
    assert stale.get('/api/portal/me').status_code == 200
    untouched = client(stale_worker)
    other_link = portal_link_token(engine, other_id, NOW)
    assert untouched.post('/api/portal/login/link', json={'token': other_link}).status_code == 200

    code = telegram_login.issue_code(engine, CHAT, NOW)
    fresh = client(app)
    redeemed = fresh.post(ENDPOINT, json={'code': code})
    assert redeemed.status_code == 200, redeemed.text
    assert fresh.get('/api/portal/me').json()['account']['id'] == account_id
    assert stale.get('/api/portal/me').status_code == 401, (
        'a code login must revoke sessions held by another app worker')
    assert untouched.get('/api/portal/me').json()['account']['id'] == other_id
    with Session(engine) as db:
        account = db.get(Account, account_id)
        assert account.password_revision == 0, 'email proofs stay bound to this revision'
        assert account.session_revision == 1


def test_repeated_code_logins_across_workers_keep_only_latest_and_email_proofs(rig):
    engine, clock, app = rig
    account_id = add_account(engine)
    verify_token = 'verification-proof-token'
    with Session(engine) as db:
        db.add(EmailProof(token_hash=sha256(verify_token.encode()).hexdigest(),
                          account_id=account_id, kind='verify', email='ira@example.org',
                          password_revision=0, expires_at=NOW + timedelta(minutes=30)))
        db.commit()

    first_worker = create_master_app(engine=engine, clock=lambda: clock[0])
    first = client(first_worker)
    issued = telegram_login.issue_code(engine, CHAT, NOW)
    assert first.post(ENDPOINT, json={'code': issued}).status_code == 200
    second_worker = create_master_app(engine=engine, clock=lambda: clock[0])
    second = client(second_worker)
    issued = telegram_login.issue_code(engine, CHAT, NOW)
    assert second.post(ENDPOINT, json={'code': issued}).status_code == 200

    assert first.get('/api/portal/me').status_code == 401
    assert second.get('/api/portal/me').status_code == 200
    with Session(engine) as db:
        account = db.get(Account, account_id)
        assert account.password_revision == 0, 'a code login is not a password change'
        assert account.session_revision == 2
    confirmed = client(app).post('/api/portal/email/confirm', json={'token': verify_token})
    assert confirmed.status_code == 204, confirmed.text
    stable = portal_link_token(engine, account_id, NOW)
    assert client(app).post('/api/portal/login/link', json={'token': stable}).status_code == 200
    magic = issue_magic_token(engine, account_id, NOW)
    assert client(app).post('/api/portal/login/magic', json={'token': magic}).status_code == 200


def test_mail_housekeeping_purges_dead_codes_but_keeps_live(rig, monkeypatch):
    engine, clock, app = rig
    add_account(engine)
    add_account(engine, OTHER_CHAT, display='Борис')
    consumed = telegram_login.issue_code(engine, CHAT, NOW)
    assert client(app).post(ENDPOINT, json={'code': consumed}).status_code == 200
    live = telegram_login.issue_code(engine, OTHER_CHAT, NOW)
    with Session(engine) as db:
        db.add(TelegramLoginCode(code_hash='f' * 64, account_id=1, linked_chat_id=str(CHAT),
                                 linked_at=NOW, created_at=NOW - timedelta(hours=1),
                                 expires_at=NOW - timedelta(seconds=1)))
        db.commit()
    for key in ('VS_MASTER_SMTP_HOST', 'VS_MASTER_SMTP_FROM', 'VS_MASTER_SMTP_SECURITY'):
        monkeypatch.delenv(key, raising=False)
    from vs_master import mail
    mail.process_email_outbox(engine, now=NOW)
    digests = {row[0] for row in code_rows(engine)}
    assert telegram_login.code_digest(live) in digests
    assert telegram_login.code_digest(consumed) not in digests
    assert 'f' * 64 not in digests
