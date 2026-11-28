"""S1a: self-registration by verified email, without demo or paid access.

Real SQLite transactions and the actual mounted HTTP routes; the SMTP transport
is replaced only at the delivery boundary, never the proof/outbox logic.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import logging
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_master.app import create_master_app
from vs_master.models import (Account, Audit, EmailProof, EmailOutbox, EmailRateLimit,
                              Base, Subscription, make_engine)

NOW = datetime(2026, 11, 24, 10, tzinfo=timezone.utc)
PASSWORD = 'a-very-long-registration-password'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
async def rig(tmp_path, monkeypatch):
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    monkeypatch.setenv('VS_MASTER_PUBLIC_URL', 'https://my.example')
    monkeypatch.setenv('VS_MASTER_SMTP_HOST', 'smtp.example')
    monkeypatch.setenv('VS_MASTER_SMTP_FROM', 'noreply@example.org')
    monkeypatch.setenv('VS_MASTER_SMTP_SECURITY', 'starttls')
    engine = make_engine(f"sqlite:///{tmp_path / 'register.db'}")
    Base.metadata.create_all(engine)
    clock = [NOW]
    app = create_master_app(engine=engine, clock=lambda: clock[0])
    async with AsyncClient(transport=ASGITransport(app=app), base_url='https://master.test') as client:
        yield client, engine, clock, app
    engine.dispose()


def deliver(engine, now, monkeypatch):
    from vs_master import mail
    messages = []
    monkeypatch.setattr(mail, 'send_mail', lambda config, recipient, body: messages.append((recipient, body)))
    mail.process_email_outbox(engine, now=now)
    assert len(messages) == 1
    return messages[0][1].split('#token=')[1].split()[0], messages[0]


def pending_rows(engine):
    with Session(engine) as db:
        return list(db.execute(text('SELECT email, display_name, consumed_at FROM master_registration_pending')))


@pytest.mark.anyio
async def test_registration_confirms_into_verified_account_and_email_login(rig, monkeypatch):
    client, engine, clock, _ = rig
    response = await client.post('/api/portal/email/register', json={
        'email': ' New.User@Example.org ', 'display_name': 'New User', 'password': PASSWORD})
    assert response.status_code == 202, response.text
    assert response.json() == {'status': 'queued'}
    assert response.headers['cache-control'] == 'no-store'
    # A pending row is NOT an account: no verified email and no entitlement yet.
    with Session(engine) as db:
        assert not list(db.scalars(select(Account)))
        assert not list(db.execute(text('SELECT id FROM master_subscriptions')))
    assert pending_rows(engine) == [('new.user@example.org', 'New User', None)]

    token, message = deliver(engine, clock[0], monkeypatch)
    assert message[0] == 'new.user@example.org'
    assert 'https://my.example/portal/register/confirm#token=' in message[1]
    assert 'master.test' not in message[1]
    assert PASSWORD not in message[1]
    with engine.connect() as conn:
        assert conn.scalar(text('SELECT token_hash FROM master_email_proofs')) == sha256(token.encode()).hexdigest()
        assert conn.scalar(text('SELECT count(*) FROM master_email_proofs WHERE kind = "register"')) == 1

    confirmed = await client.post('/api/portal/email/register/confirm', json={'token': token})
    assert confirmed.status_code == 204, confirmed.text
    assert confirmed.headers['cache-control'] == 'no-store'
    with Session(engine) as db:
        account = db.scalar(select(Account))
        assert account is not None
        assert account.email == 'new.user@example.org'
        assert account.display_name == 'New User'
        assert db.get_bind().dialect.name == 'sqlite'
    # Login by email and by display name both work after confirmation.
    by_email = await client.post('/api/portal/login', json={
        'username': 'NEW.USER@EXAMPLE.ORG', 'password': PASSWORD})
    assert by_email.status_code == 200, by_email.text
    assert (await client.get('/api/portal/me')).json()['account']['email'] == 'new.user@example.org'
    assert (await client.post('/api/portal/logout')).status_code == 204
    by_name = await client.post('/api/portal/login', json={
        'username': 'New User', 'password': PASSWORD})
    assert by_name.status_code == 200
    # Self-registration never issues a Demo or any other subscription. S5 must
    # additionally gate paid orders on a non-null (confirmed) Account.email.
    with Session(engine) as db:
        assert not list(db.scalars(select(Subscription)))
    # One-use proof: replay fails with the same generic error.
    assert (await client.post('/api/portal/email/register/confirm', json={'token': token})).status_code == 400
    with Session(engine) as db:
        audits = str([(a.actor, a.action, a.detail) for a in db.scalars(select(Audit))])
    assert token not in audits and PASSWORD not in audits


@pytest.mark.anyio
async def test_pending_cannot_login_and_rotation_expiry_replay_are_bounded(rig, monkeypatch):
    client, engine, clock, _ = rig
    body = {'email': 'user@example.org', 'display_name': 'User', 'password': PASSWORD}
    assert (await client.post('/api/portal/email/register', json=body)).status_code == 202
    # No account exists, so neither email nor display name can authenticate.
    assert (await client.post('/api/portal/login', json={
        'username': 'user@example.org', 'password': PASSWORD})).status_code == 401
    assert (await client.post('/api/portal/login', json={
        'username': 'User', 'password': PASSWORD})).status_code == 401
    assert (await client.get('/api/portal/me')).status_code == 401

    first, _ = deliver(engine, clock[0], monkeypatch)
    # A new request rotates the old proof, keeps one pending row and stays bounded.
    assert (await client.post('/api/portal/email/register', json=body)).status_code == 202
    assert len(pending_rows(engine)) == 1
    assert (await client.post('/api/portal/email/register/confirm', json={'token': first})).status_code == 400
    second, _ = deliver(engine, clock[0], monkeypatch)
    assert (await client.post('/api/portal/email/register/confirm', json={'token': second})).status_code == 204

    clock[0] = NOW + timedelta(hours=2)
    reused = {'email': 'fresh@example.org', 'display_name': 'Fresh', 'password': PASSWORD}
    for _ in range(3):
        assert (await client.post('/api/portal/email/register', json=reused)).status_code == 202
    assert (await client.post('/api/portal/email/register', json=reused)).status_code == 429
    with Session(engine) as db:
        limited = sha256(b'register:email:fresh@example.org').hexdigest()
        row = db.get(EmailRateLimit, limited)
        assert row is not None and row.count == 4


@pytest.mark.anyio
async def test_registration_is_generic_for_known_email_and_fails_closed(rig, monkeypatch):
    client, engine, clock, app = rig
    with Session(engine) as db:
        db.add(Account(display_name='Existing', telegram_chat_id='101', email='taken@example.org',
                       password_hash=app.state.portal_auth.hasher.hash(PASSWORD)))
        db.commit()
    taken = await client.post('/api/portal/email/register', json={
        'email': 'taken@example.org', 'display_name': 'Other', 'password': PASSWORD})
    fresh = await client.post('/api/portal/email/register', json={
        'email': 'free@example.org', 'display_name': 'Other', 'password': PASSWORD})
    assert taken.status_code == fresh.status_code == 202
    assert taken.json() == fresh.json() == {'status': 'queued'}
    # No proof/outbox row is created for an address that is already verified.
    with Session(engine) as db:
        assert sorted(row.email for row in db.scalars(select(EmailProof))) == ['free@example.org']
    from vs_master import mail
    messages = []
    monkeypatch.setattr(mail, 'send_mail', lambda config, recipient, body: messages.append((recipient, body)))
    mail.process_email_outbox(engine, now=clock[0])
    assert [recipient for recipient, _ in messages] == ['free@example.org']

    monkeypatch.delenv('VS_MASTER_SMTP_HOST')
    for email in ('taken@example.org', 'none@example.org'):
        response = await client.post('/api/portal/email/register', json={
            'email': email, 'display_name': 'Other', 'password': PASSWORD})
        assert response.status_code == 503
        assert response.json()['error']['code'] == 'portal.email_unavailable'
    assert (await client.post('/api/portal/email/register/confirm', json={'token': 'x' * 40})).status_code == 400


@pytest.mark.anyio
async def test_registration_never_logs_tokens_or_passwords(rig, monkeypatch, caplog):
    client, engine, clock, _ = rig
    caplog.set_level(logging.DEBUG)
    assert (await client.post('/api/portal/email/register', json={
        'email': 'quiet@example.org', 'display_name': 'Quiet', 'password': PASSWORD})).status_code == 202
    token, _ = deliver(engine, clock[0], monkeypatch)
    assert (await client.post('/api/portal/email/register/confirm', json={'token': token})).status_code == 204
    assert token not in caplog.text
    assert PASSWORD not in caplog.text


@pytest.mark.anyio
async def test_expired_pending_is_cleaned_and_late_mail_suppressed(rig, monkeypatch):
    client, engine, clock, _ = rig
    assert (await client.post('/api/portal/email/register', json={
        'email': 'late@example.org', 'display_name': 'Late', 'password': PASSWORD})).status_code == 202
    token, _ = deliver(engine, clock[0], monkeypatch)
    # Requeue by advancing the lease so the worker inspects the proof again.
    with Session(engine) as db:
        db.execute(text("UPDATE master_email_outbox SET status = 'pending', claim_token = NULL, next_attempt_at = :now"),
                   {'now': clock[0]})
        db.commit()
    clock[0] = NOW + timedelta(minutes=31)
    from vs_master import mail
    messages = []
    monkeypatch.setattr(mail, 'send_mail', lambda config, recipient, body: messages.append((recipient, body)))
    mail.process_email_outbox(engine, now=clock[0])
    assert messages == []
    assert (await client.post('/api/portal/email/register/confirm', json={'token': token})).status_code == 400
    with Session(engine) as db:
        assert not list(db.scalars(select(EmailProof)))
        assert not pending_rows(engine)
        assert all(row.status == 'suppressed' for row in db.scalars(select(EmailOutbox)))


def test_migration_preserves_prior_proofs_and_cascades(tmp_path, monkeypatch):
    from alembic import command
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.autogenerate import compare_metadata
    from alembic.script import ScriptDirectory
    from sqlalchemy import inspect
    from vs_router.secrets import encrypt_secret
    from vs_portal.security import get_secret_key

    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    url = f"sqlite:///{tmp_path / 'upgrade.db'}"
    monkeypatch.setenv('VS_MASTER_DATABASE_URL', url)
    config = Config(str(Path(__file__).parents[1] / 'alembic-master/alembic.ini'))
    command.upgrade(config, '0020_master')
    engine = make_engine(url)
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO master_accounts (id, display_name, telegram_chat_id, password_hash, status, created_at) VALUES (1, 'Legacy', '123', 'old-hash', 'active', '2026-11-22')"))
        connection.execute(text("INSERT INTO master_email_proofs (token_hash, account_id, kind, email, password_revision, expires_at) VALUES ('" + 'a' * 64 + "', 1, 'verify', 'legacy@example.org', 0, '2026-12-01')"))
        connection.execute(text("INSERT INTO master_email_outbox (token_hash, body_secret, status, attempts, next_attempt_at) VALUES (:h, :secret, 'pending', 0, '2026-11-24')"),
                           {'h': 'a' * 64, 'secret': encrypt_secret('body', get_secret_key()).model_dump_json()})
    command.upgrade(config, 'head')
    assert 'master_registration_pending' in inspect(engine).get_table_names()
    with engine.connect() as connection:
        assert connection.scalar(text('SELECT version_num FROM alembic_version')) == ScriptDirectory.from_config(config).get_current_head()
        assert connection.execute(text('SELECT token_hash, account_id, pending_id, kind FROM master_email_proofs')).one() == ('a' * 64, 1, None, 'verify')
        changes = compare_metadata(MigrationContext.configure(connection), Base.metadata)
        assert not [c for c in changes if any('master_email' in str(x) or 'registration_pending' in str(x) for x in c)]
    # A registration proof is one-use, expires, and cascades with its pending row.
    with Session(engine) as db:
        db.add(Account(display_name='Placeholder', telegram_chat_id='124', password_hash='x'))
        db.flush()
        db.execute(text("INSERT INTO master_registration_pending (id, email, display_name, password_hash, created_at, expires_at) VALUES (1, 'p@example.org', 'P', 'hash', '2026-11-24', '2026-11-25')"))
        db.add(EmailProof(token_hash='b' * 64, pending_id=1, kind='register', email='p@example.org',
                          password_revision=0, expires_at=NOW + timedelta(minutes=30)))
        db.flush()
        db.add(EmailOutbox(token_hash='b' * 64, body_secret=encrypt_secret('body', get_secret_key()),
                           next_attempt_at=NOW))
        db.commit()
        db.execute(text('DELETE FROM master_registration_pending WHERE id = 1'))
        db.commit()
        assert not list(db.scalars(select(EmailProof).where(EmailProof.token_hash == 'b' * 64)))
        assert not list(db.scalars(select(EmailOutbox).where(EmailOutbox.token_hash == 'b' * 64)))
        assert db.execute(text('PRAGMA foreign_key_check')).all() == []
    engine.dispose()
    command.downgrade(config, '0020_master')
    command.upgrade(config, 'head')


@pytest.mark.anyio
async def test_expired_pending_is_cleaned_even_when_smtp_is_down(rig, monkeypatch):
    """Housekeeping must not wait for a working SMTP configuration.

    Expired pending rows hold password hashes; an unconfigured/broken mail host
    must not turn them into an unbounded storage pile.
    """
    client, engine, clock, _ = rig
    assert (await client.post('/api/portal/email/register', json={
        'email': 'offline@example.org', 'display_name': 'Offline', 'password': PASSWORD})).status_code == 202
    with Session(engine) as db:
        assert len(list(db.scalars(select(EmailProof)))) == 1
    monkeypatch.delenv('VS_MASTER_SMTP_HOST')
    clock[0] = NOW + timedelta(minutes=31)
    from vs_master import mail
    # A failed configuration precheck must not skip the expiry sweep.
    mail.process_email_outbox(engine, now=clock[0])
    assert pending_rows(engine) == []
    with Session(engine) as db:
        assert not list(db.scalars(select(EmailProof)))
        assert not list(db.scalars(select(EmailOutbox)))


@pytest.mark.anyio
async def test_registered_display_name_cannot_lock_out_legacy_name_login(rig, monkeypatch):
    """A public signup must not turn an existing name-login account into a 409."""
    client, engine, clock, app = rig
    legacy_password = '***'
    with Session(engine) as db:
        legacy = Account(display_name='Victim', telegram_chat_id='111',
                         password_hash=app.state.portal_auth.hasher.hash(legacy_password),
                         status='active', created_at=NOW)
        db.add(legacy)
        db.commit()
        legacy_id = legacy.id
    body = {'email': 'attacker@example.org', 'display_name': 'Victim', 'password': PASSWORD}
    assert (await client.post('/api/portal/email/register', json=body)).status_code == 202
    token, _ = deliver(engine, clock[0], monkeypatch)
    assert (await client.post('/api/portal/email/register/confirm', json={'token': token})).status_code == 204
    with Session(engine) as db:
        assert len(list(db.scalars(select(Account).where(Account.display_name == 'Victim')))) == 2

    # The pre-existing account still logs in by its chosen display name.
    victim = await client.post('/api/portal/login', json={
        'username': 'Victim', 'password': legacy_password})
    assert victim.status_code == 200, victim.text
    assert victim.json()['id'] == legacy_id
    assert (await client.post('/api/portal/logout')).status_code == 204
    # The new account keeps its chosen name and can log in with its own password.
    attacker = await client.post('/api/portal/login', json={
        'username': 'Victim', 'password': PASSWORD})
    assert attacker.status_code == 200, attacker.text
    assert attacker.json()['id'] != legacy_id
