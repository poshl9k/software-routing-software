"""S4b2: private ``/support #<ticket> <text>`` followups, fully offline.

Updates are synthetic Telegram JSON served by httpx.MockTransport. A followup
appends to an existing bot-owned open ticket with a durable (bot, update_id)
receipt; it never creates a second ticket and never touches another bot's chat.
"""
import json
from datetime import datetime, timezone

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_master import support
from vs_master.app import create_master_app
from vs_master.models import (Base, SupportBotReceipt, SupportMessage,
                              SupportTicket, make_engine)
from vs_master.telegram_bot import Bot

pytestmark = pytest.mark.anyio

NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
TOKEN = '12345:bot-secret'
CHAT_ID = 55


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
def engine():
    db = make_engine('sqlite://')
    Base.metadata.create_all(db)
    yield db
    db.dispose()


def bot_update(update_id, text, chat_id=CHAT_ID):
    return {'update_id': update_id, 'message': {
        'chat': {'id': chat_id, 'type': 'private'},
        'from': {'id': chat_id}, 'text': text}}


def poll(engine, updates, *, token=TOKEN):
    """Run one poller pass over synthetic updates; return sent texts."""
    rounds = [list(updates)]
    calls = []

    def handler(request):
        method = request.url.path.rsplit('/', 1)[-1]
        calls.append((method, json.loads(request.content)))
        if method == 'getUpdates':
            result = rounds.pop(0) if rounds else []
            return httpx.Response(200, json={'ok': True, 'result': result})
        return httpx.Response(200, json={'ok': True, 'result': {
            'message_id': 1, 'chat': {'id': CHAT_ID, 'type': 'private'}}})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            bot = Bot(engine, client, clock=lambda: NOW)
            await bot.poll(token)
            return bot, [payload['text'] for method, payload in calls
                         if method == 'sendMessage']

    return run()


def messages(engine, ticket_id):
    with Session(engine) as db:
        return [(row.author, row.body) for row in db.scalars(
            select(SupportMessage).where(SupportMessage.ticket_id == ticket_id).order_by(
                SupportMessage.id))]


def initial_ticket(engine, update_id=10, bot_id='12345', chat_id=CHAT_ID):
    ticket_id, created = support.record_bot_message(
        engine, bot_id, update_id, chat_id, 'Не работает VPN', NOW)
    assert created and ticket_id is not None
    return ticket_id


async def test_followup_appends_to_owned_ticket_once_across_restart(engine):
    ticket_id = initial_ticket(engine)
    bot, texts = await poll(engine, [bot_update(11, f'/support #{ticket_id} Дополнение')])
    assert bot.offset == 12
    assert messages(engine, ticket_id) == [
        ('user', 'Не работает VPN'), ('user', 'Дополнение')]
    with Session(engine) as db:
        followup_receipt = db.get(SupportBotReceipt, ('12345', 11))
        assert followup_receipt.ticket_id == ticket_id
        assert followup_receipt.origin is False
        assert db.get(SupportBotReceipt, ('12345', 10)).origin is True
        assert db.get(SupportTicket, ticket_id).status == 'open'
    assert any(f'#{ticket_id}' in text and '/support #' in text for text in texts), texts

    # A replay after losing the in-memory offset must not append the text again.
    bot.offset = None
    bot, _ = await poll(engine, [bot_update(11, f'/support #{ticket_id} Дополнение')])
    assert bot.offset == 12
    assert len(messages(engine, ticket_id)) == 2


async def test_followup_is_rejected_for_foreign_closed_and_other_chat(engine):
    foreign = initial_ticket(engine, update_id=20, bot_id='99999', chat_id=66)
    own = initial_ticket(engine, update_id=21)
    with Session(engine) as db:
        db.get(SupportTicket, own).status = 'closed'
        db.commit()
    other_chat = initial_ticket(engine, update_id=22, chat_id=88)

    bot, texts = await poll(engine, [
        bot_update(23, f'/support #{foreign} Чужое'),
        bot_update(24, f'/support #{own} Закрытое'),
        bot_update(25, f'/support #{other_chat} Другой чат', chat_id=CHAT_ID),
    ])
    assert bot.offset == 26
    for ticket_id in (foreign, own, other_chat):
        assert len(messages(engine, ticket_id)) == 1
    with Session(engine) as db:
        for update_id in (23, 24, 25):
            assert db.get(SupportBotReceipt, ('12345', update_id)) is None
    assert len(texts) == 3
    assert all(any(word in text.lower() for word in ('найден', 'закрыт'))
               for text in texts), texts


async def test_bare_help_plain_new_ticket_and_invalid_reference(engine):
    bot, texts = await poll(engine, [
        bot_update(30, '/support'),
        bot_update(31, '/support #abc Текст'),
        bot_update(32, '/support #99999 Текст'),
        bot_update(33, '/support #12'),
        bot_update(34, '/support Обычное обращение'),
    ])
    assert bot.offset == 35
    with Session(engine) as db:
        tickets = db.scalars(select(SupportTicket)).all()
        assert len(tickets) == 1
        ticket_id = tickets[0].id
        assert tickets[0].reply_chat_id == str(CHAT_ID)
        assert db.get(SupportBotReceipt, ('12345', 34)).ticket_id == ticket_id
    assert messages(engine, ticket_id) == [('user', 'Обычное обращение')]
    assert any('@poshl9k' in text for text in texts)  # bare /support help preserved
    assert any(f'#{ticket_id}' in text and '/support #' in text for text in texts)


async def test_followup_stays_in_admin_journal(engine):
    ticket_id = initial_ticket(engine)
    await poll(engine, [bot_update(40, f'/support #{ticket_id} Вторая часть')])
    with Session(engine) as db:
        rows = db.scalars(select(SupportMessage).where(
            SupportMessage.ticket_id == ticket_id).order_by(SupportMessage.id)).all()
        assert [(row.author, row.body) for row in rows] == [
            ('user', 'Не работает VPN'), ('user', 'Вторая часть')]
        audit = db.execute(select(SupportTicket.id)).scalar_one()
        assert audit == ticket_id


async def test_followup_is_visible_through_admin_journal_api(engine):
    """Both the original message and the followup are in the master journal."""
    ticket_id = initial_ticket(engine)
    await poll(engine, [bot_update(50, f'/support #{ticket_id} Вторая часть')])
    app = create_master_app(engine=engine, clock=lambda: NOW)
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://admin.vell-serv.xyz') as client:
        password = 'journal-admin-password'
        setup = await client.post('/api/admin/setup', json={'password': password})
        assert setup.status_code == 201, setup.text
        login = await client.post('/api/admin/login',
                                  json={'username': 'admin', 'password': password})
        assert login.status_code == 200, login.text
        token = login.cookies.get('vs_master_session')
        client.cookies.clear()
        response = await client.get(
            f'/api/master-admin/support/tickets/{ticket_id}',
            headers={'Cookie': f'vs_master_session={token}'})
    assert response.status_code == 200, response.text
    journal = response.json()
    assert journal['source'] == 'telegram'
    assert [item['body'] for item in journal['messages']] == [
        'Не работает VPN', 'Вторая часть']
