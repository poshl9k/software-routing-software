"""Public installation identity: the bot name the sign-in screens link to."""
import json

from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy.orm import Session

from vs_master.app import create_master_app
from vs_master.meta import fetch_bot_username
from vs_master.models import Base, Setting, make_engine

pytestmark = pytest.mark.anyio

HOSTS = {'vell-serv.xyz': 'public', 'my.vell-serv.xyz': 'portal',
         'admin.vell-serv.xyz': 'admin'}


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
async def master(monkeypatch):
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine)
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://vell-serv.xyz') as client:
        yield client, engine
    engine.dispose()


async def test_public_meta_is_empty_until_a_username_is_stored(master):
    client, _engine = master
    response = await client.get('/api/public/meta')
    assert response.status_code == 200
    assert response.json() == {'bot_username': None, 'bot_url': None}


async def test_public_meta_serves_the_stored_username_on_every_host(master):
    client, engine = master
    with Session(engine) as db:
        db.add(Setting(key='master_bot_username', value='vell_serv_bot'))
        db.commit()
    for host in HOSTS:
        response = await client.get('/api/public/meta', headers={'host': host})
        assert response.status_code == 200, host
        assert response.json() == {'bot_username': 'vell_serv_bot',
                                   'bot_url': 'https://t.me/vell_serv_bot'}


def test_fetch_bot_username_validates_telegram_names(monkeypatch):
    class Response:
        def __init__(self, payload):
            self._payload = payload

        def read(self, _limit):
            return json.dumps(self._payload).encode()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def answer(payload):
        monkeypatch.setattr('vs_master.meta.urlopen',
                            lambda request, timeout: Response(payload))

    answer({'ok': True, 'result': {'username': 'vell_serv_bot'}})
    assert fetch_bot_username('123:abc') == 'vell_serv_bot'
    answer({'ok': True, 'result': {'username': 'bad name!'}})
    assert fetch_bot_username('123:abc') is None
    answer({'ok': False})
    assert fetch_bot_username('123:abc') is None
    monkeypatch.setattr('vs_master.meta.urlopen',
                        lambda request, timeout: (_ for _ in ()).throw(OSError('offline')))
    assert fetch_bot_username('123:abc') is None
