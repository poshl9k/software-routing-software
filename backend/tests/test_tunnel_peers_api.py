"""Hot peer sync is scoped and its result is reported, never implied.

Saving a draft only programs the server tunnel the operator explicitly scoped;
the response carries the outcome as transport feedback, outside the stored
configuration. A skipped/failed sync must never read as "applied".
"""
import base64

import pytest
from cryptography.fernet import Fernet

from test_api import api, sign_in  # noqa: F401  (fixtures used by name)

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


KEY = base64.b64encode(b't' * 32).decode()
PEER = base64.b64encode(b'q' * 32).decode()
OTHER_PEER = base64.b64encode(b'r' * 32).decode()
SCOPED = '?peer_sync=vpn'


def tunnel_config(peers=None):
    return {
        'interfaces': [{'name': 'tun0', 'type': 'physical', 'zone': 'lan',
                        'addressing': 'static', 'addresses': ['10.66.66.1/24']}],
        'tunnels': [{'name': 'vpn', 'interface': 'tun0', 'role': 'server', 'protocol': 'wg',
                     'private_key': {'plaintext': KEY}, 'listen_port': 51820,
                     'peers': [{'name': 'phone', 'public_key': PEER,
                                'allowed_ips': ['10.66.66.2/32']}] if peers is None else peers}],
    }


def two_tunnel_config():
    """Two running server tunnels: the scope must select exactly one of them."""
    return {
        'interfaces': [
            {'name': 'tun0', 'type': 'physical', 'zone': 'lan',
             'addressing': 'static', 'addresses': ['10.66.66.1/24']},
            {'name': 'tun1', 'type': 'physical', 'zone': 'lan',
             'addressing': 'static', 'addresses': ['10.66.67.1/24']},
        ],
        'tunnels': [
            {'name': 'vpn', 'interface': 'tun0', 'role': 'server', 'protocol': 'wg',
             'private_key': {'plaintext': KEY}, 'listen_port': 51820,
             'peers': [{'name': 'phone', 'public_key': PEER,
                        'allowed_ips': ['10.66.66.2/32']}]},
            {'name': 'backup', 'interface': 'tun1', 'role': 'server', 'protocol': 'wg',
             'private_key': {'plaintext': base64.b64encode(b's' * 32).decode()}, 'listen_port': 51821,
             'peers': [{'name': 'desk', 'public_key': OTHER_PEER,
                        'allowed_ips': ['10.66.67.2/32']}]},
        ],
    }


def only_agent(monkeypatch, result=None, failure=None):
    """Capture agent RPC calls made by the draft endpoints."""
    calls = []

    def call(method, body):
        calls.append((method, body))
        if failure is not None:
            raise failure
        return result if result is not None else {'added': [], 'removed': [], 'unchanged': []}
    monkeypatch.setattr('vs_router.api.versions.agent_call', call)
    return calls


async def test_saving_the_draft_programs_only_the_scoped_tunnel(api, monkeypatch):
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    calls = only_agent(monkeypatch, {'added': [PEER], 'removed': [], 'unchanged': []})
    await sign_in(client)
    assert (await client.post('/api/draft', json={})).status_code == 201
    response = await client.put('/api/draft' + SCOPED, json=two_tunnel_config())
    assert response.status_code == 200, response.text
    # The second tunnel is a pending draft change, not what the operator edited.
    assert calls == [('tunnel_peers_sync', {
        'interface': 'tun0',
        'peers': [{'public_key': PEER, 'allowed_ips': ['10.66.66.2/32'],
                   'preshared_key': None}]})]
    # The outcome is transport feedback, not part of the stored configuration.
    body = response.json()
    assert body['peer_sync'] == {'tunnel': 'vpn', 'status': 'applied',
                                 'added': 1, 'removed': 0, 'unchanged': 0}
    assert 'peer_sync' not in (await client.get('/api/versions')).json()[0]


async def test_a_save_without_a_scope_never_hot_applies_peers(api, monkeypatch):
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    calls = only_agent(monkeypatch)
    await sign_in(client)
    assert (await client.post('/api/draft', json=tunnel_config())).status_code == 201
    changed = tunnel_config(peers=[])
    response = await client.put('/api/draft', json=changed)
    assert response.status_code == 200, response.text
    assert calls == []
    assert 'peer_sync' not in response.json()


async def test_an_unchanged_peer_set_reports_unchanged_without_touching_the_agent(api, monkeypatch):
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    await sign_in(client)
    await client.post('/api/draft', json=tunnel_config())
    calls = only_agent(monkeypatch)
    response = await client.put('/api/draft' + SCOPED, json={'panel_port': 8443})
    assert response.status_code == 200
    assert calls == []
    assert response.json()['peer_sync'] == {'tunnel': 'vpn', 'status': 'unchanged'}


async def test_a_tunnel_that_is_not_applied_reports_skipped_not_applied(api, monkeypatch):
    from vs_router.api.errors import APIError

    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    calls = only_agent(monkeypatch, failure=APIError(409, 'tunnel.not_applied'))
    await sign_in(client)
    assert (await client.post('/api/draft', json={})).status_code == 201
    response = await client.put('/api/draft' + SCOPED, json=tunnel_config())
    assert response.status_code == 200, response.text
    assert calls == [('tunnel_peers_sync', {'interface': 'tun0', 'peers': [
        {'public_key': PEER, 'allowed_ips': ['10.66.66.2/32'], 'preshared_key': None}]})]
    assert response.json()['peer_sync'] == {
        'tunnel': 'vpn', 'status': 'skipped', 'code': 'tunnel.not_applied'}


async def test_an_unusable_peer_reports_skipped_and_programs_nothing(api, monkeypatch):
    """A hand-typed key must not make the sync deprogram the peers it does know."""
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    await sign_in(client)
    calls = only_agent(monkeypatch)
    typed = tunnel_config(peers=[{'name': 'phone', 'public_key': 'as-typed-by-hand',
                                  'allowed_ips': ['10.66.66.2/32']}])
    response = await client.post('/api/draft' + SCOPED, json=typed)
    assert response.status_code == 201, response.text
    assert calls == []
    assert response.json()['peer_sync'] == {
        'tunnel': 'vpn', 'status': 'skipped', 'code': 'tunnel.peer_not_programmable'}


async def test_removing_every_peer_reports_applied_removed(api, monkeypatch):
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    await sign_in(client)
    await client.post('/api/draft', json=tunnel_config())
    calls = only_agent(monkeypatch, {'added': [], 'removed': [PEER], 'unchanged': []})
    response = await client.put('/api/draft' + SCOPED, json=tunnel_config(peers=[]))
    assert response.status_code == 200
    assert calls == [('tunnel_peers_sync', {'interface': 'tun0', 'peers': []})]
    assert response.json()['peer_sync'] == {'tunnel': 'vpn', 'status': 'applied',
                                            'added': 0, 'removed': 1, 'unchanged': 0}


async def test_a_draft_can_scope_peer_sync_from_the_body(api, monkeypatch):
    """The panel sends one hint in the save body; it is never stored or parsed as config."""
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    calls = only_agent(monkeypatch, {'added': [PEER], 'removed': [], 'unchanged': []})
    await sign_in(client)
    assert (await client.post('/api/draft', json=tunnel_config(peers=[]))).status_code == 201
    body: dict = tunnel_config()
    body['peer_sync_tunnel'] = 'vpn'
    response = await client.put('/api/draft', json=body)
    assert response.status_code == 200, response.text
    assert len(calls) == 1
    assert response.json()['peer_sync']['status'] == 'applied'
    stored = (await client.get('/api/versions')).json()[0]
    assert 'peer_sync' not in stored
    assert 'peer_sync_tunnel' not in stored['configuration']


async def test_a_broken_agent_reports_skipped_without_secrets(api, monkeypatch):
    client = api[0]
    monkeypatch.setenv('VS_ROUTER_SECRET_KEY', Fernet.generate_key().decode())
    only_agent(monkeypatch, failure=RuntimeError('socket closed'))
    await sign_in(client)
    assert (await client.post('/api/draft', json={})).status_code == 201
    response = await client.put('/api/draft' + SCOPED, json=tunnel_config())
    assert response.status_code == 200
    outcome = response.json()['peer_sync']
    assert outcome == {'tunnel': 'vpn', 'status': 'skipped',
                       'code': 'tunnel.peers_not_synced'}
    # The feedback is a status plus counts, never key material or a ciphertext.
    assert not set(outcome) & {'peers', 'preshared_key', 'private_key', 'public_key'}
