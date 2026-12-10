import json
import socket
import threading
import pytest
from vs_router.agent import daemon
from vs_router.agent.rpc import AgentClient, AgentRPCError


@pytest.fixture
def server(tmp_path, monkeypatch):
    path = tmp_path / 'agent.sock'
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(str(path))
        except PermissionError:
            pytest.skip('Environment prohibits AF_UNIX bind')
    path.unlink()
    stop, ready = threading.Event(), threading.Event()
    monkeypatch.setattr(daemon, 'peer_uid', lambda connection: 123)
    thread = threading.Thread(target=daemon.serve, args=(path, {'status': lambda: {'ok': True}}, {123}),
                              kwargs={'stop_event': stop, 'ready_event': ready}, daemon=True)
    thread.start()
    assert ready.wait(3)
    yield path
    stop.set()
    thread.join(3)
    assert not thread.is_alive()


def test_roundtrip(server):
    client = AgentClient(daemon.UnixSocketTransport(server))
    assert client.call('status') == {'ok': True}
    assert client.call('status') == {'ok': True}


def test_peer_filter(server, monkeypatch):
    monkeypatch.setattr(daemon, 'peer_uid', lambda connection: 456)
    with pytest.raises((OSError, EOFError)):
        AgentClient(daemon.UnixSocketTransport(server)).call('status')


def test_whitelist():
    result = daemon.dispatch(b'{"jsonrpc":"2.0","id":1,"method":"shell","params":{}}', {})
    assert result.error.message == 'rpc.invalid_request'


def test_fragmented_frame():
    import struct
    class Connection:
        def __init__(self):
            self.data = bytearray(struct.pack('!I', 5) + b'hello')
        def recv(self, size):
            part = self.data[:1]
            del self.data[:1]
            return bytes(part)
    assert daemon.receive(Connection()) == b'hello'


def test_oversized_frame():
    import struct
    class Connection:
        def recv(self, size):
            return struct.pack('!I', daemon.MAX_FRAME + 1)
    with pytest.raises(ValueError, match='invalid_frame'):
        daemon.receive(Connection())


def test_db_handlers_confirm_exact_applied_snapshot(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from vs_router.db import Base, ConfigurationRow
    from vs_router.agent.apply import ApplyEngine
    from test_agent_apply import FakeFS, FakeExecutor, snapshot
    database = create_engine('sqlite://')
    Base.metadata.create_all(database)
    engine = ApplyEngine(filesystem=FakeFS(), executor=FakeExecutor())
    engine.apply_version(snapshot())
    with Session(database) as db:
        db.add(ConfigurationRow(id=2, status='draft', configuration={}))
        db.commit()
    handlers = daemon.make_handlers(engine, database)
    assert handlers['apply_version'](2, True).status == 'pending'
    with Session(database) as db:
        db.get(ConfigurationRow, 2).configuration = {'panel_port': 8443}
        db.commit()
    assert handlers['confirm_version'](2)['status'] == 'confirmed'
    with Session(database) as db:
        row = db.get(ConfigurationRow, 2)
        assert row.status == 'confirmed'
        assert row.configuration.panel_port != 8443
    database.dispose()


def test_list_interfaces(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock
    from subprocess import CompletedProcess
    from vs_router.agent.rpc import build_request

    command = ['ip', '-br', 'link']
    run = Mock(return_value=CompletedProcess(command, 0, stdout=(
        'lo UNKNOWN 00:00:00:00:00:00\n'
        'eth0 UP aa:bb:cc:dd:ee:ff <UP>\n'
        'vlan10@eth0 DOWN aa:bb:cc:dd:ee:ff\n'
        'br0 UP aa:bb:cc:dd:ee:ff\n'
        'bond0 DOWN aa:bb:cc:dd:ee:ff\n\n'
    )))
    monkeypatch.setattr(daemon.subprocess, 'run', run)
    handlers = daemon.make_handlers(None, None)
    result = daemon.dispatch(build_request('list_interfaces', {}).model_dump_json(), handlers)
    assert result.error is None
    assert result.result == [
        {'name': 'lo', 'kind': 'physical', 'parent': None, 'operstate': 'UNKNOWN', 'mac': '00:00:00:00:00:00'},
        {'name': 'eth0', 'kind': 'physical', 'parent': None, 'operstate': 'UP', 'mac': 'aa:bb:cc:dd:ee:ff'},
        {'name': 'vlan10', 'kind': 'vlan', 'parent': 'eth0', 'operstate': 'DOWN', 'mac': 'aa:bb:cc:dd:ee:ff'},
        {'name': 'br0', 'kind': 'bridge', 'parent': None, 'operstate': 'UP', 'mac': 'aa:bb:cc:dd:ee:ff'},
        {'name': 'bond0', 'kind': 'bond', 'parent': None, 'operstate': 'DOWN', 'mac': 'aa:bb:cc:dd:ee:ff'},
    ]
    run.assert_called_once_with(command, capture_output=True, text=True, timeout=5, check=True)
    invalid = daemon.dispatch(
        b'{"id":1,"method":"list_interfaces","params":{"command":"bad"}}', handlers)
    assert invalid.error.message == 'rpc.invalid_request'
    assert run.call_count == 1


@pytest.mark.parametrize('failure', [FileNotFoundError(),
                                     daemon.subprocess.TimeoutExpired('ip', 5),
                                     daemon.subprocess.CalledProcessError(1, 'ip')])
def test_list_interfaces_failure(monkeypatch: pytest.MonkeyPatch, failure: Exception) -> None:
    from unittest.mock import Mock
    from vs_router.agent.rpc import build_request

    monkeypatch.setattr(daemon.subprocess, 'run', Mock(side_effect=failure))
    result = daemon.dispatch(build_request('list_interfaces').model_dump_json(),
                             daemon.make_handlers(None, None))
    assert result.error.message == 'host.interfaces_unavailable'


def test_list_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock
    from subprocess import CompletedProcess
    from vs_router.agent.rpc import build_request

    command = ['ip', '-j', '-4', 'addr', 'show']
    output = json.dumps([
        {'ifname': 'lo', 'addr_info': [{'family': 'inet', 'local': '127.0.0.1', 'prefixlen': 8}]},
        {'ifname': 'eth0', 'addr_info': [
            {'family': 'inet', 'local': '192.168.122.253', 'prefixlen': 24},
            {'family': 'inet6', 'local': 'fe80::1', 'prefixlen': 64}]},
        {'ifname': 'eth1', 'addr_info': []},
    ])
    monkeypatch.setattr(daemon.subprocess, 'run',
                        Mock(return_value=CompletedProcess(command, 0, stdout=output)))
    result = daemon.dispatch(build_request('list_addresses', {}).model_dump_json(),
                             daemon.make_handlers(None, None))
    assert result.error is None
    assert result.result == {'lo': ['127.0.0.1/8'], 'eth0': ['192.168.122.253/24'], 'eth1': []}


def test_list_addresses_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock
    from vs_router.agent.rpc import build_request

    monkeypatch.setattr(daemon.subprocess, 'run', Mock(side_effect=FileNotFoundError()))
    result = daemon.dispatch(build_request('list_addresses', {}).model_dump_json(),
                             daemon.make_handlers(None, None))
    assert result.error.message == 'host.interfaces_unavailable'


# ---------------------------------------------------------------------------
# Source updater path selection (incident 10.10: no implicit first-tunnel pin)
# ---------------------------------------------------------------------------

SECRET = {'encrypted': True, 'ciphertext': 'gAAAA' + 'A' * 20}


def _source_configuration(names):
    from vs_router.schema import Configuration
    interfaces = [{'name': name, 'addresses': [f'10.66.66.{10 + index}/32', 'fe80::1/64']}
                  for index, name in enumerate(names)]
    tunnels = [{'name': f'tun{index}', 'interface': name, 'role': 'client',
                'protocol': 'wg', 'private_key': SECRET,
                'endpoint': '198.51.100.1:51820', 'server_public_key': 'S' * 44}
               for index, name in enumerate(names)]
    tunnels.append({'name': 'public', 'interface': 'srv0', 'role': 'server',
                    'protocol': 'wg', 'private_key': SECRET, 'listen_port': 51820})
    return Configuration.model_validate(
        {'interfaces': interfaces + [{'name': 'srv0', 'addresses': ['10.70.0.1/24']}],
         'tunnels': tunnels}, context={'skip_domain_validation': True})


def _source_database(names):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from vs_router.db import Base, ConfigurationRow
    database = create_engine('sqlite://')
    Base.metadata.create_all(database)
    with Session(database) as db:
        db.add(ConfigurationRow(id=1, status='confirmed',
                                configuration=_source_configuration(names)))
        db.commit()
    return database


class _SpyUpdater:
    """Records what the daemon hands to the updater without touching the net."""

    instances: list = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.fallbacks = kwargs.get('fallback_binds')
        self.updates = []
        self.instances.append(self)

    def set_fallback_binds(self, binds):
        self.fallbacks = list(binds)

    def update(self, **kwargs):
        self.updates.append(kwargs)
        return {'name': kwargs.get('name')}

    def status(self):
        return []


def _spy(monkeypatch):
    from vs_router.agent import downloader
    instances = []
    monkeypatch.setattr(downloader, 'SourceUpdater',
                        type('Spy', (_SpyUpdater,), {'instances': instances}))
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    return instances


def test_source_updater_defaults_to_a_direct_path(monkeypatch):
    instances = _spy(monkeypatch)
    handlers = daemon.make_handlers(None, _source_database(['awg0', 'awg1']))
    handlers['update_source'](name='ru', url='https://example.test/list', authorized=True)
    spy = instances[0]
    assert spy.kwargs['bind_address'] is None
    assert spy.kwargs['bind_interface'] is None
    assert spy.fallbacks == [('10.66.66.10', 'awg0'), ('10.66.66.11', 'awg1')]
    assert spy.updates[0]['via_tunnels'] is False


def test_explicit_bind_override_still_wins(monkeypatch):
    instances = _spy(monkeypatch)
    monkeypatch.setenv('VS_ROUTER_SOURCE_BIND_ADDRESS', '192.0.2.9')
    monkeypatch.setenv('VS_ROUTER_SOURCE_BIND_INTERFACE', 'wan0')
    handlers = daemon.make_handlers(None, _source_database(['awg0']))
    handlers['update_source'](name='ru', url='https://example.test/list', authorized=True)
    assert instances[0].kwargs['bind_address'] == '192.0.2.9'
    assert instances[0].kwargs['bind_interface'] == 'wan0'


def test_fallback_binds_are_refreshed_after_a_new_confirmed_version(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from vs_router.db import Base, ConfigurationRow
    instances = _spy(monkeypatch)
    database = _source_database(['awg0'])
    handlers = daemon.make_handlers(None, database)
    handlers['update_source'](name='first', url='https://example.test/a', authorized=True)
    assert instances[0].fallbacks == [('10.66.66.10', 'awg0')]

    with Session(database) as db:
        db.add(ConfigurationRow(id=2, status='confirmed',
                                configuration=_source_configuration(['awg0', 'awg1'])))
        db.commit()
    handlers['update_source'](name='second', url='https://example.test/b', authorized=True)
    assert len(instances) == 1, 'the updater itself is memoized'
    assert instances[0].fallbacks == [('10.66.66.10', 'awg0'), ('10.66.66.11', 'awg1')]
