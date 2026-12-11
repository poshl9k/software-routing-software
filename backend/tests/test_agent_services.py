import base64
import io
import json
from pathlib import Path
from types import SimpleNamespace
from urllib.error import URLError

import pytest

from test_agent_apply import FakeFS, FakeExecutor, snapshot
from vs_router.agent.apply import APPLIED_DIR, FILES, ApplyEngine, ApplyError
from vs_router.agent.services import NftApply, UnboundReloader, KeaReloader
from vs_router.generators import generate_nftables, generate_kea
from vs_router.schema import ConfigurationVersion


def test_nft_transaction():
    executor = FakeExecutor()
    text = generate_nftables(ConfigurationVersion())
    assert text.startswith('destroy table inet vs_router\ntable inet vs_router {')
    assert 'flush ruleset' not in text
    NftApply(executor)(APPLIED_DIR / 'nftables.conf')
    assert executor.calls == [(['nft', '-f', str(APPLIED_DIR / 'nftables.conf')], 15)]
    executor.fail = True
    with pytest.raises(ApplyError):
        NftApply(executor)(APPLIED_DIR / 'nftables.conf')


@pytest.mark.parametrize('failure', [None, 'check', 'restart'])
def test_unbound_full_check_and_restart(failure):
    # Unbound reload cannot change listening interfaces, so an applied config is
    # activated with a full restart; unbound-checkconf gates it.
    fs, executor = FakeFS(), FakeExecutor()
    def run(argv, timeout):
        executor.calls.append((argv, timeout))
        failed = ((failure == 'check' and argv[0] == 'unbound-checkconf')
                  or (failure == 'restart' and argv[:2] == ['systemctl', 'restart']))
        return SimpleNamespace(returncode=int(failed))
    executor.run = run
    adapter = UnboundReloader(executor, fs)
    if failure in ('check', 'restart'):
        with pytest.raises(ApplyError):
            adapter(APPLIED_DIR / 'unbound.conf')
    else:
        adapter(APPLIED_DIR / 'unbound.conf')
    assert fs.read(adapter.include_path) == f'include: "{APPLIED_DIR}/unbound.conf"\n'
    assert executor.calls[1][0] == ['unbound-checkconf', '/etc/unbound/unbound.conf']
    if failure == 'check':
        assert len(executor.calls) == 2
    if failure == 'restart':
        assert executor.calls[-1][0] == ['systemctl', 'restart', 'unbound']
    if failure is None:
        assert (['systemctl', 'restart', 'unbound'], 15) in executor.calls


@pytest.mark.parametrize('start_succeeds', [True, False])
def test_unbound_starts_when_initial_include_was_missing(start_succeeds):
    fs, executor = FakeFS(), FakeExecutor()
    def run(argv, timeout):
        executor.calls.append((argv, timeout))
        if argv == ['systemctl', 'is-active', '--quiet', 'unbound']:
            return SimpleNamespace(returncode=3)
        if argv == ['systemctl', 'start', 'unbound']:
            assert fs.read(Path('/etc/unbound/unbound.conf.d/vs-router.conf')) == (
                f'include: "{APPLIED_DIR}/unbound.conf"\n')
            return SimpleNamespace(returncode=0 if start_succeeds else 1)
        return SimpleNamespace(returncode=0)
    executor.run = run
    adapter = UnboundReloader(executor, fs)
    if start_succeeds:
        adapter(APPLIED_DIR / 'unbound.conf')
    else:
        with pytest.raises(ApplyError, match='agent.reload_failed'):
            adapter(APPLIED_DIR / 'unbound.conf')
    assert (['systemctl', 'start', 'unbound'], 15) in executor.calls
    assert (['systemctl', 'reload', 'unbound'], 15) not in executor.calls


@pytest.mark.parametrize('reply,status,ok', [('[{"result":0}]', 200, True),
    ('[{"result":1}]', 200, False), ('[]', 200, False), ('{}', 200, False),
    ('not json', 200, False), ('[{"result":false}]', 200, False),
    ('[{"result":0}]', 401, False), ('[{}]', 200, False)])
def test_kea_reload(reply, status, ok):
    fs, executor = FakeFS(), FakeExecutor()
    source = APPLIED_DIR / 'kea.json'
    fs.write(source, generate_kea(ConfigurationVersion()))
    fs.write(Path('/etc/kea/kea-api-password'), 'secret\n')
    def http(request, timeout):
        assert timeout == 15
        assert request.full_url == 'http://127.0.0.1:8000/'
        assert request.get_method() == 'POST'
        assert request.get_header('Authorization') == 'Basic ' + base64.b64encode(b'kea-api:secret').decode()
        assert json.loads(request.data) == {'command': 'config-reload', 'service': ['dhcp4']}
        assert fs.read(Path('/etc/kea/kea-dhcp4.conf')) == fs.read(source)
        response = io.BytesIO(reply.encode())
        response.status = status
        return response
    adapter = KeaReloader(executor, fs, http)
    if ok:
        adapter(source)
    else:
        with pytest.raises(ApplyError, match='reload_failed'):
            adapter(source)
    assert json.loads(fs.read(source))['Dhcp4']['control-socket']['socket-name'] == '/run/kea/kea4-ctrl-socket'


def test_kea_restarts_once_when_the_seed_server_has_no_control_socket():
    fs, executor = FakeFS(), FakeExecutor()
    source = APPLIED_DIR / 'kea.json'
    fs.write(source, generate_kea(ConfigurationVersion()))
    fs.write(Path('/etc/kea/kea-api-password'), 'secret\n')
    replies = iter((
        b'[{"result":1,"text":"unable to forward command to the dhcp4 service: '
        b'No such file or directory. The server is likely to be offline"}]',
        b'[{"result":0}]',
    ))

    def http(request, timeout):
        response = io.BytesIO(next(replies))
        response.status = 200
        return response

    KeaReloader(executor, fs, http)(source)

    assert executor.calls[-1] == (['systemctl', 'restart', 'kea-dhcp4-server'], 15)


@pytest.mark.parametrize('password', [None, '', 'secret'])
def test_kea_transport_and_password_failure(password):
    fs = FakeFS()
    if password is not None:
        fs.write(Path('/etc/kea/kea-api-password'), password)
    fs.write(APPLIED_DIR / 'kea.json', '{}')
    def http(*args, **kwargs):
        raise URLError('offline')
    # A missing/empty credential is reported as such; only a real transport
    # failure is a reload failure.
    expected = 'agent.reload_failed' if password == 'secret' else 'kea.api_password_missing'
    with pytest.raises(ApplyError, match=expected):
        KeaReloader(FakeExecutor(), fs, http)(APPLIED_DIR / 'kea.json')


def test_live_adapters_apply_and_rollback():
    fs, executor = FakeFS(), FakeExecutor()
    fs.write(Path('/etc/kea/kea-api-password'), 'secret')
    payloads = []
    def http(request, timeout):
        payloads.append(fs.read(Path('/etc/kea/kea-dhcp4.conf')))
        response = io.BytesIO(b'[{"result":0}]')
        response.status = 200
        return response
    engine = ApplyEngine(filesystem=fs, executor=executor, reload_commands={
        'nftables': NftApply(executor), 'unbound': UnboundReloader(executor, fs),
        'kea': KeaReloader(executor, fs, http)})
    # The interface is present from the first version so nftables stays byte
    # equal: only Kea and Unbound should reload on the second apply.
    assert engine.apply_version(dict(snapshot(), configuration={
        'interfaces': [{'name': 'eth1', 'zone': 'lan',
                        'addresses': ['192.168.10.1/24']}],
        'dhcp_subnets': [{
            'id': 1, 'interface': 'eth1', 'subnet': '192.168.10.0/24',
            'pools': [{'start': '192.168.10.100', 'end': '192.168.10.200'}],
            'routers': ['192.168.10.1'], 'dns_servers': ['192.168.10.1'],
            'reservations': [],
        }],
    })).status == 'confirmed'
    originals = {name: fs.read(APPLIED_DIR / file) for name, file in FILES.items()}
    changed = {
        'interfaces': [{'name': 'eth1', 'zone': 'lan',
                        'addresses': ['192.168.10.1/24']}],
        'dhcp_subnets': [{
            'id': 1, 'interface': 'eth1', 'subnet': '192.168.10.0/24',
            'pools': [{'start': '192.168.10.100', 'end': '192.168.10.200'}],
            'routers': ['192.168.10.1'], 'dns_servers': ['192.168.10.1'],
            'reservations': [{'hw_address': 'aa:bb:cc:dd:ee:01',
                              'ip_address': '192.168.10.20'}],
        }],
        'dns': {'records': [{'name': 'host.local', 'value': '192.168.10.20'}]},
    }
    assert engine.apply_version(dict(snapshot(2), configuration=changed), True).status == 'pending'
    assert engine.status()['phases'] == dict.fromkeys(FILES, 'applied')
    assert engine.rollback('timeout').status == 'rolled_back'
    assert engine.status()['phases'] == dict(dict.fromkeys(FILES, 'applied'), rollback='rolled_back')
    assert all(fs.read(APPLIED_DIR / FILES[name]) == value for name, value in originals.items())
    assert len(payloads) == 3
    assert payloads[-1] == originals['kea']
    assert sum(argv[:2] == ['nft', '-f'] for argv, _ in executor.calls) == 1
    assert sum(argv == ['systemctl', 'restart', 'unbound'] for argv, _ in executor.calls) == 3


def test_callable_failure_retries_confirmed_and_marks_failed_rollback():
    fs, executor = FakeFS(), FakeExecutor()
    engine = ApplyEngine(filesystem=fs, executor=executor)
    engine.apply_version(snapshot())
    calls = []
    def fail(path):
        calls.append(fs.read(path))
        raise ApplyError('agent.reload_failed')
    engine.reload_commands = {'nftables': fail}
    with pytest.raises(ApplyError, match='rollback_failed'):
        engine.apply_version(dict(snapshot(2), configuration={
            'interfaces': [{'name': 'eth0', 'zone': 'lan',
                            'addresses': ['10.0.0.1/24']}]}), True)
    assert len(calls) == 2
    assert engine.status()['status'] == 'rollback_failed'
    assert engine.status()['phases']['nftables'] == 'validated'


def test_phase_is_recorded_only_after_callable_reload_and_failure_recovers():
    fs, executor = FakeFS(), FakeExecutor()
    engine = ApplyEngine(filesystem=fs, executor=executor)
    engine.apply_version(snapshot())
    original = fs.read(APPLIED_DIR / 'nftables.conf')
    seen = []
    def reload(path):
        assert engine.status()['phases']['nftables'] == 'validated'
        seen.append(fs.read(path))
        if len(seen) == 1:
            raise ApplyError('agent.reload_failed')
    engine.reload_commands = {'nftables': reload}
    result = engine.apply_version(dict(snapshot(2), configuration={
        'interfaces': [{'name': 'eth0', 'zone': 'lan',
                        'addresses': ['10.0.0.1/24']}]}), True)
    assert result.status == 'rolled_back'
    assert len(seen) == 2
    assert seen[-1] == original
    assert engine.status()['reason'] == 'agent.reload_failed'


def test_rollback_failed_marker_forces_service_reconciliation():
    fs, executor = FakeFS(), FakeExecutor()
    engine = ApplyEngine(filesystem=fs, executor=executor)
    assert engine.apply_version(snapshot()).status == 'confirmed'

    def fail(path):
        raise ApplyError('agent.reload_failed')

    engine.reload_commands = {'nftables': fail}
    with pytest.raises(ApplyError, match='rollback_failed'):
        engine.apply_version(dict(snapshot(2), configuration={
            'interfaces': [{'name': 'eth0', 'zone': 'lan',
                            'addresses': ['10.0.0.1/24']}]}), True)
    assert engine.status()['status'] == 'rollback_failed'

    reloads = []
    engine.reload_commands = {'nftables': lambda path: reloads.append(fs.read(path))}
    assert engine.apply_version(snapshot(3)).status == 'confirmed'
    assert len(reloads) == 1


def test_tunnel_activity_reads_handshakes_and_skips_junk():
    from vs_router.agent.services import TunnelActivity

    fs = FakeFS()
    fs.write(Path('/etc/vs-router/wireguard/manifest.json'),
             json.dumps({'tun0': {'protocol': 'awg'}, 'tun9': {'protocol': 'wg'}}))

    class Executor:
        def __init__(self):
            self.calls = []

        def run(self, argv, timeout):
            self.calls.append(argv)
            if argv[2] == 'tun9':
                return SimpleNamespace(returncode=1, stdout='')
            return SimpleNamespace(returncode=0, stdout=(
                'privkey\tpubkey\t51820\toff\n'
                'PEERKEY\t(none)\t1.2.3.4:51820\t10.66.102.2/32\t1700000000\t10\t20\t25\n'
                'short line\n'))

    executor = Executor()
    activity = TunnelActivity(executor, fs)()

    assert ['awg', 'show', 'tun0', 'dump'] in executor.calls
    assert ['wg', 'show', 'tun9', 'dump'] in executor.calls
    assert activity['tun0'] == [{'public_key': 'PEERKEY', 'latest_handshake': 1700000000,
                                 'rx_bytes': 10, 'tx_bytes': 20}]
    # A tunnel whose device cannot be read reports nothing, not a stale value.
    assert activity['tun9'] == []
