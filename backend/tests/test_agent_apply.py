import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from vs_router.agent.apply import ApplyEngine, ApplyError, MARKER_PATH, APPLIED_DIR, FILES
from vs_router.agent.rollback_check import check_deadline


class FakeFS:
    def __init__(self):
        self.files = {}
    def write(self, path, content):
        self.files[path] = content
    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]
    def remove(self, path):
        self.files.pop(path, None)
    def atomic_move(self, source, destination):
        self.write(destination, self.read(source))
        self.remove(source)


class FakeExecutor:
    def __init__(self):
        self.calls = []
        self.fail = False
    def run(self, argv, timeout):
        self.calls.append((argv, timeout))
        if list(argv[:4]) == ["ip", "-4", "rule", "show"]:
            # A host with the TPROXY policy route in place; a test that needs it
            # missing overrides run itself.
            rules = "0:" + chr(9) + "from all lookup local" + chr(10)
            rules += "100:" + chr(9) + "from all fwmark 0x100 lookup 100" + chr(10)
            return SimpleNamespace(returncode=0, stdout=rules, stderr="")
        return SimpleNamespace(returncode=int(self.fail), stdout="", stderr="")


@pytest.fixture
def pipeline():
    fs, executor = FakeFS(), FakeExecutor()
    now = [100.0]
    engine = ApplyEngine(filesystem=fs, executor=executor, clock=lambda: now[0])
    return engine, fs, executor, now


def snapshot(i=1):
    return {'id': i, 'status': 'draft', 'configuration': {}}


def test_success_and_confirm(pipeline):
    engine, fs, executor, now = pipeline
    assert engine.apply_version(snapshot()).status == 'confirmed'
    assert len(executor.calls) == len(FILES)
    assert all(timeout == 15 for _, timeout in executor.calls)
    assert engine.apply_version(snapshot(2), True, 60).status == 'pending'
    assert json.loads(fs.read(MARKER_PATH))['deadline'] == 160
    with pytest.raises(ApplyError, match='apply_pending'):
        engine.apply_version(snapshot(3))
    with pytest.raises(ApplyError, match='version_mismatch'):
        engine.confirm_version(1)
    assert engine.confirm_version(2)['status'] == 'confirmed'
    assert engine.status() is None


def test_validator_failure_does_not_touch_live_files(pipeline):
    engine, fs, executor, _ = pipeline
    executor.fail = True
    result = engine.apply_version(snapshot())
    assert result.status == 'failed'
    assert result.error['code'] == 'agent.validation_failed'
    assert engine.status()['status'] == 'failed'
    assert not any(APPLIED_DIR / f in fs.files for f in FILES.values())


def test_rollback_restores_confirmed(pipeline):
    engine, fs, _, _ = pipeline
    engine.apply_version(snapshot())
    originals = {f: fs.read(APPLIED_DIR / f) for f in FILES.values()}
    engine.apply_version(dict(snapshot(2), configuration={'panel_port': 8443}), True)
    assert engine.rollback('timeout').status == 'rolled_back'
    assert engine.status()['phases']['rollback'] == 'rolled_back'
    assert engine.status()['reason'] == 'timeout'
    assert all(fs.read(APPLIED_DIR / f) == text for f, text in originals.items())


@pytest.mark.parametrize('now,expected', [(159, False), (160, True), (161, True)])
def test_deadline(pipeline, now, expected):
    engine, _, _, _ = pipeline
    engine.apply_version(snapshot())
    engine.apply_version(snapshot(2), True, 60)
    calls = []
    assert check_deadline(engine.status(), calls.append, lambda: now) == expected
    assert calls == (['timeout'] if expected else [])


def test_expired_confirmation_rolls_back(pipeline):
    engine, _, _, now = pipeline
    engine.apply_version(snapshot())
    engine.apply_version(snapshot(2), True, 60)
    now[0] = 160
    with pytest.raises(ApplyError, match='confirmation_expired'):
        engine.confirm_version(2)
    assert engine.status()['status'] == 'rolled_back'


def test_probe_failure(pipeline):
    engine, _, _, _ = pipeline
    engine.apply_version(snapshot())
    engine.panel_probe = lambda: False
    assert engine.apply_version(snapshot(2), True).status == 'rolled_back'


def test_safe_first_apply_requires_backup(pipeline):
    with pytest.raises(ApplyError, match='no_confirmed_version'):
        pipeline[0].apply_version(snapshot(), True)


def test_marker_survives_run_loss(pipeline):
    engine, fs, _, _ = pipeline
    engine.apply_version(snapshot())
    engine.apply_version(snapshot(2), True)
    fs.remove(MARKER_PATH)
    assert engine.status()['status'] == 'pending'


def test_reload_failure_rolls_back(pipeline):
    engine, _, executor, _ = pipeline
    engine.apply_version(snapshot())
    engine.reload_commands = {'nftables': ['reload-nft']}
    original_run = executor.run
    failures = [True]
    def run(argv, timeout):
        if argv == ['reload-nft'] and failures:
            failures.pop()
            return SimpleNamespace(returncode=1)
        return original_run(argv, timeout)
    executor.run = run
    result = engine.apply_version(snapshot(2), True)
    assert result.status == 'rolled_back'
    assert engine.status()['reason'] == 'agent.reload_failed'
    # The failing service is preserved so the panel can name it.
    assert engine.status()['reason_service'] == 'nftables'
    assert result.reason == 'agent.reload_failed'
    assert result.reason_service == 'nftables'


def test_first_apply_failure_names_the_service(pipeline):
    engine, _, _, _ = pipeline

    def fail(path):
        raise ApplyError('agent.reload_failed')

    engine.reload_commands = {'kea': fail}
    result = engine.apply_version(snapshot())

    assert result.status == 'failed'
    assert result.reason_service == 'kea'
    assert engine.status()['reason_service'] == 'kea'


def test_injected_validator_callbacks(pipeline):
    engine, _, _, _ = pipeline
    calls = []
    def validator(name, path):
        calls.append((name, path.name))
        return SimpleNamespace(returncode=0)
    assert engine.apply_version(snapshot(), validators={name: validator for name in FILES}).status == 'confirmed'
    assert dict(calls) == FILES


def test_kea_validation_ignores_interfaces_created_by_the_same_apply(pipeline):
    engine, fs, executor, _ = pipeline
    content = json.dumps({'Dhcp4': {
        'interfaces-config': {'interfaces': ['vlan1']},
        'subnet4': [{'id': 1, 'subnet': '10.10.171.0/24', 'interface': 'vlan1'}],
    }})

    def run(argv, timeout):
        executor.calls.append((argv, timeout))
        checked = json.loads(fs.read(Path(argv[-1])))
        assert checked['Dhcp4']['interfaces-config']['interfaces'] == []
        assert 'interface' not in checked['Dhcp4']['subnet4'][0]
        return SimpleNamespace(returncode=0)

    executor.run = run
    marker = {'phases': {}}
    engine._install({'kea': content}, marker, {'kea': ['kea-dhcp4', '-t']},
                    files={'kea': 'kea.json'})

    assert fs.read(APPLIED_DIR / 'kea.json') == content


def test_failed_marker_does_not_reload_unchanged_wireguard(pipeline):
    engine, _, _, _ = pipeline
    reloads = []
    engine.reload_commands = {'wireguard': lambda path: reloads.append(path)}

    assert engine.apply_version(snapshot()).status == 'confirmed'
    assert len(reloads) == 1
    engine.marker({'version_id': 99, 'status': 'failed', 'phases': {}})

    result = engine.apply_version(dict(snapshot(2), configuration={'panel_port': 8443}))

    assert result.status == 'confirmed'
    assert len(reloads) == 1


def test_rollback_does_not_reload_unchanged_wireguard(pipeline):
    engine, _, _, _ = pipeline
    wireguard_reloads = []
    kea_reloads = []

    def kea(path):
        kea_reloads.append(path)
        if len(kea_reloads) == 2:
            raise ApplyError('agent.reload_failed')

    engine.reload_commands = {
        'wireguard': lambda path: wireguard_reloads.append(path),
        'kea': kea,
    }
    assert engine.apply_version(snapshot()).status == 'confirmed'

    # A real kea/DNS change: with selective reload an unrelated panel_port edit
    # changes no artifact, so it would not exercise rollback's kea reload.
    changed = {
        'interfaces': [{'name': 'eth1', 'zone': 'lan', 'addresses': ['192.168.10.1/24']}],
        'dhcp_subnets': [{
            'id': 1, 'interface': 'eth1', 'subnet': '192.168.10.0/24',
            'pools': [{'start': '192.168.10.100', 'end': '192.168.10.200'}],
            'routers': ['192.168.10.1'], 'dns_servers': ['192.168.10.1'],
            'reservations': [{'hw_address': 'aa:bb:cc:dd:ee:01',
                              'ip_address': '192.168.10.20'}],
        }],
        'dns': {'records': [{'name': 'host.local', 'value': '192.168.10.20'}]},
    }
    result = engine.apply_version(dict(snapshot(2), configuration=changed), True)

    assert result.status == 'rolled_back'
    assert len(wireguard_reloads) == 1
    assert len(kea_reloads) == 3


def test_local_filesystem_atomic_move(tmp_path):
    from vs_router.agent.apply import LocalFileSystem
    fs = LocalFileSystem()
    source, destination = tmp_path / 'pending' / 'config', tmp_path / 'applied' / 'config'
    fs.write(source, 'new')
    fs.write(destination, 'old')
    fs.atomic_move(source, destination)
    assert fs.read(destination) == 'new'
    assert not source.exists()
    assert list(destination.parent.iterdir()) == [destination]


def test_local_filesystem_writes_materialized_rule_sets_group_readable(tmp_path):
    import stat
    from vs_router.agent.apply import LocalFileSystem
    fs = LocalFileSystem()
    path = tmp_path / 'sources' / 'ru-ips.rule_set'
    fs.write(path, '{"version": 1, "rules": []}')
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


@pytest.mark.parametrize('marker', [None, {'status': 'confirmed', 'deadline': 1},
                                    {'status': 'rolled_back', 'deadline': 1},
                                    {'status': 'confirmed', 'deadline': None}])
def test_terminal_markers_do_not_rollback(marker):
    assert not check_deadline(marker, lambda reason: pytest.fail(reason), lambda: 200)


def test_failed_rollback_is_terminal_for_timer(pipeline):
    engine, _, executor, now = pipeline
    engine.apply_version(snapshot())
    engine.apply_version(snapshot(2), True)
    executor.fail = True
    with pytest.raises(ApplyError, match='rollback_failed'):
        engine.rollback('timeout')
    assert engine.status()['status'] == 'rollback_failed'
    assert engine.status()['deadline'] is None
    executor.fail = False
    assert not check_deadline(engine.status(), engine.rollback, lambda: now[0])
    assert engine.status()['status'] == 'rollback_failed'


def test_new_apply_after_failed_rollback_keeps_marker_until_retry(pipeline):
    from vs_router.agent.apply import JOURNAL_PATH
    engine, fs, executor, now = pipeline
    assert engine.apply_version(snapshot()).status == 'confirmed'
    draft = dict(snapshot(2), configuration={'panel_port': 8443})
    assert engine.apply_version(draft, True).status == 'pending'
    executor.fail = True
    with pytest.raises(ApplyError, match='agent.rollback_failed'):
        engine.rollback('timeout')
    failed = engine.status()
    assert failed['status'] == 'rollback_failed'
    assert failed['reason'] == 'timeout'
    assert json.loads(fs.read(MARKER_PATH)) == json.loads(fs.read(JOURNAL_PATH)) == failed
    with pytest.raises(ApplyError, match='agent.invalid_timeout'):
        engine.apply_version(draft, True, 59)
    assert engine.status() == failed  # Rejection must not erase the failure reason.
    executor.fail = False
    now[0] += 1
    result = engine.apply_version(draft, True)
    assert result.status == 'pending' and result.version_id == 2
    current = engine.status()
    assert current['status'] == 'pending' and current['version_id'] == 2
    assert 'reason' not in current
    assert json.loads(fs.read(MARKER_PATH)) == json.loads(fs.read(JOURNAL_PATH)) == current


def test_unexpected_apply_error_keeps_its_reason(pipeline):
    """A bare agent.apply_failed left the panel with nothing to act on."""
    engine, fs, executor, _ = pipeline

    def boom(path):
        raise FileNotFoundError('/etc/kea/kea-api-password')

    engine.reload_commands = {'kea': boom}
    result = engine.apply_version(snapshot())

    assert result.status == 'failed'
    assert result.error['code'] == 'agent.apply_failed'
    assert '/etc/kea/kea-api-password' in result.error['message']
    assert result.error['details']
    # The marker the panel reads back carries the same reason.
    marker = json.loads(fs.read(MARKER_PATH))
    assert 'kea-api-password' in marker['error']['message']
