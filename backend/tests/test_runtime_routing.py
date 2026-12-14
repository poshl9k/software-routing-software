"""Runtime routing diagnostics: real bounded journal sample, no raw logs.

The agent owns every probe. These tests inject both the executor (systemctl,
nft, ip, journalctl) and the applied filesystem so no host command runs.
"""
import json
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

from vs_router.agent import health, tproxy_apply
from vs_router.generators.singbox import generate_singbox
from vs_router.schema import ConfigurationVersion
from vs_router.secrets import encrypt_secret

KEY = Fernet.generate_key()
GOOD_RULES = '100:\tfrom all fwmark 0x100 lookup 100\n'
MTIME = 1765700000.0  # 2025-12-14T09:33:20+00:00


def _data():
    return {
        "id": 7,
        "configuration": {
            "interfaces": [
                {"name": "lan0", "zone": "lan", "addresses": ["192.168.10.1/24"]},
                {"name": "wan0", "zone": "wan", "addresses": ["203.0.113.2/24"]},
            ],
            "dns": {"interfaces": ["lan0"], "access_control": ["192.168.10.0/24"],
                    "upstreams": ["9.9.9.9"]},
            "outbound_nat_mode": "disabled",
            "tproxy": {
                "enabled": True,
                "ingress_interfaces": ["lan0"],
                "sniff": True,
                "udp_timeout_seconds": 30,
                "dns": {"servers": [{"tag": "up", "server": "9.9.9.9"}]},
                "bypass": [{"name": "safe", "source_ip_cidr": ["192.168.10.5/32"]}],
                "rules": [{"name": "legacy", "domain_suffix": ["example.com"],
                           "action": "direct"}],
            },
            "routing_rules": [
                {"name": "rf", "subject": {"kind": "interface", "interface": "lan0"},
                 "ip_cidr": ["1.1.1.1/32"], "exit": {"kind": "direct"}},
                {"name": "ads", "subject": {"kind": "server"},
                 "ip_cidr": ["2.2.2.2/32"], "exit": {"kind": "block"}},
            ],
        },
    }


def _version():
    return ConfigurationVersion.model_validate(_data())


def _journal(*entries):
    return ''.join(f'{stamp} router[4242]: [Info] router: match[{idx}] => route(direct)\n'
                   for stamp, idx in entries)


class Executor:
    def __init__(self, journal='', *, active=True, failed=False, pid=4242,
                 tables=None, rules=GOOD_RULES, journal_rc=0,
                 is_active_rc=None, rule_rc=0):
        self.journal = journal
        self.active = active
        self.failed = failed
        self.pid = pid
        self.tables = tproxy_apply.owned_tables() if tables is None else tables
        self.rules = rules
        self.route = 'local default dev lo scope host\n'
        self.journal_rc = journal_rc
        self.is_active_rc = is_active_rc
        self.rule_rc = rule_rc
        self.calls = []

    def run(self, argv, timeout=None):
        self.calls.append(list(argv))
        if argv[:3] == ['systemctl', 'is-active', '--quiet']:
            code = self.is_active_rc if self.is_active_rc is not None else (0 if self.active else 3)
            return SimpleNamespace(returncode=code, stdout='', stderr='')
        if argv[:3] == ['systemctl', 'is-failed', '--quiet']:
            return SimpleNamespace(returncode=0 if self.failed else 1, stdout='', stderr='')
        if argv[:2] == ['systemctl', 'show'] and '-p' in argv:
            return SimpleNamespace(returncode=0, stdout=str(self.pid), stderr='')
        if argv[:3] == ['nft', 'list', 'tables']:
            body = ''.join(f'table {name}\n' for name in self.tables)
            return SimpleNamespace(returncode=0, stdout=body, stderr='')
        if argv == ['ip', '-4', 'route', 'show', 'table', '100']:
            return SimpleNamespace(returncode=0, stdout=self.route, stderr='')
        if argv[:4] == ['ip', '-4', 'rule', 'show']:
            return SimpleNamespace(returncode=self.rule_rc, stdout=self.rules, stderr='')
        if argv and argv[0] == 'journalctl':
            return SimpleNamespace(returncode=self.journal_rc, stdout=self.journal, stderr='')
        return SimpleNamespace(returncode=0, stdout='', stderr='')


class Files:
    def __init__(self, files):
        self.files = files

    def read(self, path):
        try:
            return self.files[str(path)]
        except KeyError:
            raise FileNotFoundError(str(path)) from None


def _harness(version=None, **executor_kwargs):
    version = version or _version()
    applied = generate_singbox(version)
    files = {
        '/etc/vs-router/applied/snapshot.json': json.dumps(version.model_dump(mode='json')),
        '/etc/vs-router/applied/singbox.json': json.dumps(applied),
    }
    executor = Executor(**executor_kwargs)
    return executor, Files(files), applied


def _snapshot(executor, files):
    return health.routing_snapshot(executor, files,
                                   stat=lambda _path: SimpleNamespace(st_mtime=MTIME))


def test_generator_names_track_prepended_and_reordered_rules():
    names = []
    document = generate_singbox(_version(), rule_names=names)
    rules = document['route']['rules']
    assert len(names) == len(rules)
    # DNS stub rules are prepended last during generation and still come first.
    assert names[:2] == ['system:dns-sniff', 'system:dns-hijack']
    assert 'system:sniff' in names and 'system:route-options' in names
    assert names.index('rf') < names.index('ads') < names.index('system:subscriber-peers-reject')
    # Product policy precedes legacy/bypass rules although it was appended later.
    assert names.index('system:subscriber-peers-reject') < names.index('bypass:safe')
    assert names.index('bypass:safe') < names.index('tproxy:legacy')
    # Tracking is a byproduct: the rendered document itself is unchanged.
    assert document == generate_singbox(_version())


def test_a_skipped_rule_does_not_shift_the_name_map():
    data = _data()
    data['configuration']['interfaces'].append({"name": "tun0"})
    data['configuration']['tunnels'] = [{
        "name": "empty", "interface": "tun0", "role": "client", "protocol": "wg",
        "private_key": encrypt_secret('key', KEY).model_dump(mode='json'),
        "endpoint": "203.0.113.9:51820", "server_public_key": 'A' * 44,
    }]
    data['configuration']['routing_rules'].append({
        "name": "ghost", "subject": {"kind": "interface", "interface": "tun0"},
        "ip_cidr": ["3.3.3.3/32"], "exit": {"kind": "direct"}})
    version = ConfigurationVersion.model_validate(data)
    names = []
    document = generate_singbox(version, rule_names=names)
    assert len(names) == len(document['route']['rules'])
    assert 'ghost' not in names
    assert 'rf' in names


def test_snapshot_counts_only_real_matches_and_keeps_last_timestamp():
    journal = _journal(
        ('2026-12-14T10:00:00.000000+00:00', 4),
        ('2026-12-14T10:01:00.000000+00:00', 4),
        ('2026-12-14T10:02:00.000000+00:00', 5),
        ('2026-12-14T10:03:00.000000+00:00', 999),  # other generation: ignored
    ) + '2026-12-14T10:04:00+00:00 router[4242]: unrelated message\n'
    executor, files, _ = _harness(journal=journal)
    result = _snapshot(executor, files)
    assert result == {
        'version_id': 7,
        'engine': 'active',
        'capture': 'active',
        'rules': [
            {'name': 'system:dns-sniff', 'hits': 0, 'last_match': None},
            {'name': 'system:dns-hijack', 'hits': 0, 'last_match': None},
            {'name': 'system:sniff', 'hits': 0, 'last_match': None},
            {'name': 'system:route-options', 'hits': 0, 'last_match': None},
            {'name': 'rf', 'hits': 2, 'last_match': '2026-12-14T10:01:00+00:00'},
            {'name': 'ads', 'hits': 1, 'last_match': '2026-12-14T10:02:00+00:00'},
            {'name': 'system:subscriber-peers-reject', 'hits': 0, 'last_match': None},
            {'name': 'bypass:safe', 'hits': 0, 'last_match': None},
            {'name': 'tproxy:legacy', 'hits': 0, 'last_match': None},
        ],
        'sample_lines': 5,
        'error': None,
    }
    journal_argv = next(call for call in executor.calls if call and call[0] == 'journalctl')
    assert '-n' in journal_argv and '10000' in journal_argv
    assert '_PID=4242' in journal_argv
    assert '@1765700000.000000' in journal_argv
    assert '=> route' not in json.dumps(result)


def test_journal_failure_never_invents_zero_hits():
    executor, files, _ = _harness(journal_rc=1)
    result = _snapshot(executor, files)
    assert result['error'] == 'routing.journal_unavailable'
    assert result['sample_lines'] == 0
    assert result['rules']
    assert all(rule['hits'] is None and rule['last_match'] is None
               for rule in result['rules'])


def test_a_changed_artifact_refuses_to_label_hits():
    executor, files, applied = _harness()
    applied['route']['rules'].append({'action': 'sniff'})
    files.files['/etc/vs-router/applied/singbox.json'] = json.dumps(applied)
    result = _snapshot(executor, files)
    assert result['error'] == 'routing.rule_map_mismatch'
    assert result['rules'] == [] and result['sample_lines'] == 0


def test_missing_local_route_is_not_reported_as_active():
    executor, files, _ = _harness()
    executor.route = ''
    assert _snapshot(executor, files)['capture'] == 'partial'


def test_engine_and_capture_states_are_probed_from_the_host():
    executor, files, _ = _harness(active=False, failed=True, tables=(),
                                  rules='0:\tfrom all lookup local\n')
    result = _snapshot(executor, files)
    assert result['engine'] == 'failed'
    assert result['capture'] == 'inactive'

    executor, files, _ = _harness(is_active_rc=5)
    assert _snapshot(executor, files)['engine'] == 'unknown'

    # One gate answered, one did not: never claim a healthy contour.
    executor, files, _ = _harness(tables=(), rules=GOOD_RULES)
    assert _snapshot(executor, files)['capture'] == 'partial'

    executor, files, _ = _harness(rule_rc=1)
    assert _snapshot(executor, files)['capture'] == 'unknown'


def test_capture_is_inactive_when_the_applied_snapshot_does_not_require_it():
    version = _version()
    tproxy = version.configuration.tproxy
    version = version.model_copy(update={'configuration': version.configuration.model_copy(
        update={'tproxy': tproxy.model_copy(update={'enabled': False})})})
    executor, files, applied = _harness(version)
    result = _snapshot(executor, files)
    assert result['capture'] == 'inactive'
    assert result['version_id'] == 7


def test_missing_snapshot_is_a_short_error_not_a_traceback():
    executor, files, _ = _harness()
    del files.files['/etc/vs-router/applied/snapshot.json']
    result = _snapshot(executor, files)
    assert result == {'version_id': None, 'engine': 'active', 'capture': 'unknown',
                      'rules': [], 'sample_lines': 0,
                      'error': 'routing.snapshot_unavailable'}


def test_missing_pid_does_not_count_an_older_process():
    executor, files, _ = _harness(journal=_journal(
        ('2026-12-14T10:00:00+00:00', 4)), pid=0)
    result = _snapshot(executor, files)
    assert result['error'] == 'routing.pid_unavailable'
    assert all(r['hits'] is None for r in result['rules'])
    assert not any(cmd[0] == 'journalctl' for cmd in executor.calls)


@pytest.mark.parametrize('journal', ['', '-- No entries --\n', '2026-12-14T10:00:00+00:00 unrelated\n'])
def test_no_match_telemetry_is_not_a_zero_counter(journal):
    executor, files, _ = _harness(journal=journal)
    result = _snapshot(executor, files)
    assert result['error'] == 'routing.no_matches'
    assert all(r['hits'] is None for r in result['rules'])
