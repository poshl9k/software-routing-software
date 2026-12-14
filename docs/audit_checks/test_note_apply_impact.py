"""Offline characterization, not the desired contract. PYTHONPATH=backend/src:backend/tests."""
from types import SimpleNamespace

from test_apply_noop_phases import rig
from test_agent_apply import snapshot
from vs_router.agent.apply import APPLIED_DIR, FILES


def test_note_only_full_apply_calls_unrelated_adapters():
    engine, fs, _, _, _, validators = rig()
    calls = []
    engine.reload_commands = {name: lambda path, name=name: calls.append(name) for name in FILES}
    engine.ssh_controller = SimpleNamespace(close=lambda: calls.append('ssh.close'),
                                             activate=lambda data: calls.append('ssh.activate'))
    assert engine.apply_version(snapshot(1), validators=validators).status == 'confirmed'
    before = {name: fs.read(APPLIED_DIR / file) for name, file in FILES.items()}
    calls.clear()
    changed = snapshot(2)
    changed['configuration']['dhcp_client_notes'] = [{'mac': '02:00:00:00:00:01', 'note': 'audit'}]
    assert engine.apply_version(changed, validators=validators).status == 'confirmed'
    assert before == {name: fs.read(APPLIED_DIR / file) for name, file in FILES.items()}
    print('Identical artifacts; adapter calls:', ', '.join(calls))
    assert {'unbound', 'networkd', 'kea', 'caddy', 'ssh.close', 'ssh.activate'} <= set(calls)
