"""Firewall rules bind to an ingress interface, not an abstract zone."""
import json
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from vs_router.generators.nftables import generate_nftables
from vs_router.schema import Configuration, ConfigurationVersion

ROOT = Path(__file__).resolve().parents[1]


def test_rule_requires_an_assigned_ingress_interface():
    base = {
        "interfaces": [{"name": "eth0", "zone": "lan"}, {"name": "eth2"}],
        "firewall_rules": [{"name": "a", "ingress_interface": "eth2", "action": "pass"}],
    }
    with pytest.raises(ValueError, match="rule.ingress_interface"):
        Configuration.model_validate(base)
    base["firewall_rules"][0]["ingress_interface"] = "missing"
    with pytest.raises(ValueError, match="rule.ingress_interface"):
        Configuration.model_validate(base)
    base["firewall_rules"][0]["ingress_interface"] = "eth0"
    assert Configuration.model_validate(base).firewall_rules[0].ingress_interface == "eth0"


def test_rule_applies_only_to_its_interface_within_a_shared_zone():
    version = ConfigurationVersion.model_validate({"configuration": {
        "interfaces": [
            {"name": "eth1", "zone": "lan", "addresses": ["192.168.10.1/24"]},
            {"name": "eth2", "zone": "lan", "addresses": ["192.168.20.1/24"]},
        ],
        "firewall_rules": [
            {"name": "only_eth1", "ingress_interface": "eth1", "action": "pass", "order": 0},
        ],
    }})
    text = generate_nftables(version)
    lines = [line for line in text.splitlines() if 'comment "only_eth1"' in line]
    assert lines
    assert all('iifname "eth1"' in line for line in lines)
    assert not any('"eth2"' in line for line in lines)


def test_agent_upgrades_legacy_rollback_without_promoting_draft():
    from vs_router.agent.apply import APPLIED_DIR, CONFIRMED_DIR, ApplyEngine
    from vs_router.agent.daemon import make_handlers
    from test_agent_apply import FakeExecutor, FakeFS, snapshot

    fs = FakeFS()
    engine = ApplyEngine(filesystem=fs, executor=FakeExecutor())
    legacy = snapshot(144)
    legacy['configuration'] = {
        'interfaces': [{'name': name, 'zone': 'lan'} for name in ('eth1', 'eth2')],
        'firewall_rules': [{'name': 'office', 'ingress_zone': 'lan', 'action': 'pass'}],
    }
    applied = APPLIED_DIR / 'snapshot.json'
    confirmed = CONFIRMED_DIR / 'snapshot.json'
    files = {'nftables': 'unchanged rollback file'}
    fs.write(applied, json.dumps(legacy))
    fs.write(confirmed, json.dumps({'version_id': 144, 'version_snapshot': legacy, 'files': files}))
    make_handlers(engine, None)
    backup = json.loads(fs.read(confirmed))
    version = ConfigurationVersion.model_validate(backup['version_snapshot'])
    assert [r.ingress_interface for r in version.configuration.firewall_rules] == ['eth1', 'eth2']
    assert backup['files'] == files
    assert backup['version_snapshot'] == json.loads(fs.read(applied))
    # A pending apply may have a different live version. Never replace it with the backup.
    fs.write(applied, json.dumps(snapshot(145)))
    before = fs.files.copy()
    make_handlers(engine, None)
    assert fs.files == before


def test_rpc_apply_and_rollback_after_firewall_upgrade():
    from vs_router.agent import daemon
    from vs_router.agent.apply import APPLIED_DIR, CONFIRMED_DIR, ApplyEngine
    from vs_router.db import Base, ConfigurationRow
    from test_agent_apply import FakeExecutor, FakeFS
    from test_management import STATE, version

    fs = FakeFS()
    engine = ApplyEngine(filesystem=fs, executor=FakeExecutor(), management_provider=lambda: STATE,
                         panel_probe=lambda: True)
    old = version().model_dump(mode='json')
    old['id'] = 144
    assert engine.apply_version(old).status == 'confirmed'
    old['configuration']['firewall_rules'] = [
        {'name': 'office', 'ingress_zone': 'lan', 'action': 'pass'}]
    path = CONFIRMED_DIR / 'snapshot.json'
    backup = json.loads(fs.read(path))
    backup['version_snapshot'] = old
    fs.write(path, json.dumps(backup))
    fs.write(APPLIED_DIR / 'snapshot.json', json.dumps(old))
    database = sa.create_engine('sqlite://')
    Base.metadata.create_all(database)
    with sa.orm.Session(database) as db:
        db.add(ConfigurationRow(id=145, status='draft', configuration=version().configuration.model_dump(mode='json')))
        db.commit()
    handlers = daemon.make_handlers(engine, database)
    response = daemon.dispatch(json.dumps({
        'jsonrpc': '2.0', 'id': 1, 'method': 'apply_version',
        'params': {'version_id': 145, 'safe_mode': True},
    }).encode(), handlers)
    assert response.error is None
    assert response.result['status'] == 'pending'
    assert engine.rollback('test').status == 'rolled_back'
    restored = ConfigurationVersion.model_validate_json(fs.read(APPLIED_DIR / 'snapshot.json'))
    assert restored.id == 144
    assert restored.configuration.firewall_rules[0].ingress_interface == STATE.interface


def test_invalid_legacy_snapshot_does_not_partially_rewrite_rollback():
    from vs_router.agent.apply import APPLIED_DIR, CONFIRMED_DIR, ApplyEngine
    from test_agent_apply import FakeFS, snapshot

    fs = FakeFS()
    legacy = snapshot(144)
    legacy['configuration'] = {
        'interfaces': [{'name': 'eth1', 'zone': 'lan'}],
        'firewall_rules': [{'name': 'office', 'ingress_zone': 'lan', 'action': 'pass'}],
    }
    fs.write(CONFIRMED_DIR / 'snapshot.json', json.dumps({'version_snapshot': legacy}))
    legacy['configuration']['firewall_rules'][0]['action'] = 'invalid'
    fs.write(APPLIED_DIR / 'snapshot.json', json.dumps(legacy))
    before = fs.files.copy()
    with pytest.raises(ValueError, match='^firewall[.]snapshot_migration_failed$'):
        ApplyEngine(filesystem=fs).upgrade_firewall_snapshots()
    assert fs.files == before


def test_migration_expands_zone_rules_to_interfaces(tmp_path):
    url = f"sqlite:///{tmp_path / 'legacy.db'}"
    config = Config(str(ROOT / 'alembic.ini'))
    config.set_main_option('sqlalchemy.url', url)
    command.upgrade(config, '0006')
    engine = sa.create_engine(url)
    legacy = {
        'schema_version': 1,
        'interfaces': [
            {'name': 'eth0', 'type': 'physical', 'zone': 'wan'},
            {'name': 'eth1', 'type': 'physical', 'zone': 'lan'},
            {'name': 'eth2', 'type': 'physical', 'zone': 'lan'},
            {'name': 'eth3', 'type': 'physical'},
        ],
        'firewall_rules': [
            {'name': 'r_wan', 'ingress_zone': 'wan', 'action': 'pass', 'order': 0},
            {'name': 'r_lan', 'ingress_zone': 'lan', 'action': 'pass', 'order': 1},
            {'name': 'r_orphan', 'ingress_zone': 'guest', 'action': 'pass', 'order': 2},
            {'name': 'r_router', 'ingress_zone': 'router', 'action': 'pass', 'order': 3},
        ],
    }
    with engine.begin() as conn:
        conn.execute(sa.text(
            "insert into configuration_versions (id, status, configuration, created_at) "
            "values (1, 'draft', :c, '2026-01-01 00:00:00')"), {'c': json.dumps(legacy)})
    command.upgrade(config, '0007')
    with engine.connect() as conn:
        stored = conn.execute(sa.text(
            "select configuration from configuration_versions where id = 1")).scalar()
    rules = json.loads(stored)['firewall_rules']
    assert [(r['name'], r['ingress_interface']) for r in rules] == [
        ('r_wan', 'eth0'),
        ('r_lan', 'eth1'),
        ('r_lan_eth2', 'eth2'),
    ]
    assert all('ingress_zone' not in r for r in rules)
    assert len({r['name'] for r in rules}) == len(rules)

    command.downgrade(config, '0006')
    with engine.connect() as conn:
        restored = conn.execute(sa.text(
            "select configuration from configuration_versions where id = 1")).scalar()
    zones = {r['name']: r['ingress_zone']
             for r in json.loads(restored)['firewall_rules']}
    assert zones == {'r_wan': 'wan', 'r_lan': 'lan', 'r_lan_eth2': 'lan'}
