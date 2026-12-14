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
