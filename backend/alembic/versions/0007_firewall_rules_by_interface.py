"""Firewall rules bind to an ingress interface, not a zone.

The zone was only an interface grouping; rules that covered every interface of
a zone become one rule per interface (first keeps its name, the others get an
interface suffix so names stay unique). Rules whose zone has no interface, or
the reserved pseudo-zone `router`, are dropped because they could never pass
validation. `schema_version` stays 1: the rule shape changes, not the envelope.
"""
import json

from alembic import op
import sqlalchemy as sa

from vs_router.firewall_0007 import upgrade_firewall_0007

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def _load(value):
    return json.loads(value) if isinstance(value, str) else value


def _rows(bind):
    return bind.execute(sa.text(
        "select id, configuration from configuration_versions")).fetchall()


def _store(bind, row_id, data):
    bind.execute(sa.text(
        "update configuration_versions set configuration = :c where id = :i"),
        {"c": json.dumps(data, separators=(",", ":")), "i": row_id})


def upgrade():
    bind = op.get_bind()
    for row_id, configuration in _rows(bind):
        data = _load(configuration)
        if upgrade_firewall_0007(data):
            _store(bind, row_id, data)


def downgrade():
    bind = op.get_bind()
    for row_id, configuration in _rows(bind):
        data = _load(configuration)
        interfaces = data.get("interfaces") if isinstance(data, dict) else None
        rules = data.get("firewall_rules") if isinstance(data, dict) else None
        if not isinstance(interfaces, list) or not isinstance(rules, list):
            continue
        zones = {interface.get("name"): interface.get("zone")
                 for interface in interfaces if isinstance(interface, dict)}
        restored = []
        changed = False
        for rule in rules:
            if not isinstance(rule, dict) or "ingress_interface" not in rule:
                restored.append(rule)
                continue
            zone = zones.get(rule.pop("ingress_interface"))
            changed = True
            if not zone:
                continue
            restored.append({**rule, "ingress_zone": zone})
        if changed:
            data["firewall_rules"] = restored
            _store(bind, row_id, data)
