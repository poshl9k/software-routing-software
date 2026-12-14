"""Firewall rules bind to an ingress interface, not a zone.

The zone was only an interface grouping; rules that covered every interface of
a zone become one rule per interface (first keeps its name, the others get an
interface suffix so names stay unique). Rules whose zone has no interface, or
the reserved pseudo-zone `router`, are dropped because they could never pass
validation. `schema_version` stays 1: the rule shape changes, not the envelope.
"""
import json
import re

from alembic import op
import sqlalchemy as sa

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


def _unique_name(base, interface, used):
    clean = re.sub(r"[^A-Za-z0-9_]", "_", interface)
    stem = base[:max(1, 31 - len(clean) - 1)]
    candidate = f"{stem}_{clean}"
    attempt = 2
    while candidate in used or len(candidate) > 31:
        suffix = f"_{clean}_{attempt}"
        candidate = base[:max(1, 31 - len(suffix))] + suffix
        attempt += 1
    used.add(candidate)
    return candidate


def upgrade():
    bind = op.get_bind()
    for row_id, configuration in _rows(bind):
        data = _load(configuration)
        interfaces = data.get("interfaces") if isinstance(data, dict) else None
        rules = data.get("firewall_rules") if isinstance(data, dict) else None
        if not isinstance(interfaces, list) or not isinstance(rules, list):
            continue
        by_zone = {}
        for interface in interfaces:
            if isinstance(interface, dict) and interface.get("zone") and interface.get("name"):
                by_zone.setdefault(interface["zone"], []).append(interface["name"])
        used = {rule.get("name") for rule in rules
                if isinstance(rule, dict) and isinstance(rule.get("name"), str)
                and "ingress_zone" not in rule}
        migrated = []
        changed = False
        for rule in rules:
            if not isinstance(rule, dict):
                migrated.append(rule)
                continue
            if "ingress_zone" not in rule:
                migrated.append(rule)
                continue
            zone = rule.pop("ingress_zone")
            members = by_zone.get(zone, [])
            if not members:
                changed = True
                continue
            for index, interface in enumerate(members):
                item = dict(rule)
                item["ingress_interface"] = interface
                if index == 0:
                    used.add(item["name"])
                else:
                    item["name"] = _unique_name(item["name"], interface, used)
                migrated.append(item)
            changed = True
        if changed:
            data["firewall_rules"] = migrated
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
