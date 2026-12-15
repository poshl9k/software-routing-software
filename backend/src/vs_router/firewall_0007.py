"""Frozen 0007 conversion shared by Alembic and agent-owned snapshots."""
import re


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


def upgrade_firewall_0007(data) -> bool:
    """Expand historical zone rules in place, preserving first-match order."""
    interfaces = data.get("interfaces") if isinstance(data, dict) else None
    rules = data.get("firewall_rules") if isinstance(data, dict) else None
    if not isinstance(interfaces, list) or not isinstance(rules, list):
        return False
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
        rule = dict(rule)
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
    return changed
