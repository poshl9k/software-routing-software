"""Routes that make a tunnel usable as a routing exit.

A tunnel exit is a sing-box outbound bound to the tunnel's own address, so the
kernel must send that traffic into the tunnel. The main table cannot carry a
second default — the tunnel would compete with the WAN for every packet on the
host — so each tunnel exit gets its own table, selected by the tunnel address,
exactly like an interface exit is selected by its WAN source address.

Without this the outbound dials ``10.66.66.10 -> 1.1.1.1:443`` and the packet
leaves through the WAN interface with the tunnel address as its source, where
nothing answers: `i/o timeout` in the engine log and a segment that silently
falls back to whatever the main table says.
"""
from __future__ import annotations

import json

from ..generators import marks

STATE_PATH = "/etc/vs-router/applied/tunnel-policy.json"
#: The kernel's built-in ``main`` rule has preference 32766. A selector placed
#: above it is never consulted when main carries a default route, so a fetch
#: bound to a tunnel address silently leaves through the WAN. Keep tunnel
#: selectors below main but after the capture policy (priority 100).
MAIN_TABLE_RULE_PRIORITY = 32766
RULE_PRIORITY_BASE = 32000


def plan(configuration) -> list[dict]:
    """Tables that make a source address reach its tunnel, in a stable order.

    Two kinds of source need a selector:

    * a tunnel exit with an explicit source address — a subscriber segment
      uses it as its outbound;
    * every client tunnel's own IPv4 address — the agent's source updater and
      the engine's ``download_detour`` may bind a remote download to a client
      tunnel that carries no subscriber exit at all. Without a selector such
      a bound socket falls through to the main default (WAN) with a tunnel
      source and the fetch times out.

    Only a client tunnel has a single local address to key on; a server tunnel
    is not a candidate and contributes no entry.
    """
    tunnels = {tunnel.name: tunnel.interface for tunnel in configuration.tunnels}
    wanted = set()
    exits = [rule.exit for rule in configuration.routing_rules]
    exits += [member for group in configuration.proxies.groups for member in group.exits]
    for exit_value in exits:
        if exit_value.kind != "tunnel" or not exit_value.source or not exit_value.name:
            continue
        interface = tunnels.get(exit_value.name)
        if interface:
            wanted.add((exit_value.source, interface))
    client_interfaces = {tunnel.interface for tunnel in configuration.tunnels
                         if tunnel.role == 'client' and tunnel.interface}
    for interface in configuration.interfaces:
        if interface.name not in client_interfaces:
            continue
        for address in interface.addresses:
            source = str(address).split('/', 1)[0]
            if ':' not in source:
                wanted.add((source, interface.name))
                break
    ordered = sorted(wanted)
    if len(ordered) > marks.POLICY_TABLE_LIMIT:
        raise ValueError("networkd.policy_table_exhausted")
    return [{"source": source, "interface": interface,
             "table": marks.TUNNEL_POLICY_TABLE_BASE + index,
             "priority": RULE_PRIORITY_BASE + index}
            for index, (source, interface) in enumerate(ordered)]


def _rules(executor) -> str:
    result = executor.run(["ip", "-4", "rule", "show"], 15)
    output = getattr(result, "stdout", "") or ""
    if isinstance(output, bytes):
        output = output.decode("utf-8", "replace")
    return output


def _parse_rules(live: str) -> set[tuple[int, str, int]]:
    """(priority, source, table) tuples from ``ip -4 rule show`` text.

    Unparsable lines are ignored: an executor that cannot answer is not a
    reason to delete or duplicate a selector.
    """
    parsed = set()
    for line in live.splitlines():
        preference, colon, rest = line.partition(':')
        if not colon or not preference.strip().isdigit():
            continue
        tokens = rest.split()
        try:
            source = tokens[tokens.index('from') + 1]
            table = int(tokens[tokens.index('lookup') + 1])
        except (ValueError, IndexError):
            continue
        parsed.add((int(preference.strip()), source, table))
    return parsed


def sync(executor, filesystem, entries, path=STATE_PATH) -> list[str]:
    """Install ``entries`` and retire every selector that is no longer wanted.

    Both the on-disk state and the live rule list are consulted: a selector
    left at the old 33000 preference (below the main default in precedence)
    must be removed even if the state file is missing or stale, otherwise the
    new, effective rule is never added and a tunnel-bound fetch still leaves
    through the WAN with a tunnel source.
    """
    try:
        previous = json.loads(filesystem.read(path))
    except (OSError, ValueError):
        previous = []
    if not isinstance(previous, list):
        previous = []
    wanted = {(entry["source"], int(entry["table"]), int(entry["priority"]))
              for entry in entries}
    present = _parse_rules(_rules(executor))
    obsolete = set()
    for item in previous:
        if not isinstance(item, dict):
            continue
        try:
            selector = (item["source"], int(item["table"]), int(item["priority"]))
        except (KeyError, TypeError, ValueError):
            continue
        if selector not in wanted:
            obsolete.add(selector)
    first_table = marks.TUNNEL_POLICY_TABLE_BASE
    last_table = first_table + marks.POLICY_TABLE_LIMIT
    for priority, source, table in present:
        if first_table <= table < last_table and (source, table, priority) not in wanted:
            obsolete.add((source, table, priority))
    changes = []
    for source, table, priority in sorted(obsolete):
        executor.run(["ip", "-4", "rule", "del", "from", source,
                      "lookup", str(table), "priority", str(priority)], 15)
        executor.run(["ip", "-4", "route", "flush", "table", str(table)], 15)
        changes.append(f"removed {source} -> table {table} priority {priority}")
    for entry in entries:
        executor.run(["ip", "-4", "route", "replace", "default", "dev", entry["interface"],
                      "table", str(entry["table"])], 15)
        selector = (int(entry["priority"]), entry["source"], int(entry["table"]))
        if selector not in present:
            executor.run(["ip", "-4", "rule", "add", "from", entry["source"],
                          "lookup", str(entry["table"]), "priority", str(entry["priority"])], 15)
            changes.append(f"added from {entry['source']} lookup {entry['table']} "
                           f"priority {entry['priority']}")
    filesystem.write(path, json.dumps(entries))
    return changes


def teardown(executor, filesystem, path=STATE_PATH) -> list[str]:
    """Remove every table this module installed (a configuration without tunnels)."""
    return sync(executor, filesystem, [], path=path)


def main() -> int:
    """Re-assert the tunnel tables from the applied snapshot.

    Runs as ExecStartPost of a tunnel unit: after a reboot the links come up in
    their own order, and the tables that make them usable as exits must exist
    again even though no apply happens at boot.
    """
    import sys

    from pathlib import Path

    from ..schema import ConfigurationVersion
    from .apply import LocalFileSystem, SubprocessExecutor

    try:
        snapshot = json.loads(Path('/etc/vs-router/applied/snapshot.json').read_text())
        configuration = ConfigurationVersion.model_validate(snapshot).configuration
    except (OSError, ValueError):
        return 0
    entries = plan(configuration)
    if not entries:
        return 0
    sync(SubprocessExecutor(), LocalFileSystem(), entries)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
