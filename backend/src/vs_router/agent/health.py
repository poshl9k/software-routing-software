"""Notice a capture contour that stopped serving — and try once to restore it.

The product is fail-closed by design: when the engine dies, a captured segment
loses its traffic instead of leaking it past the tunnel. That is the right
behaviour and the wrong silence. On the lab stand the engine was stopped for a
test and nothing anywhere said so; the segments simply went dark and the panel
answered 200 the whole time.

This checker runs from a timer, compares the applied configuration with what is
actually live (capture tables, the policy route, the engine unit, tunnel
handshakes), attempts one repair pass, and records the outcome. If a webhook is
configured (`VS_ROUTER_ALERT_WEBHOOK`) the finding is posted there as JSON; the
journal entry is written either way, so `journalctl -u vs-router-health` is the
minimum viable alerting on a box with no other channel.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

STATE_PATH = Path('/run/vs-router/health.json')
HANDSHAKE_LIMIT_SECONDS = 600
ENGINE_UNIT = 'vs-router-singbox'
#: Diagnostics never stream raw logs: one bounded, most-recent sample only.
JOURNAL_LIMIT = 10000
#: sing-box rule-match entry. Only the index is consumed; the message is not
#: returned, stored or logged anywhere in the response.
MATCH_RE = re.compile(r'router:\s*match\[(\d{1,5})\]')


def _output(result) -> str:
    value = getattr(result, 'stdout', '') or ''
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return value


def _active(executor, unit: str):
    """True/False from the unit state, ``None`` when systemd did not answer.

    ``is-active --quiet`` uses 3 for inactive and 4 for "no such unit"; anything
    else means systemd itself did not answer, which is not evidence about the
    engine.
    """
    result = executor.run(['systemctl', 'is-active', '--quiet', unit], 10)
    code = getattr(result, 'returncode', 1)
    if code == 0:
        return True
    if code in (3, 4):
        return False
    return None


def engine_state(executor) -> str:
    """active / inactive / failed / unknown, from systemd only."""
    active = _active(executor, ENGINE_UNIT)
    if active is True:
        return 'active'
    if active is None:
        return 'unknown'
    try:
        failed = executor.run(['systemctl', 'is-failed', '--quiet', ENGINE_UNIT], 10)
    except OSError:
        return 'inactive'
    return 'failed' if getattr(failed, 'returncode', 1) == 0 else 'inactive'


def capture_state(executor, required: bool) -> str:
    """Active / inactive / partial / unknown from the real capture gates.

    The two gates that actually carry captured traffic are the owned nft tables
    and the TPROXY policy route. An unverifiable probe is never reported as
    absent: a checker that cries wolf gets switched off (same rule as
    :func:`inspect`).
    """
    if not required:
        return 'inactive'
    from . import tproxy_apply
    from .policy_route import PolicyRouteLoader, _route_state
    from ..generators import marks

    present = tables(executor)
    tables_ok = (None if present is None else
                 not any(name not in present for name in tproxy_apply.owned_tables()))
    try:
        route_ok = PolicyRouteLoader(executor).present()
        if route_ok:
            table = str(marks.POLICY_ROUTES[0].table_id)
            probe = executor.run(['ip', '-4', 'route', 'show', 'table', table], 5)
            route_ok = None if probe.returncode else _route_state(_output(probe))
    except Exception:  # noqa: BLE001 - an unanswered probe is unverifiable
        route_ok = None
    states = (tables_ok, route_ok)
    if any(state is False for state in states):
        return 'inactive' if all(state is False for state in states) else 'partial'
    if any(state is None for state in states):
        return 'unknown'
    return 'active'


def _main_pid(executor) -> int | None:
    try:
        result = executor.run(['systemctl', 'show', '-p', 'MainPID', '--value', ENGINE_UNIT], 10)
    except OSError:
        return None
    if getattr(result, 'returncode', 1):
        return None
    value = _output(result).strip()
    return int(value) if value.isdecimal() and int(value) > 0 else None


def _journal(executor, since: str, pid: int) -> list[str] | None:
    """Latest at most ``JOURNAL_LIMIT`` records of the current engine process.

    ``None`` means journalctl did not answer; an empty list is a real, empty
    sample. The argv is built from fixed keywords plus one validated integer,
    so no operator-controlled text ever reaches a shell.
    """
    from .apply import ApplyError
    argv = ['journalctl', '-b', '--no-pager', '--quiet', '--utc', '-o', 'short-iso',
            '-u', ENGINE_UNIT, '--since', since, '-n', str(JOURNAL_LIMIT), f'_PID={pid}']
    try:
        result = executor.run(argv, 5)
    except (OSError, ApplyError):
        return None
    if getattr(result, 'returncode', 1):
        return None
    return _output(result).splitlines()


def _line_time(line: str) -> str | None:
    """ISO-8601 UTC timestamp of one journal record, when it carries one."""
    stamp = line.split(' ', 1)[0]
    try:
        parsed = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec='seconds')


def aggregate_matches(lines, names) -> tuple[dict, dict, int]:
    """Count ``router: match[N]`` indices and keep the newest timestamp per name.

    Only the index and the record's own time are read. No log text is retained
    in the result, and an out-of-range index (a log line from a different
    engine generation) is ignored rather than attributed to a wrong rule.
    """
    counts = {name: 0 for name in names}
    last: dict[str, str | None] = {name: None for name in names}
    scanned = 0
    for line in lines:
        if not line.strip() or line.startswith('-- '):
            continue
        scanned += 1
        found = MATCH_RE.search(line)
        if found is None:
            continue
        index = int(found.group(1))
        if index >= len(names):
            continue
        name = names[index]
        counts[name] += 1
        at = _line_time(line)
        if at is not None:
            last[name] = at
    return counts, last, scanned


def routing_snapshot(executor=None, filesystem=None, *, stat=None) -> dict:
    """Authenticated runtime routing summary; returns no configuration or secret.

    Rule names come from regenerating the *applied* snapshot and are accepted
    only when the regenerated ``route.rules`` equal the applied artifact: a
    generator that changed since apply, or a hand-edited artifact, must not
    silently mislabel hit counts. Every failure path returns a short code, not
    an exception or a raw log line.
    """
    from .apply import APPLIED_DIR, LocalFileSystem, SubprocessExecutor
    from ..schema import ConfigurationVersion
    from ..generators.singbox import generate_singbox
    from . import tproxy_apply

    executor = SubprocessExecutor() if executor is None else executor
    filesystem = LocalFileSystem() if filesystem is None else filesystem
    stat = os.stat if stat is None else stat
    result: dict = {'version_id': None, 'engine': engine_state(executor),
                    'capture': 'unknown', 'rules': [], 'sample_lines': 0, 'error': None}

    try:
        snapshot = json.loads(filesystem.read(APPLIED_DIR / 'snapshot.json'))
    except (OSError, ValueError, TypeError):
        result['error'] = 'routing.snapshot_unavailable'
        return result
    version_id = snapshot.get('id') if isinstance(snapshot, dict) else None
    if (isinstance(version_id, bool) or not isinstance(version_id, int)
            or version_id < 1):
        version_id = None
    result['version_id'] = version_id
    try:
        version = ConfigurationVersion.model_validate(
            snapshot, context={'skip_domain_validation': True})
    except Exception:  # noqa: BLE001 - an older/edited snapshot is not usable
        result['error'] = 'routing.snapshot_unavailable'
        return result

    result['capture'] = capture_state(executor, tproxy_apply.capture_required(version))

    artifact = APPLIED_DIR / 'singbox.json'
    try:
        applied_rules = json.loads(filesystem.read(artifact))['route']['rules']
        if not isinstance(applied_rules, list):
            raise ValueError('route.rules')
    except (OSError, ValueError, TypeError, KeyError):
        result['error'] = 'routing.applied_unavailable'
        return result

    names: list[str] = []
    try:
        generated = generate_singbox(version, rule_names=names)
    except Exception:  # noqa: BLE001 - generation must fail closed
        result['error'] = 'routing.snapshot_unavailable'
        return result
    if generated['route']['rules'] != applied_rules or len(names) != len(applied_rules):
        result['error'] = 'routing.rule_map_mismatch'
        return result

    try:
        since = f'@{stat(artifact).st_mtime:.6f}'
    except (OSError, ValueError, OverflowError):
        result['error'] = 'routing.applied_unavailable'
        return result

    result['rules'] = [{'name': n, 'hits': None, 'last_match': None} for n in names]
    pid = _main_pid(executor)
    if pid is None:
        result['error'] = 'routing.pid_unavailable'
        return result
    lines = _journal(executor, since, pid)
    if lines is None:
        result['error'] = 'routing.journal_unavailable'
        return result

    counts, last, scanned = aggregate_matches(lines, names)
    result['sample_lines'] = scanned
    if not any(counts.values()):
        result['error'] = 'routing.no_matches'
        return result
    result['rules'] = [{'name': n, 'hits': counts[n], 'last_match': last[n]}
                       for n in names]
    return result


def tables(executor):
    """Existing tables as ``"<family> <name>"``, or ``None`` when unverifiable.

    ``None`` and "no tables" are different answers: a missing `nft` binary or an
    unreadable ruleset is not evidence that the capture contour is gone, and a
    checker that cries wolf gets turned off.
    """
    result = executor.run(['nft', 'list', 'tables'], 15)
    if getattr(result, 'returncode', 1):
        return None
    found = set()
    for line in _output(result).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == 'table':
            found.add(f'{parts[1]} {parts[2]}')
    return found


def handshake_ages(executor, tunnel_interfaces) -> dict[str, int | None]:
    """Seconds since the last handshake per tunnel; None when the tool is silent."""
    ages: dict[str, int | None] = {}
    for interface, tool in tunnel_interfaces:
        result = executor.run([tool, 'show', interface, 'dump'], 10)
        if getattr(result, 'returncode', 1):
            ages[interface] = None
            continue
        lines = _output(result).splitlines()
        peer = lines[1] if len(lines) > 1 else ''
        # `wg/awg show <iface> dump` peer line:
        # pubkey, preshared, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive
        fields = peer.split(chr(9))
        try:
            stamp = int(fields[4]) if len(fields) > 4 else 0
        except ValueError:
            ages[interface] = None
            continue
        if not stamp:
            ages[interface] = None
            continue
        ages[interface] = max(0, int(datetime.now(timezone.utc).timestamp()) - stamp)
    return ages


def inspect(executor, capture_required: bool, tunnel_interfaces=()) -> list[dict]:
    """Findings that mean the applied configuration is not being served."""
    findings: list[dict] = []
    if capture_required:
        from . import tproxy_apply
        present = tables(executor)
        missing = ([name for name in tproxy_apply.owned_tables()
                    if name not in present]
                   if present is not None else [])
        if missing:
            findings.append({'code': 'health.capture_tables_missing',
                             'detail': ', '.join(sorted(missing))})
        elif present is not None:
            from .policy_route import PolicyRouteLoader
            # `None` means the probe could not answer: that is not a finding.
            if PolicyRouteLoader(executor).present() is False:
                findings.append({'code': 'health.capture_route_missing',
                                 'detail': 'ip rule fwmark 0x100 lookup 100'})
        if _active(executor, ENGINE_UNIT) is False:
            findings.append({'code': 'health.engine_inactive',
                             'detail': ENGINE_UNIT})
    for interface, age in handshake_ages(executor, tunnel_interfaces).items():
        if age is None:
            findings.append({'code': 'health.tunnel_no_handshake',
                             'detail': interface})
        elif age > HANDSHAKE_LIMIT_SECONDS:
            findings.append({'code': 'health.tunnel_handshake_stale',
                             'detail': f'{interface}: {age}s'})
    return findings


def repair(executor) -> list[str]:
    """One targeted restart pass; returns the actions that were taken.

    Only units and the policy route are touched: the readiness steps used at apply
    time also write unit files under /etc, which this checker must not need (it runs
    under ProtectSystem=strict). A repair that fails is simply another finding on the
    next tick.
    """
    done: list[str] = []
    from .policy_route import PolicyRouteLoader

    try:
        if PolicyRouteLoader(executor).present() is False:
            PolicyRouteLoader(executor).apply()
            done.append('policy')
    except Exception:  # noqa: BLE001
        return done
    for unit in ('vs-router-unbound-selected', 'vs-router-unbound-ordinary', ENGINE_UNIT):
        try:
            if _active(executor, unit) is False:
                executor.run(['systemctl', 'restart', unit], 60)
                done.append(unit)
        except Exception:  # noqa: BLE001
            return done
    return done


def _tunnels(configuration) -> list[tuple[str, str]]:
    return [(tunnel.interface, 'awg' if tunnel.protocol == 'awg' else 'wg')
            for tunnel in configuration.tunnels]


def _notify(payload: dict) -> bool:
    url = os.environ.get('VS_ROUTER_ALERT_WEBHOOK', '').strip()
    if not url:
        return False
    import urllib.request
    # No proxy: an alert must not depend on the egress path it is reporting about.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method='POST',
        headers={'Content-Type': 'application/json'})
    try:
        with opener.open(request, timeout=10):
            return True
    except OSError:
        return False


def main() -> int:
    from . import tproxy_apply
    from .apply import LocalFileSystem, SubprocessExecutor
    from ..schema import ConfigurationVersion

    executor, filesystem = SubprocessExecutor(), LocalFileSystem()
    try:
        snapshot = json.loads(Path('/etc/vs-router/applied/snapshot.json').read_text())
        configuration = ConfigurationVersion.model_validate(snapshot).configuration
    except (OSError, ValueError):
        return 0

    capture = tproxy_apply.capture_required(ConfigurationVersion.model_validate(snapshot))
    findings = inspect(executor, capture, _tunnels(configuration))
    repaired: list[str] = []
    if findings and capture:
        repaired = repair(executor)
        findings = inspect(executor, capture, _tunnels(configuration))
    payload = {
        'host': socket.gethostname(),
        'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'capture_required': capture,
        'findings': findings,
        'repaired': repaired,
    }
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(json.dumps(payload) + '\n')
    except OSError:
        pass
    if findings:
        for finding in findings:
            print(f'{finding["code"]}: {finding["detail"]}', file=sys.stderr)
        _notify(payload)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
