"""Live service adapters; commands and HTTP transport are injectable."""
import base64
import configparser
import json
import logging
import queue
import re
import socket
import subprocess
import threading
from ipaddress import ip_address, ip_network
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, ProxyHandler, build_opener

from .apply import ApplyError, LocalFileSystem, SubprocessExecutor

MANIFEST = Path('/etc/vs-router/wireguard/manifest.json')
IFACE = re.compile(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}\Z')


def tunnel_interfaces(filesystem):
    """``{interface: protocol}`` for the tunnels the panel applied.

    One owner of this mapping: both the service status and the peer activity
    probe must agree on which interfaces the panel is responsible for.
    """
    try:
        manifest = json.loads(filesystem.read(MANIFEST))
        if not isinstance(manifest, dict):
            return {}
    except (OSError, ValueError, TypeError):
        return {}
    found = {}
    for name, entry in manifest.items():
        if (isinstance(name, str) and IFACE.fullmatch(name) and isinstance(entry, dict)
                and entry.get('protocol') in ('wg', 'awg')):
            found[name] = entry['protocol']
    return found


class ServiceStatus:
    """Read fixed systemd units only. No desired configuration is treated as health."""

    def __init__(self, executor=None, filesystem=None, clock=None):
        self.executor = executor if executor is not None else SubprocessExecutor()
        self.fs = filesystem if filesystem is not None else LocalFileSystem()
        self.clock = clock if clock is not None else lambda: datetime.now(timezone.utc)

    def _unit(self, name, unit, *, tunnel=False):
        try:
            result = self.executor.run(['systemctl', 'is-active', unit], 5)
            # is-active: 0=active, 3=inactive/failed, 4=unknown/not found.
            if result.returncode == 0:
                return {'name': name, 'state': 'running', 'detail': None}
            if result.returncode == 3 and not tunnel:
                return {'name': name, 'state': 'stopped', 'detail': 'Служба остановлена'}
            if tunnel:
                # A tunnel the agent runs in-kernel has no active unit at all:
                # `configure_kernel` creates the link itself, so systemd can
                # never answer for it. Probe the device instead of leaving the
                # row unknown forever; a userspace daemon removes its own TUN
                # device when it dies, so an existing device is a live tunnel.
                if self._device_serving(name.partition(':')[2]):
                    return {'name': name, 'state': 'running',
                            'detail': 'Туннель поднят в ядре'}
                return {'name': name, 'state': 'stopped',
                        'detail': 'Интерфейс туннеля не поднят'}
        except Exception:
            # A failed probe cannot establish that the process is running.
            pass
        return {'name': name, 'state': 'unknown', 'detail': 'Не удалось определить состояние службы'}

    def _device_serving(self, interface):
        """True when the applied tunnel's device exists and answers its tool.

        Read-only, and scoped to interfaces the panel itself applied (the same
        manifest owner the activity probe uses), so a hand-made device cannot
        be reported as a managed tunnel.
        """
        protocol = tunnel_interfaces(self.fs).get(interface)
        if protocol is None:
            return False
        try:
            if self.executor.run(['ip', 'link', 'show', 'dev', interface], 5).returncode:
                return False
            tool = 'awg' if protocol == 'awg' else 'wg'
            return self.executor.run([tool, 'show', interface], 5).returncode == 0
        except Exception:
            return False

    def __call__(self):
        from .singbox_service import SINGBOX_UNIT
        kea = self._unit('kea', 'kea-dhcp4-server.service')
        unbound = self._unit('unbound', 'unbound.service')
        selected = self._unit('unbound:selected', 'vs-router-unbound-selected.service')
        ordinary = self._unit('unbound:ordinary', 'vs-router-unbound-ordinary.service')
        # In the capture contour the plain unit is intentionally stopped: two
        # dedicated resolvers own the listeners. Report their live state under
        # the DNS row instead of showing a stopped service that still serves.
        if selected['state'] == 'running' or ordinary['state'] == 'running':
            unbound = {'name': 'unbound', 'state': 'running',
                       'detail': 'Активны split-резолверы перехвата'}
        services = [kea,
                    unbound,
                    self._unit('caddy', 'caddy.service'),
                    self._unit('tproxy', SINGBOX_UNIT),
                    {'name': 'ddns', 'state': 'unknown',
                     'detail': 'У DDNS нет отдельной службы'}]
        try:
            manifest = json.loads(self.fs.read(MANIFEST))
            if not isinstance(manifest, dict):
                manifest = {}
        except (OSError, ValueError, TypeError):
            manifest = {}
        for iface, entry in sorted(manifest.items()):
            if (not isinstance(iface, str) or not IFACE.fullmatch(iface)
                    or not isinstance(entry, dict) or entry.get('protocol') not in ('wg', 'awg')):
                continue
            unit = f"vs-router-{entry['protocol']}@{iface}.service"
            services.append(self._unit(f'tunnel:{iface}', unit, tunnel=True))
        return {'generated_at': self.clock().isoformat(), 'services': services}


class TunnelActivity:
    """Latest handshake per peer, read from the live tunnel device.

    Read-only. A peer that never handshaked reads as 0, and the panel must show
    it as such rather than implying an idle tunnel is healthy.
    """

    def __init__(self, executor=None, filesystem=None):
        self.executor = executor if executor is not None else SubprocessExecutor()
        self.fs = filesystem if filesystem is not None else LocalFileSystem()

    def peers(self, interface, protocol):
        """``[{public_key, latest_handshake, rx_bytes, tx_bytes}, …]``."""
        tool = 'awg' if protocol == 'awg' else 'wg'
        try:
            result = self.executor.run([tool, 'show', interface, 'dump'], 10)
        except Exception:
            return []
        if result.returncode:
            return []
        peers = []
        # The first line describes the interface itself; peers follow it.
        for line in (result.stdout or '').strip().splitlines()[1:]:
            fields = line.split()
            if len(fields) < 8:
                continue
            try:
                peers.append({'public_key': fields[0],
                              'latest_handshake': int(fields[4]),
                              'rx_bytes': int(fields[5]),
                              'tx_bytes': int(fields[6])})
            except ValueError:
                continue
        return peers

    def __call__(self):
        return {iface: self.peers(iface, protocol)
                for iface, protocol in sorted(tunnel_interfaces(self.fs).items())}


class TunnelPeers:
    """Program one tunnel's peers onto its running device, outside the apply cycle.

    Adding or removing a client is additive and reversible, and the stored
    configuration carries it for the next apply, so it needs no whole-config
    transaction. Only interfaces the panel itself applied are touched (the same
    manifest the status and activity probes own); a tunnel that is not applied
    answers ``tunnel.not_applied`` and the change waits for the next apply.
    """

    def __init__(self, executor=None, filesystem=None,
                 config_dir=Path('/etc/vs-router/wireguard')):
        self.executor = executor if executor is not None else SubprocessExecutor()
        self.fs = filesystem if filesystem is not None else LocalFileSystem()
        self.config_dir = config_dir

    def _run(self, argv):
        try:
            result = self.executor.run(argv, 15)
        except subprocess.TimeoutExpired as exc:
            raise ApplyError('agent.command_timeout') from exc
        if result.returncode:
            raise ApplyError('tunnel.peer_failed')

    def current(self, tool, interface):
        """Public keys of the peers the live device currently carries."""
        try:
            result = self.executor.run([tool, 'show', interface, 'dump'], 15)
        except (subprocess.TimeoutExpired, OSError):
            return None
        if result.returncode:
            return None
        output = getattr(result, 'stdout', b'') or b''
        if isinstance(output, bytes):
            output = output.decode('utf-8', 'replace')
        # The first dump line describes the interface itself; peers follow it.
        return [line.split()[0] for line in output.strip().splitlines()[1:] if line.split()]

    def sync(self, interface, peers):
        """Make the device's peer set match ``peers``; returns what changed.

        ``peers`` items are ``{public_key, allowed_ips, preshared_key}``. The
        preshared key never enters argv: it is written to a root-only file and
        removed as soon as the device has read it.
        """
        protocol = tunnel_interfaces(self.fs).get(interface)
        if protocol is None:
            raise ApplyError('tunnel.not_applied')
        tool = 'awg' if protocol == 'awg' else 'wg'
        live = self.current(tool, interface)
        if live is None:
            raise ApplyError('tunnel.peer_failed')
        wanted = {peer['public_key']: peer for peer in peers}
        added, unchanged = [], []
        for key, peer in wanted.items():
            # An empty AllowedIPs is a setconf parse error on the next reload;
            # the panel materializes addresses, and an API client that skipped
            # it must not silently break the tunnel.
            try:
                for value in peer['allowed_ips']:
                    ip_network(value)
            except ValueError:
                raise ApplyError('tunnel.peer_allowed_ips_invalid') from None
            addresses = ','.join(peer['allowed_ips'])
            if not addresses:
                raise ApplyError('tunnel.peer_allowed_ips_required')
            command = [tool, 'set', interface, 'peer', key, 'allowed-ips', addresses]
            secret = peer.get('preshared_key')
            path = None
            if secret:
                path = self.config_dir / 'peer-preshared-key.tmp'
                self.fs.write(path, secret)
                command += ['preshared-key', str(path)]
            try:
                self._run(command)
            finally:
                if path is not None:
                    self.fs.remove(path)
            (unchanged if key in live else added).append(key)
        removed = []
        for key in live:
            if key in wanted:
                continue
            self._run([tool, 'set', interface, 'peer', key, 'remove'])
            removed.append(key)
        return {'added': added, 'removed': removed, 'unchanged': unchanged}


def checked(executor, argv):
    try:
        result = executor.run(argv, 15)
    except subprocess.TimeoutExpired as exc:
        raise ApplyError('agent.command_timeout') from exc
    if result.returncode:
        raise ApplyError('agent.reload_failed')


def delete_tunnel_route(executor, argv):
    """Ignore only iproute2's absent-route response, not other delete failures."""
    try:
        result = executor.run(argv, 15)
    except subprocess.TimeoutExpired as exc:
        raise ApplyError('agent.command_timeout') from exc
    if result.returncode == 0:
        return
    stderr = getattr(result, 'stderr', b'') or b''
    if isinstance(stderr, bytes):
        stderr = stderr.decode('utf-8', 'replace')
    if result.returncode == 2 and stderr.strip() == 'RTNETLINK answers: No such process':
        return
    raise ApplyError('agent.reload_failed')


class NftApply:
    def __init__(self, executor=None):
        self.executor = executor or SubprocessExecutor()

    def __call__(self, path):
        # Generated file destroys only our table and recreates it in one transaction.
        checked(self.executor, ['nft', '-f', str(path)])


class UnboundReloader:
    def __init__(self, executor=None, filesystem=None,
                 include_path=Path('/etc/unbound/unbound.conf.d/vs-router.conf'),
                 config_path=Path('/etc/unbound/unbound.conf')):
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        self.include_path = include_path
        self.config_path = config_path

    def __call__(self, path):
        self.fs.write(self.include_path, f'include: "{path}"\n')
        # HUP rereads configuration after Unbound has dropped privileges, but it
        # cannot change listening interfaces/ports: those options are only honored
        # on a full restart. Restart whenever the include changes so the applied
        # config actually takes effect (a reload silently kept the old listeners).
        checked(self.executor, ['chmod', '0644', str(path), str(self.include_path)])
        checked(self.executor, ['unbound-checkconf', str(self.config_path)])
        if self.executor.run(['systemctl', 'is-active', '--quiet', 'unbound'], 15).returncode:
            checked(self.executor, ['systemctl', 'start', 'unbound'])
            return
        checked(self.executor, ['systemctl', 'restart', 'unbound'])


class KeaReloader:
    def __init__(self, executor=None, filesystem=None, http_client=None,
                 config_path=Path('/etc/kea/kea-dhcp4.conf'),
                 password_path=Path('/etc/kea/kea-api-password'),
                 allow_restart=True):
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        # Do not send localhost credentials through environment-configured proxies.
        self.http_client = http_client or build_opener(ProxyHandler({})).open
        self.config_path = config_path
        self.password_path = password_path
        # The general apply still repairs an old seed config that started
        # without its control socket. A narrow hot edit must never restart Kea:
        # it cannot prove that a restart is safe for current leases/clients,
        # so it refuses instead (docs/router-hot-edit-contract.md).
        self.allow_restart = allow_restart

    def __call__(self, path):
        try:
            password = self.fs.read(self.password_path).rstrip('\r\n')
        except OSError as exc:
            # A missing credential file is an installation gap, not a reload
            # failure; it used to escape as a bare agent.apply_failed.
            raise ApplyError('kea.api_password_missing') from exc
        if not password:
            raise ApplyError('kea.api_password_missing')
        token = base64.b64encode(f'kea-api:{password}'.encode()).decode()
        request = Request('http://127.0.0.1:8000/',
                          data=json.dumps({'command': 'config-reload', 'service': ['dhcp4']}).encode(),
                          headers={'Content-Type': 'application/json', 'Authorization': f'Basic {token}'},
                          method='POST')

        def reload():
            try:
                with self.http_client(request, timeout=15) as response:
                    if response.status != 200:
                        raise ApplyError('agent.reload_failed')
                    return json.load(response)
            except (OSError, URLError, ValueError) as exc:
                raise ApplyError('agent.reload_failed') from exc

        def succeeded(result):
            return (isinstance(result, list) and len(result) == 1
                    and isinstance(result[0], dict)
                    and type(result[0].get('result')) is int
                    and result[0]['result'] == 0)

        if not self.allow_restart:
            # Prove the control channel works *before* writing anything: a
            # narrow edit must leave both file and live process untouched when
            # Kea cannot accept config-reload (no silent restart fallback).
            probe = Request('http://127.0.0.1:8000/',
                            data=json.dumps({'command': 'config-get'}).encode(),
                            headers={'Content-Type': 'application/json',
                                     'Authorization': f'Basic {token}'},
                            method='POST')
            try:
                with self.http_client(probe, timeout=15) as response:
                    if response.status != 200 or not succeeded(json.load(response)):
                        raise ApplyError('kea.reload_unsupported')
            except (OSError, URLError, ValueError) as exc:
                raise ApplyError('kea.reload_unsupported') from exc

        # Debian runs DHCPv4 as _kea; directory /etc/kea remains restricted.
        self.fs.write(self.config_path, self.fs.read(path))
        checked(self.executor, ['chmod', '0644', str(self.config_path)])
        result = reload()
        if succeeded(result):
            return
        # An older seed config started DHCP without its Unix control socket. The
        # first panel config already contains the socket, but config-reload cannot
        # reach the old process to activate it. A general apply restarts once;
        # a narrow hot edit never does (it refused above before any write).
        text = result[0].get('text', '') if (isinstance(result, list) and len(result) == 1
                                             and isinstance(result[0], dict)) else ''
        if self.allow_restart and isinstance(text, str) and 'unable to forward command' in text:
            checked(self.executor, ['systemctl', 'restart', 'kea-dhcp4-server'])
            if succeeded(reload()):
                return
        raise ApplyError('agent.reload_failed')


def host_supports_ipvlan() -> bool:
    """Whether the installed networkd knows the IPVLAN= parent directive.

    The parser key is spelled IPVLAN with an upper-case V; the product used
    to emit IPvLAN=, which networkd logs as "Unknown key" and silently
    ignores, leaving the child unattached. Reading the binary is a local,
    side-effect-free probe; man pages may be absent.
    """
    for path in ('/usr/lib/systemd/systemd-networkd',
                 '/lib/systemd/systemd-networkd',
                 '/usr/libexec/systemd/systemd-networkd'):
        try:
            data = Path(path).read_bytes()
        except OSError:
            continue
        if b'Network.IPVLAN' in data and b'IPVLAN.Mode' in data:
            return True
    return False


def _netdev_spec(content):
    """``(kind, vlan_id)`` declared by a .netdev file; absent values are None."""
    # networkd files legitimately repeat keys such as Address=. The strict
    # default raises DuplicateOptionError and stalls the apply before
    # networkd is ever reloaded.
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(content)
    return (parser.get('NetDev', 'Kind', fallback=None),
            parser.getint('VLAN', 'Id', fallback=None))


def _declared_parent(files, name):
    """Parent whose .network attaches ``name`` via VLAN=/IPVLAN=/MACVLAN=."""
    for filename, content in files.items():
        if not filename.endswith('.network'):
            continue
        # networkd files legitimately repeat keys such as Address=. The strict
        # default raises DuplicateOptionError and stalls the apply before
        # networkd is ever reloaded.
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(content)
        # A stacked virtual link can be declared by VLAN=, IPVLAN= or
        # MACVLAN= in the parent's .network. All repeat legally. The old
        # IPvLAN= spelling is still read so pre-fix bundles can be rolled back.
        if any(name in parser.get('Network', key, fallback='').split()
               for key in ('VLAN', 'IPVLAN', 'IPvLAN', 'MACVLAN')):
            return parser.get('Match', 'Name', fallback=None)
    return None


class NetworkdReloader:
    """Install owned files and reload networkd; retain ownership across failures.

    Only files recorded in our manifest are removed. networkctl reload applies
    changed .network files but does not delete existing virtual kernel devices
    when their .netdev disappears; device teardown is outside this adapter.
    A live netdev whose kind/VID/parent disagrees with the incoming bundle is
    removed first: networkd cannot recreate a netdev under an occupied name.
    """
    def __init__(self, executor=None, filesystem=None,
                 network_dir=Path('/etc/systemd/network'),
                 manifest_path=Path('/etc/vs-router/networkd-manifest.conf'),
                 attempts=50, sleep=None):
        import time
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        self.network_dir = network_dir
        self.manifest_path = manifest_path
        self.attempts = attempts
        self.sleep = sleep or time.sleep

    def _link_state(self, interface):
        """Actual kind/VLAN/parent of a live netdev, or None when unknown."""
        result = self.executor.run(
            ['ip', '-j', '-d', 'link', 'show', 'dev', interface], 15)
        if result.returncode:
            return None
        try:
            links = json.loads(getattr(result, 'stdout', '') or '')
        except (TypeError, ValueError):
            return None
        if not isinstance(links, list) or len(links) != 1 or not isinstance(links[0], dict):
            return None
        link = links[0]
        info = link.get('linkinfo')
        if not isinstance(info, dict):
            return None
        data = info.get('info_data')
        if not isinstance(data, dict):
            data = {}
        return {'kind': info.get('info_kind'), 'vlan_id': data.get('id'),
                'parent': link.get('link')}

    def _expected_link(self, interface, files):
        """Kind, VLAN id and parent declared by the incoming netdev bundle."""
        kind, vlan_id = _netdev_spec(files[f'10-vs-router-{interface}.netdev'])
        parent = (_declared_parent(files, interface)
                  if kind in ('vlan', 'ipvlan', 'macvlan') else None)
        return kind, vlan_id, parent

    @staticmethod
    def _stale(state, kind, vlan_id, parent):
        if state is None or not kind:
            return False
        mismatch = state['kind'] != kind
        if kind in ('vlan', 'ipvlan', 'macvlan'):
            mismatch |= vlan_id is not None and state['vlan_id'] != vlan_id
            mismatch |= parent is not None and state['parent'] != parent
        return mismatch

    def _reconcile_virtual_link(self, interface, files):
        """Drop a same-named link left by an older config. networkd cannot
        recreate a netdev while its name is taken by a different VID/kind.
        """
        kind, vlan_id, parent = self._expected_link(interface, files)
        if self._stale(self._link_state(interface), kind, vlan_id, parent):
            checked(self.executor, ['ip', 'link', 'del', interface])

    def __call__(self, path):
        from ..generators.networkd import deserialize_networkd, serialize_networkd

        try:
            files = deserialize_networkd(self.fs.read(path))
            try:
                previous = deserialize_networkd(self.fs.read(self.manifest_path))
            except FileNotFoundError:
                previous = {}
        except ValueError as exc:
            raise ApplyError('agent.reload_failed') from exc
        if (not host_supports_ipvlan()
                and any('Kind=ipvlan' in content for content in files.values())):
            raise ApplyError('agent.ipvlan_unsupported')
        # Journal the union first: interrupted writes remain discoverable on rollback.
        self.fs.write(self.manifest_path, serialize_networkd(previous | files))
        for name, content in files.items():
            destination = self.network_dir / name
            self.fs.write(destination, content)
            checked(self.executor, ['chmod', '0644', str(destination)])
        for name in sorted(previous.keys() - files.keys()):
            self.fs.remove(self.network_dir / name)
        # The kernel allows a single rx_handler per parent, so MACVLAN and
        # IPvLAN children cannot coexist on one link ("Device is already in
        # use"). When a version changes a parent from one kind to the other,
        # drop its old children before the reload even if their names changed.
        new_virtual = {
            name.removeprefix('10-vs-router-').removesuffix('.netdev'): _netdev_spec(content)
            for name, content in files.items() if name.endswith('.netdev')}
        for name, content in previous.items():
            if not name.endswith('.netdev'):
                continue
            old_interface = name.removeprefix('10-vs-router-').removesuffix('.netdev')
            old_kind, _ = _netdev_spec(content)
            if (old_kind not in ('ipvlan', 'macvlan')
                    or old_interface in new_virtual
                    or self._link_state(old_interface) is None):
                continue
            old_parent = _declared_parent(previous, old_interface)
            if old_parent is None:
                continue
            if any(kind in ('ipvlan', 'macvlan') and kind != old_kind
                   and _declared_parent(files, new_interface) == old_parent
                   for new_interface, (kind, _) in new_virtual.items()):
                checked(self.executor, ['ip', 'link', 'del', old_interface])
        virtual_links = sorted(name.removeprefix('10-vs-router-').removesuffix('.netdev')
                               for name in files if name.endswith('.netdev'))
        # A stale netdev keeps its name occupied, so networkd silently skips
        # creation and the old VID stays on the wire. Drop it after the files
        # are installed and before the reload can recreate the link.
        for interface in virtual_links:
            self._reconcile_virtual_link(interface, files)
        # networkd may be absent on non-networkd hosts (lab/other init):
        # files are still installed; reload failure must not roll back apply.
        active = self.executor.run(
            ['systemctl', 'is-active', '--quiet', 'systemd-networkd'], 15)
        if active.returncode == 0:
            checked(self.executor, ['networkctl', 'reload'])
        else:
            self.executor.run(['systemctl', 'restart', 'systemd-networkd'], 15)
        # networkctl reload returns before newly declared .netdev links appear.
        # Later phases (notably Kea) validate/bind those names immediately, so
        # wait for the kernel objects rather than racing networkd's async create.
        for interface in virtual_links:
            for attempt in range(self.attempts):
                if not self.executor.run(['ip', 'link', 'show', 'dev', interface], 15).returncode:
                    break
                if attempt + 1 < self.attempts:
                    self.sleep(0.1)
            else:
                raise ApplyError('agent.reload_failed')
        # Verification closes the loop: a link that survived with the old
        # VID must fail the apply instead of being confirmed on the wire.
        for interface in virtual_links:
            kind, vlan_id, parent = self._expected_link(interface, files)
            if self._stale(self._link_state(interface), kind, vlan_id, parent):
                raise ApplyError('agent.reload_failed')
        self.fs.write(self.manifest_path, serialize_networkd(files))


class PPPoEReloader:
    """Install owned pppd files and reconcile fixed template units."""

    def __init__(self, executor=None, filesystem=None, manifest_path=Path('/etc/vs-router/pppoe-manifest.json')):
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        self.manifest_path = manifest_path

    def __call__(self, path):
        from .pppoe_apply import interfaces
        files, names = interfaces(self.fs.read(path))
        try:
            previous, old_names = interfaces(self.fs.read(self.manifest_path))
        except FileNotFoundError:
            previous, old_names = {}, []
        # The union survives an interrupted install and makes cleanup retryable.
        self.fs.write(self.manifest_path, json.dumps(previous | files, sort_keys=True))
        changed = set(old_names) ^ set(names)
        if any(previous.get(secret) != files.get(secret) for secret in
               ('/etc/ppp/chap-secrets', '/etc/ppp/pap-secrets')):
            changed.update(set(old_names) & set(names))
        changed.update(name for name in set(old_names) & set(names)
                       if previous.get(f'/etc/ppp/peers/vs-router-{name}') !=
                       files.get(f'/etc/ppp/peers/vs-router-{name}'))
        for name in sorted(set(old_names) & changed):
            checked(self.executor, ['systemctl', 'stop', f'vs-router-pppoe@{name}.service'])
        for filename, content in files.items():
            target = Path(filename)
            self.fs.write(target, content)
            checked(self.executor, ['chown', 'root:root', str(target)])
            checked(self.executor, ['chmod', '0600', str(target)])
        for name in names:
            unit = f'vs-router-pppoe@{name}.service'
            if name in changed or self.executor.run(
                    ['systemctl', 'is-active', '--quiet', unit], 15).returncode:
                checked(self.executor, ['systemctl', 'start', unit])
        for filename in previous.keys() - files.keys():
            self.fs.remove(Path(filename))
        self.fs.write(self.manifest_path, json.dumps(files, sort_keys=True))


class WireGuardReloader:
    """Install private bundles, then configure devices after readiness.

    Both protocols prefer their in-kernel implementation when the host
    provides it and fall back to the pinned userspace daemon otherwise, so one
    install works across kernels with and without native support. Neither
    binary starts while its module is loaded, which is exactly when the kernel
    path is the correct one.
    """
    def __init__(self, executor=None, filesystem=None,
                 config_dir=Path('/etc/vs-router/wireguard'), sleep=None,
                 kernel_probe=None, dns_servers=()):
        import time
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        self.config_dir = config_dir
        self.sleep = sleep or time.sleep
        self.kernel_probe = kernel_probe or self.probe_kernel_wireguard
        # Endpoint names are resolved with the host resolver first. A router
        # whose management link has no DHCP often has no resolver at all, and
        # then every tunnel apply failed with wireguard.endpoint_unresolved even
        # though the panel is configured with resolvers it trusts.
        self.dns_servers = tuple(dns_servers)

    @staticmethod
    def probe_kernel_wireguard(executor, protocol='wg'):
        """Ask the kernel for the link type directly; a probe link is never kept."""
        kind = 'wireguard' if protocol == 'wg' else 'amneziawg'
        probe = 'vsrwprobe0'
        executor.run(['ip', 'link', 'del', probe], 15)
        if executor.run(['ip', 'link', 'add', probe, 'type', kind], 15).returncode:
            return False
        executor.run(['ip', 'link', 'del', probe], 15)
        return True

    def backend(self, protocol):
        """'kernel' or 'userspace' for one tunnel, decided by the running kernel."""
        return 'kernel' if self.kernel_probe(self.executor, protocol) else 'userspace'

    def install(self, path):
        from ..generators.wireguard import deserialize_wireguard
        import re
        files = deserialize_wireguard(self.fs.read(path))
        manifest = json.loads(files['manifest.json'])
        for iface, entry in manifest.items():
            if (not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', iface)
                    or entry['protocol'] not in ('wg', 'awg') or entry['file'] not in files):
                raise ValueError('wireguard.invalid_manifest')
        try:
            previous = json.loads(self.fs.read(self.config_dir / 'manifest.json'))
        except FileNotFoundError:
            previous = {}
        try:
            owned = json.loads(self.fs.read(self.config_dir / 'owned.json'))
        except FileNotFoundError:
            owned = []
        # Record ownership before writes so a failed apply cannot strand exports.
        self.fs.write(self.config_dir / 'owned.json', json.dumps(sorted(set(owned) | set(files))))
        for name in set(owned) - set(files):
            self.fs.remove(self.config_dir / name)
        for name, content in files.items():
            if name != 'manifest.json':
                self.fs.write(self.config_dir / name, content)
        self.fs.write(self.config_dir / 'owned.json', json.dumps(sorted(files)))
        return files, manifest, previous

    def __call__(self, path):
        files, manifest, previous = self.install(path)
        # Keep union ownership across partial failures, including first application.
        self.fs.write(self.config_dir / 'manifest.json', json.dumps(previous | manifest))
        # Resolve client endpoints before any routing mutation: once a tunnel's
        # default route is up it captures the resolver, so a later lookup would
        # hang. Baking the address into each generated config makes the unit's
        # ExecStartPost and the configure() below resolve nothing.
        resolved: dict = {}
        for iface, entry in manifest.items():
            resolved[iface] = self.endpoint_address(entry)
            if entry.get('uplink') and resolved[iface] is not None:
                # Persisted in the on-disk manifest so a later version that
                # drops the tunnel (or the uplink) can still retire its route.
                entry['endpoint_ip'] = str(resolved[iface])
        self.reconcile_transport(previous, manifest, resolved)
        for iface, old in previous.items():
            new = manifest.get(iface)
            if new is None or old['protocol'] != new['protocol']:
                checked(self.executor, ['systemctl', 'disable', '--now', f'vs-router-{old["protocol"]}@{iface}.service'])
                # A userspace daemon destroys its TUN device when it stops, but an
                # in-kernel link (`ip link add ... type wireguard`) has no unit to
                # stop and survives the removed manifest entry with its addresses
                # and routes, so the deleted tunnel keeps running. Delete the link
                # explicitly; a device the daemon already removed fails the call,
                # which is not an error.
                self.executor.run(['ip', 'link', 'del', iface], 15)
            elif new:
                for route in sorted(set(old['routes']) - set(new['routes'])):
                    delete_tunnel_route(self.executor, self.route('del', route, iface))
                for address in sorted(set(old['addresses']) - set(new['addresses'])):
                    checked(self.executor, ['ip', 'addr', 'del', address, 'dev', iface])
                # A kernel link replaces a userspace device: retire the daemon
                # first, it refuses to start while its module is loaded.
                if self.backend(old['protocol']) == 'kernel':
                    self.executor.run(
                        ['systemctl', 'disable', '--now', f'vs-router-{old["protocol"]}@{iface}.service'], 15)
        for iface, entry in manifest.items():
            protocol = entry['protocol']
            if self.backend(protocol) == 'kernel':
                self.configure_kernel(iface, entry)
                continue
            unit = f'vs-router-{protocol}@{iface}.service'
            checked(self.executor, ['systemctl', 'enable', unit])
            present = self.executor.run(['ip', 'link', 'show', 'dev', iface], 15).returncode == 0
            alive = self.executor.run(['systemctl', 'is-active', '--quiet', unit], 15).returncode == 0
            if not (present and alive):
                checked(self.executor, ['systemctl', 'restart', unit])
                for attempt in range(50):
                    if self.executor.run([protocol, 'show', iface], 15).returncode == 0:
                        break
                    self.sleep(0.1)
                else:
                    raise ApplyError('agent.reload_failed')
            self.configure(iface, entry, protocol)
        for entry in previous.values():
            if entry['file'] not in files:
                self.fs.remove(self.config_dir / entry['file'])
        # Round-tripped through the parsed manifest: `endpoint_ip` records the
        # address this apply resolved, which the raw generator output lacks.
        self.fs.write(self.config_dir / 'manifest.json',
                      json.dumps(manifest, sort_keys=True, indent=2) + '\n')

    @staticmethod
    def _dns_query(server, host, qtype=1, timeout=2, port=53):
        """One UDP A/AAAA query, parsed without a DNS library.

        The agent ships no resolver dependency, and the panel already trusts the
        servers it configures for its own clients — asking them is the honest
        fallback when the host has no /etc/resolv.conf worth using.
        """
        import random
        import struct
        ident = random.randrange(0, 0x10000)
        packet = struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 0)
        for label in host.rstrip('.').split('.'):
            if not label or len(label) > 63:
                return []
            packet += bytes([len(label)]) + label.encode('ascii', 'replace')
        packet += bytes([0]) + struct.pack('!HH', qtype, 1)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(packet, (str(server), port))
                data, _ = sock.recvfrom(2048)
        except (OSError, ValueError):
            return []
        if len(data) < 12:
            return []
        _, flags, questions, answers, _, _ = struct.unpack('!HHHHHH', data[:12])
        if flags & 0x000F or not answers:
            return []
        offset = 12
        for _ in range(questions):
            while offset < len(data) and data[offset]:
                offset += data[offset] + 1
            offset += 5
            if offset > len(data):
                return []
        found = []
        for _ in range(answers):
            if offset + 12 > len(data):
                break
            if data[offset] & 0xC0 == 0xC0:
                offset += 2
            else:
                while offset < len(data) and data[offset]:
                    offset += data[offset] + 1
                offset += 1
            if offset + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack('!HHIH', data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlen]
            offset += rdlen
            if rtype == 1 and rdlen == 4:
                found.append(ip_address('.'.join(str(byte) for byte in rdata)))
            elif rtype == 28 and rdlen == 16:
                found.append(ip_address(rdata))
        return found

    def resolve_endpoint(self, host):
        """Bound libc DNS resolution without waiting for a stuck resolver thread.

        Falls back to the resolvers the panel configures for its own clients: a
        management link without DHCP leaves the host with no resolver at all, and
        failing there is an installation detail leaking into the product.
        """
        try:
            return [ip_address(host)]
        except ValueError:
            pass
        answers = queue.Queue(maxsize=1)

        def lookup():
            try:
                addresses = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
                answers.put([ip_address(item[4][0]) for item in addresses])
            except (OSError, ValueError) as exc:
                answers.put(exc)

        worker = threading.Thread(target=lookup, daemon=True)
        worker.start()
        try:
            result = answers.get(timeout=3)
        except queue.Empty:
            raise ApplyError('wireguard.endpoint_unresolved') from None
        if isinstance(result, Exception) or not result:
            for server in self.dns_servers:
                try:
                    found = (self._dns_query(server, host, 1)
                             + self._dns_query(server, host, 28))
                except ValueError:
                    continue
                if found:
                    return found
            raise ApplyError('wireguard.endpoint_unresolved') from None
        return result

    def endpoint_gateway(self, address, iface):
        family = '-6' if address.version == 6 else '-4'
        try:
            result = self.executor.run(['ip', family, 'route', 'show', 'default'], 15)
        except subprocess.TimeoutExpired as exc:
            raise ApplyError('agent.command_timeout') from exc
        if result.returncode:
            raise ApplyError('agent.reload_failed')
        output = getattr(result, 'stdout', b'') or b''
        if isinstance(output, bytes):
            output = output.decode('utf-8', 'replace')
        for line in output.splitlines():
            tokens = line.split()
            if ('via' in tokens and 'dev' in tokens and tokens[0] == 'default'
                    and tokens[tokens.index('dev') + 1] != iface):
                gateway = tokens[tokens.index('via') + 1]
                try:
                    if ip_address(gateway).version == address.version:
                        return gateway, tokens[tokens.index('dev') + 1]
                except ValueError:
                    pass
        raise ApplyError('agent.reload_failed')

    ENDPOINT = re.compile(r'(?m)^Endpoint = ([^\r\n]+)$')

    def endpoint_address(self, entry):
        """The client endpoint as an IP, resolved once and baked into the
        generated config.

        The tunnel's default route captures the very resolver used to look the
        endpoint up, so a second lookup after the route is installed would hang
        on a still-unestablished tunnel. Resolving here, while DNS is healthy,
        and rewriting the `Endpoint` line means no later `setconf` (or the
        unit's ExecStartPost) ever resolves a hostname again. A literal IP is
        returned unchanged.
        """
        if not entry.get('endpoint'):
            return None
        path = self.config_dir / entry['file']
        content = self.fs.read(path)
        match = self.ENDPOINT.search(content)
        if match is None:
            raise ApplyError('wireguard.endpoint_unresolved')
        value = match.group(1)
        host = value[1:].split(']', 1)[0] if value.startswith('[') else value.rsplit(':', 1)[0]
        port = value.rsplit(':', 1)[1]
        try:
            return ip_address(host)
        except ValueError:
            pass
        addresses = self.resolve_endpoint(host)
        defaults = {ip_network(route).version for route in entry['routes']
                    if ip_network(route).prefixlen == 0}
        address = next((item for item in addresses if item.version in defaults), addresses[0])
        target = f'[{address}]' if address.version == 6 else str(address)
        self.fs.write(path, self.ENDPOINT.sub(f'Endpoint = {target}:{port}', content, count=1))
        return address

    def configure(self, iface, entry, protocol):
        address = self.endpoint_address(entry)
        defaults = {ip_network(route).version for route in entry['routes']
                    if ip_network(route).prefixlen == 0}
        if entry.get('uplink'):
            # The transport route must exist before `setconf`: the daemon opens
            # one connected UDP socket per endpoint and that socket keeps the
            # route it resolved at connect time. The /32 also wins over any
            # default the tunnel route adds later, so the handshake always
            # leaves through the chosen gateway even when the tunnel owns the
            # default route. Outer UDP packets carry no source address at
            # fib-rule time, so segment policy rules (`From=<source>`) never
            # claim them and the main table is authoritative — which is why a
            # transport gateway may differ from any RF exit gateway on the
            # same link.
            self.transport_route(address, entry['uplink'])
        elif address is not None and address.version in defaults:
            # Keep the peer's own address reachable over the original gateway,
            # or the tunnel default route below swallows the handshake.
            gateway, device = self.endpoint_gateway(address, iface)
            command = ['ip', '-6' if address.version == 6 else '-4',
                       'route', 'replace', f'{address}/{128 if address.version == 6 else 32}',
                       'via', gateway]
            if ip_address(gateway).is_link_local:
                command += ['dev', device]
            checked(self.executor, command)
        checked(self.executor, [protocol, 'setconf', iface, str(self.config_dir / entry['file'])])
        for address in entry['addresses']:
            checked(self.executor, ['ip', 'addr', 'replace', address, 'dev', iface])
        if entry.get('mtu'):
            # AWG paddings consume tunnel-MTU headroom; a full-size default MTU
            # fragments the outer packet at common WAN MTUs (see the generator).
            checked(self.executor, ['ip', 'link', 'set', 'dev', iface, 'mtu', str(entry['mtu'])])
        checked(self.executor, ['ip', 'link', 'set', 'dev', iface, 'up'])
        for route in entry['routes']:
            checked(self.executor, self.route('replace', route, iface))

    def transport_route(self, address, uplink):
        """One tunnel's outer UDP path as an endpoint /32 in the main table.

        The daemon opens one connected UDP socket per endpoint and the socket
        keeps the route resolved at connect time; a host route placed before
        `setconf` therefore pins every later packet too. IPv4 only, like the
        capture/exit machinery.
        """
        if address is None:
            raise ApplyError('wireguard.endpoint_unresolved')
        if address.version != 4:
            raise ApplyError('wireguard.uplink_gateway_family')
        command = ['ip', '-4', 'route', 'replace', f'{address}/32',
                   'via', uplink['gateway'], 'dev', uplink['interface']]
        if uplink.get('source'):
            command += ['src', uplink['source']]
        checked(self.executor, command)

    def _conf_endpoint_ip(self, entry):
        """The baked endpoint address of a previously applied tunnel, if any."""
        try:
            content = self.fs.read(self.config_dir / entry['file'])
        except OSError:
            return None
        match = self.ENDPOINT.search(content)
        if match is None:
            return None
        value = match.group(1)
        host = value[1:].split(']', 1)[0] if value.startswith('[') else value.rsplit(':', 1)[0]
        try:
            return ip_address(host)
        except ValueError:
            return None

    def reconcile_transport(self, previous, manifest, resolved):
        """Install nothing here; retire routes whose uplink the version dropped.

        The transport route lives in the main table, outside every generated
        artifact, so a version change is the only writer that can remove it.
        One endpoint behind two different transports cannot exist — the
        sockets would race for a single /32 — so an ambiguity fails the apply
        before anything is wired.
        """
        planned: dict[str, dict] = {}
        for iface, entry in manifest.items():
            if entry.get('uplink') and resolved.get(iface) is not None:
                key = str(resolved[iface])
                if planned.setdefault(key, entry['uplink']) != entry['uplink']:
                    raise ApplyError('wireguard.endpoint_route_conflict')
        for iface, old in previous.items():
            old_uplink = old.get('uplink')
            if not old_uplink:
                continue
            new = manifest.get(iface)
            if new is not None and new.get('uplink') == old_uplink:
                continue
            old_ip = old.get('endpoint_ip') or self._conf_endpoint_ip(old)
            if old_ip is not None:
                delete_tunnel_route(self.executor,
                                    ['ip', '-4', 'route', 'del', f'{old_ip}/32'])

    def configure_kernel(self, iface, entry):
        """No userspace daemon: the kernel creates the link, its tool configures it."""
        kind = 'wireguard' if entry['protocol'] == 'wg' else 'amneziawg'
        present = self.executor.run(['ip', 'link', 'show', 'dev', iface], 15).returncode == 0
        if not present:
            checked(self.executor, ['ip', 'link', 'add', 'dev', iface, 'type', kind])
        self.configure(iface, entry, entry['protocol'])

    @staticmethod
    def route(action, value, iface):
        from ipaddress import ip_network
        network = ip_network(value)
        return (['ip', '-6' if network.version == 6 else '-4', 'route', action,
                 'default' if network.prefixlen == 0 else str(network), 'dev', iface]
                + (['metric', '100'] if network.prefixlen == 0 else []))


class CaddyReloader:
    def __init__(self, executor=None, filesystem=None, http_client=None,
                 config_path=Path('/etc/caddy/caddy.json'), cert_dir=Path('/etc/caddy/vs-router')):
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        self.http_client = http_client or build_opener(ProxyHandler({})).open
        self.config_path, self.cert_dir = config_path, cert_dir

    def install(self, path):
        from ..generators.caddy import deserialize_caddy
        from .master_bridge_publication import MARKER, publish_bridge
        files = deserialize_caddy(self.fs.read(path))
        config = json.loads(files['caddy.json'])
        try:
            marker = json.loads(self.fs.read(MARKER))
        except (FileNotFoundError, KeyError):
            pass
        except (OSError, UnicodeError, ValueError):
            logging.getLogger(__name__).warning('Master bridge publication skipped: unreadable marker')
        else:
            try:
                config = publish_bridge(config, marker)
            except (ValueError, TypeError, KeyError):
                # The bridge is optional host metadata, not part of the
                # confirmed configuration. An older rollback snapshot may no
                # longer have this TLS name: drop the bridge, not the panel.
                logging.getLogger(__name__).warning('Master bridge publication skipped: incompatible marker or snapshot')
            else:
                files['caddy.json'] = json.dumps(config, indent=2, sort_keys=True) + '\n'
        for name, content in files.items():
            if name != 'caddy.json':
                if not name.endswith(('.crt', '.key')):
                    raise ValueError('caddy.invalid_bundle')
                self.fs.write(self.cert_dir / name, content)
        self.fs.write(self.config_path, files['caddy.json'])
        return files

    def __call__(self, path):
        files = self.install(path)
        # Caddy's unprivileged service must be able to reopen JSON and TLS keys.
        for target in [self.config_path] + [self.cert_dir / n for n in files if n != 'caddy.json']:
            checked(self.executor, ['chown', 'root:caddy', str(target)])
            checked(self.executor, ['chmod', '0640', str(target)])
        checked(self.executor, ['caddy', 'validate', '--config', str(self.config_path)])
        request = Request('http://127.0.0.1:2019/load', data=files['caddy.json'].encode(),
                          headers={'Content-Type': 'application/json'}, method='POST')
        try:
            with self.http_client(request, timeout=15) as response:
                if response.status != 200:
                    raise ApplyError('agent.reload_failed')
        except (OSError, URLError, ValueError):
            raise ApplyError('agent.reload_failed') from None
