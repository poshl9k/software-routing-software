"""Length-framed JSON RPC on a peer-authenticated Unix socket."""
import http.client
import json
import logging
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import struct
import subprocess
import threading
from urllib.parse import urlsplit

from pydantic import ValidationError
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import Session

from .apply import (ApplyEngine, ApplyError, ApplyResult, APPLIED_DIR,
                    native_srs_validator)
from .rpc import PARAMS, RPCRequest, RPCResponse, RPCError
from ..db import ConfigurationRow

SOCKET_PATH = '/run/vs-router/agent.sock'
MAX_FRAME = 4 * 1024 * 1024
log = logging.getLogger(__name__)


def read_exact(connection, size):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise EOFError('agent.connection_closed')
        chunks.extend(chunk)
    return bytes(chunks)


def receive(connection):
    size = struct.unpack('!I', read_exact(connection, 4))[0]
    if not 0 < size <= MAX_FRAME:
        raise ValueError('agent.invalid_frame')
    return read_exact(connection, size)


def send(connection, message):
    if not 0 < len(message) <= MAX_FRAME:
        raise ValueError('agent.invalid_frame')
    connection.sendall(struct.pack('!I', len(message)) + message)


class UnixSocketTransport:
    def __init__(self, socket_path=SOCKET_PATH, timeout=120):
        self.socket_path = str(socket_path)
        self.timeout = timeout
        self.connection = None

    def send(self, message):
        self.close()
        self.connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.connection.settimeout(self.timeout)
        try:
            self.connection.connect(self.socket_path)
            send(self.connection, message)
        except BaseException:
            self.close()
            raise

    def recv(self):
        try:
            return receive(self.connection)
        finally:
            self.close()

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None


def peer_uid(connection):
    return struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def dispatch(payload, handlers):
    request = None
    try:
        request = RPCRequest.model_validate_json(payload)
        log.info('agent.rpc method=%s', request.method)
        params = PARAMS[request.method].model_validate(request.params).model_dump()
        result = handlers[request.method](**params)
        if isinstance(result, ApplyResult):
            result = result.to_dict()
        return RPCResponse(id=request.id, result=result)
    except ValidationError:
        error = RPCError(code=-32600, message='rpc.invalid_request')
    except ApplyError as exc:
        error = RPCError(code=-32000, message=exc.code,
                         data={'code': exc.code, 'message': exc.code, 'details': []})
    except Exception:
        log.exception('agent.rpc failed')
        error = RPCError(code=-32603, message='agent.internal_error')
    return RPCResponse(id=request.id if request else None, error=error)


def serve(socket_path, handlers, allowed_uids=None, *, stop_event=None, ready_event=None,
          socket_gid=None):
    allowed_uids = {0} if allowed_uids is None else set(allowed_uids)
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never unlink a live server or an unrelated file.
    if path.exists():
        import stat
        if not stat.S_ISSOCK(path.stat().st_mode):
            raise RuntimeError('agent.socket_path_occupied')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise RuntimeError('agent.already_running')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        try:
            os.chmod(path, 0o660)
            if socket_gid is not None:
                os.chown(path, -1, socket_gid)
            server.listen(16)
            server.settimeout(0.2)
            if ready_event is not None:
                ready_event.set()
            while stop_event is None or not stop_event.is_set():
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                with connection:
                    connection.settimeout(5)
                    if peer_uid(connection) not in allowed_uids:
                        log.warning('agent.peer_denied')
                        continue
                    try:
                        response = dispatch(receive(connection), handlers)
                        send(connection, response.model_dump_json(exclude_unset=True).encode())
                    except (OSError, EOFError, ValueError):
                        log.warning('agent.invalid_connection')
        finally:
            path.unlink(missing_ok=True)


class _ResolvedHTTPSConnection(http.client.HTTPSConnection):
    """Dial the management address while authenticating the published name."""

    def __init__(self, host, port, address, *, context, timeout):
        super().__init__(host, port, context=context, timeout=timeout)
        self.address = address
        self.context = context

    def connect(self):
        with socket.create_connection((self.address, self.port), self.timeout) as raw:
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)


def _probe_panel_target(url, ca, resolve):
    """Bound DNS, TLS and HTTP together; DNS has no socket-level timeout."""
    import ssl

    result = []

    def request():
        connection = None
        try:
            target = urlsplit(url)
            if target.scheme != 'https' or not target.hostname:
                return
            host, port = target.hostname, target.port or 443
            context = (ssl.create_default_context() if ca is None
                       else ssl.create_default_context(cafile=str(ca)))
            if resolve is None:
                connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
            else:
                name, mapped_port, address = resolve.split(':', 2)
                if name != host or int(mapped_port) != port:
                    return
                connection = _ResolvedHTTPSConnection(host, port, address,
                                                       context=context, timeout=5)
            connection.request('GET', target.path or '/', headers={'Connection': 'close'})
            result.append(connection.getresponse().status == 200)
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            if connection is not None:
                connection.close()

    # getaddrinfo is not governed by HTTPSConnection's socket timeout.
    worker = threading.Thread(target=request, daemon=True)
    worker.start()
    worker.join(timeout=5)
    return not worker.is_alive() and bool(result and result[0])


def panel_probe():
    """Probe HTTPS on ordered addresses; Unix API health is not panel access."""
    from ..management import host_management, panel_probe_targets

    try:
        management = host_management()
        if management is None:
            return False
        targets = panel_probe_targets(management)
    except (OSError, ValueError):
        return False

    for url, ca, resolve in targets:
        if _probe_panel_target(url, ca, resolve):
            return True
    return False


def list_interfaces() -> list[dict[str, str | None]]:
    """Read the host's link inventory without changing network configuration."""
    try:
        output = subprocess.run(['ip', '-br', 'link'], capture_output=True,
                                text=True, timeout=5, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise ApplyError('host.interfaces_unavailable') from None
    interfaces: list[dict[str, str | None]] = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        name, separator, parent = fields[0].partition('@')
        kind = ('vlan' if separator else 'bridge' if name.startswith('br')
                else 'bond' if name.startswith('bond') else 'physical')
        # Field 2 is the MAC (e.g. aa:bb:cc:dd:ee:ff); point-to-point links
        # have no MAC and show the flag list there instead.
        mac = fields[2] if len(fields) > 2 and not fields[2].startswith('<') else None
        interfaces.append({'name': name, 'kind': kind,
                           'parent': parent if separator else None,
                           'operstate': fields[1], 'mac': mac})
    return interfaces


def dhcp_available() -> bool:
    """Whether this host can serve DHCP at all (it must have a DHCP server).

    The panel profile installs none (ADR-0021), so a panel host has no DHCP
    section and no ``kea`` apply phase.
    """
    from .apply import PHASE_TOOLS, host_files

    available = host_files(which=shutil.which)
    return all(name in available for name in PHASE_TOOLS)


def profile() -> dict:
    """Read-only product identity, independent of the management assignment."""
    from ..profile import read_profile
    from .services import host_supports_ipvlan

    marker = read_profile()
    return {'profile': marker, 'declared': marker is not None,
            'dhcp': dhcp_available(), 'ipvlan': host_supports_ipvlan()}


def management() -> dict | None:
    """The first-run management record, for the wizard.

    Read-only and secret-free; lets the panel adapt the first-run wizard to
    ``single-uplink`` (the one port is also the uplink) instead of assuming a
    dedicated management LAN (ADR-0017).
    """
    from ..management import host_management

    state = host_management()
    return None if state is None else {**state.model_dump(), 'dhcp': dhcp_available()}


def tunnel_activity() -> dict:
    """Latest handshake per peer of every panel-applied tunnel (read-only)."""
    from .services import TunnelActivity

    return TunnelActivity()()


def tunnel_peers_sync(interface, peers):
    """Program one applied tunnel's peers on the running device (no apply)."""
    from .services import TunnelPeers

    return TunnelPeers().sync(interface, list(peers))


def list_addresses() -> dict[str, list[str]]:
    """Read live IPv4 addresses per interface without changing configuration.

    Used to show the address a DHCP client actually received, distinct from the
    configured desired state.
    """
    try:
        output = subprocess.run(['ip', '-j', '-4', 'addr', 'show'], capture_output=True,
                                text=True, timeout=5, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise ApplyError('host.interfaces_unavailable') from None
    try:
        entries = json.loads(output)
    except ValueError:
        raise ApplyError('host.interfaces_unavailable') from None
    addresses: dict[str, list[str]] = {}
    for entry in entries:
        name = entry.get('ifname')
        if not name:
            continue
        addresses[name] = [f"{info.get('local')}/{info.get('prefixlen')}"
                           for info in entry.get('addr_info', [])
                           if info.get('family') == 'inet' and info.get('local')]
    return addresses


def make_handlers(engine, database, updater=None, runtime_engine=None, clash_client=None):
    def get_runtime_engine():
        nonlocal runtime_engine
        if runtime_engine is None:
            from .engine import EngineControl
            runtime_engine = EngineControl(executor=getattr(engine, 'executor', None),
                                           filesystem=getattr(engine, 'fs', None))
        return runtime_engine

    def get_clash_client():
        if clash_client is not None:
            return clash_client
        from .clash import ClashClient
        from .engine import clash_port
        from .apply import LocalFileSystem
        fs = getattr(engine, 'fs', None)
        return ClashClient(port=clash_port(fs if fs is not None else LocalFileSystem()))

    def safe_host(host):
        try:
            import ipaddress
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return bool(re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', host))

    def diag_ping(host, count, source_interface=None):
        if not safe_host(host):
            raise ApplyError('diag.invalid_input')
        command = ['ping', '-c', str(count), '-W', '2']
        if source_interface:
            command += ['-I', source_interface]
        command += [host]
        try:
            out = subprocess.run(command, capture_output=True, text=True, timeout=10,
                                 check=False).stdout
        except subprocess.TimeoutExpired:
            raise ApplyError('diag.timeout') from None
        except FileNotFoundError:
            # The binary is absent (trimmed image): report a clear code instead
            # of letting the generic handler turn it into agent.internal_error.
            raise ApplyError('diag.unavailable') from None
        from ..api.diag import parse_ping
        try:
            return parse_ping(out)
        except Exception:
            raise ApplyError('diag.parse_failed') from None

    def diag_traceroute(host):
        if not safe_host(host):
            raise ApplyError('diag.invalid_input')
        try:
            out = subprocess.run(['traceroute', '-n', host], capture_output=True, text=True,
                                 timeout=20, check=False).stdout
        except subprocess.TimeoutExpired:
            raise ApplyError('diag.timeout') from None
        except FileNotFoundError:
            # traceroute is not part of the base image on every install; report
            # a clear code instead of a generic agent.internal_error.
            raise ApplyError('diag.unavailable') from None
        return out.splitlines()

    def nft_counters():
        try:
            out = subprocess.run(['nft', '-j', 'list', 'table', 'inet', 'vs_router'],
                                 capture_output=True, text=True, timeout=5, check=True).stdout
        except Exception:
            raise ApplyError('nft.unavailable') from None
        try:
            data = json.loads(out)
            result = {}
            for entry in data.get('nftables', []):
                rule = entry.get('rule', {})
                comment = rule.get('comment')
                for expr in rule.get('expr', []):
                    counter = expr.get('counter')
                    if comment and counter:
                        result[comment] = {'packets': counter.get('packets', 0),
                                           'bytes': counter.get('bytes', 0)}
            return result
        except Exception:
            raise ApplyError('nft.unavailable') from None

    def apply_version(version_id, safe_mode=False, confirmation_timeout=180):
        recover_hot_edit()
        with Session(database) as db:
            row = db.get(ConfigurationRow, version_id)
            if row is None:
                raise ApplyError('version.not_found')
            if row.status != 'draft':
                raise ApplyError('version.not_draft')
            result = engine.apply_version(row.snapshot().model_dump(mode='json'), safe_mode,
                                          confirmation_timeout)
            if result.status == 'confirmed':
                row.status = 'confirmed'
                db.commit()
            return result

    def confirm_version(version_id):
        recover_hot_edit()
        with Session(database) as db:
            row = db.get(ConfigurationRow, version_id)
            if row is None:
                raise ApplyError('version.not_found')
            applied = json.loads(engine.fs.read(APPLIED_DIR / 'snapshot.json'))
            result = engine.confirm_version(version_id)
            # A draft can be edited in the web process while awaiting confirmation.
            # Persist the exact snapshot that was actually installed.
            row.configuration = applied['configuration']
            row.status = 'confirmed'
            db.commit()
            return result

    def recover_hot_edit():
        """Reconcile a hot edit interrupted between host mutation and DB commit.

        The journal is durable and survives a reboot. If the DB row for the
        new version is there and matches, the commit won and only the journal
        needs clearing; otherwise the host is ahead of the DB and is restored
        to the base. Any unreadable journal raises and fails closed.
        """
        record = None
        if engine is not None and getattr(engine, 'fs', None) is not None:
            reader = getattr(engine, 'hot_journal', None)
            if callable(reader):
                record = reader()
        if record is None:
            return
        after = record['after_snapshot']
        with Session(database) as db:
            row = db.get(ConfigurationRow, after['id'])
            committed = (row is not None and row.status == 'confirmed'
                         and row.configuration.model_dump(mode='json') == after['configuration'])
        if committed:
            engine.finish_hot_edit()
        else:
            engine.compensate_hot_edit()

    def hot_edit(kind, base_version_id, before, after, subnet_id=None):
        # The trusted process loads the confirmed snapshot from its own DB and
        # reconstructs ONE bounded object edit with the shared pure helper.
        # No after-document, status, target or version id is accepted from the
        # web: each is derived below. BEGIN IMMEDIATE serialises concurrent
        # callers and re-checks the base inside the same transaction.
        from ..db import save_version
        from ..hot_edit import ObjectEdit, build_bounded_edit
        from ..schema import ConfigurationVersion
        recover_hot_edit()
        with Session(database) as db:
            db.execute(text("BEGIN IMMEDIATE"))
            try:
                base = db.get(ConfigurationRow, base_version_id)
                if base is None or base.status != 'confirmed':
                    raise ApplyError('hot_edit.base_not_confirmed')
                latest = db.scalar(
                    select(ConfigurationRow.id)
                    .where(ConfigurationRow.status == 'confirmed')
                    .order_by(ConfigurationRow.id.desc()).limit(1))
                if latest != base.id:
                    raise ApplyError('hot_edit.drift')
                if db.scalar(select(ConfigurationRow.id).where(
                        ConfigurationRow.status == 'draft')) is not None:
                    raise ApplyError('hot_edit.draft_exists')

                bounded = build_bounded_edit(
                    base.configuration, ObjectEdit(kind, before, after, subnet_id))
                before_snapshot = base.snapshot().model_dump(mode='json')
                next_id = (db.scalar(select(func.max(ConfigurationRow.id))) or 0) + 1
                after_snapshot = {
                    'id': next_id,
                    'status': 'confirmed',
                    'profile': base.profile,
                    'configuration': bounded.configuration.model_dump(mode='json'),
                }
                result = engine.hot_edit(before_snapshot, after_snapshot, bounded.target)
                save_version(db, ConfigurationVersion.model_validate(after_snapshot))
                db.commit()
            except Exception:
                # Runtime and host files may already be mutated: restore from
                # the durable journal before reporting the failure.
                engine.compensate_hot_edit()
                db.rollback()
                raise
        # Commit succeeded — only now is it safe to drop the recovery record.
        engine.finish_hot_edit()
        return {**result, 'kind': kind}

    def status():
        from .rollback_check import check_deadline
        check_deadline(engine.status(), engine.rollback, engine.clock)
        return engine.status()

    def update_status():
        from .update import release_status
        return release_status()

    def apply_update(release):
        from .update import apply_update as start_update
        return start_update(release)

    # Lazily construct the default downloader so merely building handlers (e.g.
    # in tests) neither touches the network nor the source store. The updater,
    # its transport, resolver and limits are all injectable.
    updater_holder = [updater]

    def source_bind_address():
        """Only an explicit operator override pins the agent fetch source.

        Incident 10.10: the old default silently bound every source download to
        the first confirmed client tunnel, so remote rule-sets always left via
        that tunnel even when direct HTTPS worked. The default is now an
        unbound (direct) socket. An explicit ``VS_ROUTER_SOURCE_BIND_ADDRESS``
        still pins the source on hosts whose management uplink cannot reach the
        sources; it is the operator's decision, not an inferred tunnel.
        """
        return os.environ.get('VS_ROUTER_SOURCE_BIND_ADDRESS') or None

    def source_bind_interface():
        """Explicit override only; no implicit first-tunnel binding (10.10)."""
        return os.environ.get('VS_ROUTER_SOURCE_BIND_INTERFACE') or None

    def source_fallback_binds():
        """Every confirmed client tunnel with an IPv4 address, as (addr, iface).

        A source that opts into ``tunnel_fallback`` is retried through these in
        interface order when the direct path cannot carry the download. This
        deliberately includes tunnels that carry no subscriber exit: the bound
        fetch is routed by ``SO_BINDTODEVICE`` and the tunnel's policy table,
        not by the subscriber routing policy.
        """
        try:
            with Session(database) as db:
                row = db.scalar(select(ConfigurationRow)
                                .where(ConfigurationRow.status == 'confirmed')
                                .order_by(ConfigurationRow.id.desc()))
                if row is None:
                    return []
                configuration = row.snapshot().configuration
                tunnels = {t.interface for t in configuration.tunnels if t.role == 'client'}
                binds = []
                for interface in configuration.interfaces:
                    if interface.name not in tunnels:
                        continue
                    host = next((str(address).split('/', 1)[0]
                                 for address in interface.addresses
                                 if ':' not in str(address).split('/', 1)[0]), None)
                    if host:
                        binds.append((host, interface.name))
                return binds
        except Exception:
            return []

    def get_updater():
        if updater_holder[0] is None:
            from .downloader import SourceUpdater
            from .presets import selected_catalog_sources
            updater_holder[0] = SourceUpdater(builtin_sources=selected_catalog_sources(
                os.environ.get('VS_ROUTER_PRESET_SOURCE_KEYS', '')),
                bind_address=source_bind_address(),
                bind_interface=source_bind_interface(),
                fallback_binds=source_fallback_binds(),
                srs_validator=native_srs_validator())
        # Re-read the tunnels: the updater is memoized, the configuration is not.
        updater_holder[0].set_fallback_binds(source_fallback_binds())
        return updater_holder[0]

    def update_source(name, url, kind="rule_set", format="auto", authorized=False,
                      max_bytes=5_000_000, max_records=200_000, timeout=20,
                      scheduled=False, via_tunnels=False):
        # Typed, whitelisted data only: the URL is never handed to a shell and
        # the agent re-applies its own allowlist/SSRF policy in build_spec.
        if format == 'local':
            raise ApplyError('ruleset.local_not_downloadable')
        if scheduled and (marker := engine.status()) and marker.get('status') not in ('confirmed', 'rolled_back'):
            raise ApplyError('agent.apply_pending')
        return get_updater().update(name=name, url=url, kind=kind, format=format,
                                    authorized=authorized, max_bytes=max_bytes,
                                    max_records=max_records, timeout=timeout,
                                    via_tunnels=via_tunnels)

    def source_status():
        return get_updater().status()

    def subscription_preview(subscription, authorized):
        from .subscriptions import preview
        from .subscription_parse import SubscriptionParseError
        from .downloader import DownloadError
        from ..schema import ProxySubscription
        subscription = ProxySubscription.model_validate(subscription)
        try:
            parsed, outbounds, groups = preview(
                subscription, key=os.environ.get('VS_ROUTER_SECRET_KEY', '').encode(),
                authorized=authorized)
        except (SubscriptionParseError, DownloadError) as exc:
            raise ApplyError(exc.code) from None
        except (ValueError, TypeError):
            raise ApplyError('secret.encryption_unavailable') from None
        return {'members': [member_view(m) for m in parsed.members],
                'skipped': parsed.skipped,
                'outbounds': [o.model_dump(mode='json') for o in outbounds],
                'groups': [g.model_dump(mode='json') for g in groups]}

    def member_view(member):
        return {'tag': member.tag, 'label': member.label, 'protocol': member.protocol,
                'server': member.server, 'port': member.port, 'sni': member.sni,
                'transport': member.transport, 'security': member.security,
                'method': member.method, 'tls_insecure': member.tls_insecure}

    def subscription_refresh(subscription, current_members, authorized):
        from .subscriptions import preview, refresh
        from .subscription_parse import Member, Parsed, SubscriptionParseError, materialize
        from .downloader import DownloadError
        from ..schema import ProxySubscription, ProxyOutbound
        subscription = ProxySubscription.model_validate(subscription)
        current_members = tuple(ProxyOutbound.model_validate(o) for o in current_members)
        try:
            parsed, _, _ = preview(subscription, key=os.environ.get('VS_ROUTER_SECRET_KEY', '').encode(),
                                   authorized=authorized)
            fetched_labels = {m.tag: m.label for m in parsed.members}
            old = Parsed(tuple(Member(tag=o.tag, label=fetched_labels.get(o.tag, o.server or o.tag), protocol=o.type,
                                      server=o.server or '', port=o.port or 0,
                                      sni=o.tls_server_name, transport='tcp',
                                      security='tls' if o.tls else 'none', secret=o.secret,
                                      method=o.method, tls_insecure=o.tls_insecure)
                               for o in current_members if o.secret is not None))
            diff = refresh(old, parsed)
            # Retain orphans until explicit cleanup in the draft editor.
            outbounds, groups = materialize(subscription, [*parsed.members, *diff.orphans])
        except (SubscriptionParseError, DownloadError) as exc:
            raise ApplyError(exc.code) from None
        except (ValueError, TypeError):
            raise ApplyError('secret.encryption_unavailable') from None
        return {**{field: [member_view(m) for m in getattr(diff, field)]
                   for field in ('added', 'updated', 'unchanged', 'orphans')},
                'skipped': parsed.skipped,
                'outbounds': [o.model_dump(mode='json') for o in outbounds],
                'groups': [g.model_dump(mode='json') for g in groups]}

    def service_status():
        from .services import ServiceStatus
        return ServiceStatus(executor=getattr(engine, 'executor', None),
                             filesystem=getattr(engine, 'fs', None))()

    def routing_status():
        # Reuses the health module's capture gates and applied-snapshot read:
        # no second profile inventory, no host configuration is trusted from
        # the web process. The agent owns every probe.
        from .health import routing_snapshot
        return routing_snapshot(getattr(engine, 'executor', None),
                                getattr(engine, 'fs', None))

    def set_panel_domain(hostname=None):
        """Publish the panel under a public name (or clear it) — ADR-0025.

        Delegated to the console's transactional publisher, which owns the
        management record and Caddy config. A guard failure surfaces its specific
        code (e.g. ``management.domain_unresolved``) rather than one opaque error.
        """
        from .management_console import Console
        from .apply import guard_code
        try:
            state = Console().publish_panel_domain(hostname=hostname)
        except ValueError as exc:
            raise ApplyError(guard_code(exc, 'management.domain_unverified')) from None
        return state.model_dump()

    def set_master_bridge_publication(hostname, source_ip):
        """Publish only the exact master bridge route through the host marker."""
        from .master_bridge_publication import configure_publication
        from .apply import APPLIED_DIR

        reload = engine.reload_commands.get('caddy') if engine is not None else None
        if engine is None or not callable(reload):
            raise ApplyError('master_bridge.caddy_unavailable')
        status = getattr(engine, 'status', None)
        if not callable(status):
            raise ApplyError('master_bridge.apply_state_unavailable')
        try:
            apply_state = status()
        except Exception:
            raise ApplyError('master_bridge.apply_state_unavailable') from None
        if (apply_state is not None and
                (not isinstance(apply_state, dict) or
                 apply_state.get('status') not in {'confirmed', 'rolled_back'})):
            raise ApplyError('agent.apply_pending')
        try:
            return configure_publication(
                engine.fs, APPLIED_DIR / 'caddy.conf',
                {'hostname': hostname, 'source_ip': source_ip}, reload)
        except ValueError as exc:
            raise ApplyError(str(exc)) from None

    def master_bridge_publication_status():
        """Read marker/config state; this does not prove bearer connectivity."""
        from .master_bridge_publication import publication_status
        from .apply import APPLIED_DIR

        if engine is None or getattr(engine, 'fs', None) is None:
            return {'publication_state': 'unavailable'}
        return publication_status(engine.fs, APPLIED_DIR / 'caddy.conf')

    # Startup reconciliation: an interrupted hot edit must never leave the
    # host ahead of the DB (or block every later apply) after a crash/reboot.
    recover_hot_edit()
    if isinstance(engine, ApplyEngine):
        engine.upgrade_firewall_snapshots()

    def rollback():
        recover_hot_edit()
        return engine.rollback('requested')

    return {'apply_version': apply_version, 'confirm_version': confirm_version,
            'hot_edit': hot_edit,
            'rollback': rollback, 'status': status,
            'diag_ping': diag_ping, 'diag_traceroute': diag_traceroute,
            'nft_counters': nft_counters, 'list_interfaces': list_interfaces,
            'list_addresses': list_addresses, 'management': management, 'profile': profile,
            'set_panel_domain': set_panel_domain,
            'set_master_bridge_publication': set_master_bridge_publication,
            'master_bridge_publication_status': master_bridge_publication_status,
            'tunnel_activity': tunnel_activity,
            'tunnel_peers_sync': tunnel_peers_sync,
            'update_status': update_status,
            'apply_update': apply_update,
            'update_source': update_source, 'source_status': source_status,
            'service_status': service_status,
            'routing_status': routing_status,
            'engine_status': lambda: get_runtime_engine().status(),
            'engine_control': lambda action: get_runtime_engine().control(action),
            'clash_connections': lambda: get_clash_client().connections(),
            'clash_close': lambda id: get_clash_client().close_connection(id),
            'clash_logs': lambda level='info', limit=50: get_clash_client().logs(level, limit),
            'clash_proxies': lambda: get_clash_client().proxies(),
            'clash_select': lambda group, name: get_clash_client().select_proxy(group, name),
            'subscription_preview': subscription_preview,
            'subscription_refresh': subscription_refresh,
            'clash_delay': lambda tag, url, timeout_ms=3000: get_clash_client().proxy_delay(tag, url, timeout_ms)}


def main():
    logging.basicConfig(level=logging.INFO)
    web_user = pwd.getpwnam('vs-router-web')
    database = create_engine(os.environ.get('VS_ROUTER_DATABASE_URL', 'sqlite:///vs-router.db'))
    from .services import NftApply, UnboundReloader, KeaReloader, NetworkdReloader, WireGuardReloader, CaddyReloader
    from ..management import host_management
    from .ssh import SSHController
    # A host with no engine binary (a panel host installs no Kea, ADR-0021) has no
    # phase for it, instead of failing every apply at that phase.
    from .apply import host_files
    engine = ApplyEngine(files=host_files(), panel_probe=panel_probe, management_provider=host_management, ssh_controller=SSHController(), reload_commands={
        'nftables': NftApply(), 'unbound': UnboundReloader(), 'kea': KeaReloader(),
        'networkd': NetworkdReloader(),
        'wireguard': WireGuardReloader(), 'caddy': CaddyReloader(),
    })
    for name in ('tproxy_guards', 'tproxy_interception', 'tproxy_cleanup'):
        engine.reload_commands[name] = engine._load_tproxy_nft
    serve(os.environ.get('VS_ROUTER_AGENT_SOCKET', SOCKET_PATH), make_handlers(engine, database),
          {0, web_user.pw_uid}, socket_gid=None)


if __name__ == '__main__':
    main()
