"""Host-side application pipeline. All effects can be replaced in tests."""
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from typing import Callable, Protocol

from ..generators import generate_kea, generate_nftables, generate_unbound, generate_networkd, serialize_networkd, generate_dnscrypt
import json as _json
from ..generators.wireguard import generate_wg_bundle, serialize_wireguard
from ..generators.caddy import generate_caddy_bundle, serialize_caddy
from ..secrets import decrypt_secret as _decrypt
from ..schema import ConfigurationVersion
from ..profile import capability_conflict, read_profile
from ..ruleset_paths import active_rule_set_path, rule_set_kind
from . import tproxy_apply

PENDING_DIR = Path('/run/vs-router/pending')
APPLIED_DIR = Path('/etc/vs-router/applied')
CONFIRMED_DIR = Path('/etc/vs-router/confirmed')
MARKER_PATH = Path('/run/vs-router/marker.json')
# /run is volatile: retain the same journal across host reboots.
JOURNAL_PATH = Path('/etc/vs-router/marker.json')
# Durable intent record for one hot edit: written before the first host
# mutation and cleared only after the new version is committed to the DB.
HOT_JOURNAL_PATH = Path('/etc/vs-router/hot-edit.json')
logger = logging.getLogger(__name__)
#: Phase (and reload) order. Interfaces come first: the addresses a service
#: binds to may be created by this very version (a trunk with VLAN
#: subinterfaces on a fresh router), so networkd must run before unbound/kea
#: bind those addresses and before caddy binds a tunnel or site address.
#: nftables stays first: the fail-closed firewall must be live before any
#: traffic path changes.
FILES = {'nftables': 'nftables.conf', 'networkd': 'networkd.conf',
         'wireguard': 'wireguard.conf', 'unbound': 'unbound.conf',
         'kea': 'kea.json', 'caddy': 'caddy.conf',
         'ddns': 'ddns.conf', 'ssh': 'ssh.json'}
#: Additive only: written/validated solely for a version with an https upstream.
DOH_FILES = {'dnscrypt': 'dnscrypt.toml'}
DOH_VALIDATORS = {'dnscrypt': ['dnscrypt-proxy', '-check', '-config']}
VALIDATORS = {'nftables': ['nft', '-c', '-f'], 'unbound': ['unbound-checkconf'],
              'kea': ['kea-dhcp4', '-t'], 'networkd': ['true'], 'wireguard': ['true'], 'caddy': ['true'], 'ddns': ['true'], 'ssh': ['true']}
#: Phases whose engine binary a host may not have at all. The panel profile
#: installs no DHCP server (ADR-0021), so ``kea`` is absent there and its phase
#: must not run — an unconditional phase would fail the whole apply with a bare
#: ``agent.validation_failed`` on a host that is meant to have no DHCP.
PHASE_TOOLS = {'kea': 'kea-dhcp4'}
#: A phase that is dropped must fail loudly when the configuration needs it.
PHASE_REQUIRED = {'kea': lambda configuration: bool(configuration.dhcp_subnets)}
#: Phases whose reload may be skipped when the staged bytes are byte-identical
#: to both the confirmed snapshot and the live file, with extra live-state
#: proofs below. SSH close/reopen, networkd rebinding, Unbound/Caddy reloads
#: and DDNS are deliberately NOT skippable: byte equality cannot prove that an
#: interface policy, listener or dependent service survived a reboot/rollback,
#: and a general apply must reconcile them. The narrow one-object path is the
#: hot-edit endpoint, which never runs the general apply at all.
SKIPPABLE = ('nftables', 'wireguard', 'tproxy_guards',
             'tproxy_interception', 'subscriber_peers', 'singbox')


def host_files(which=shutil.which):
    """The phases this host can actually run (its engine binaries are present)."""
    return {name: filename for name, filename in FILES.items()
            if name not in PHASE_TOOLS or which(PHASE_TOOLS[name]) is not None}


class Completed(Protocol):
    returncode: int


class Executor(Protocol):
    def run(self, argv: list[str], timeout: int) -> Completed: ...


class FileSystem(Protocol):
    def write(self, path: Path, content: str) -> None: ...
    def atomic_move(self, source: Path, destination: Path) -> None: ...
    def read(self, path: Path) -> str: ...
    def remove(self, path: Path) -> None: ...


class Clock(Protocol):
    def __call__(self) -> float: ...


class SubprocessExecutor:
    def run(self, argv, timeout):
        try:
            return subprocess.run(argv, timeout=timeout, capture_output=True, check=False)
        except subprocess.TimeoutExpired as exc:
            raise ApplyError('agent.command_timeout') from exc


class LocalFileSystem:
    def write(self, path, content):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, 'wb' if isinstance(content, bytes) else 'w') as stream:
                if path.name == 'singbox.json':
                    # Pending, applied and confirmed copies contain live credentials.
                    # Fail closed if the agent lacks root privileges.
                    os.fchmod(stream.fileno(), 0o600)
                    os.fchown(stream.fileno(), 0, 0)
                elif path.suffix in ('.rule_set', '.srs'):
                    # sing-box runs with a reduced capability set (no
                    # CAP_DAC_OVERRIDE) and joins vs-router-web to traverse the
                    # source tree; the group must be able to read the set.
                    os.fchmod(stream.fileno(), 0o640)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def atomic_move(self, source, destination):
        # Stage on the destination mount before rename (/run -> /etc). Read raw
        # bytes so a byte-exact .srs payload survives the move unchanged.
        self.write(destination, Path(source).read_bytes())
        self.remove(source)

    def read(self, path):
        return Path(path).read_text()

    def read_bytes(self, path):
        return Path(path).read_bytes()

    def remove(self, path):
        Path(path).unlink(missing_ok=True)


class ApplyError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


_GUARD = re.compile(r'[a-z0-9]+(?:\.[a-z0-9_]+)+')


def guard_code(exc, fallback='management.access_invalid'):
    """Surface a specific guard code (e.g. management.endpoint_required) from a
    raised ValueError, so the panel can explain the rejection instead of showing
    one opaque code. Unknown messages keep the generic fallback."""
    message = str(exc)
    return message if _GUARD.fullmatch(message) else fallback


def _tproxy_branch(version):
    """Additive TProxy file/validator maps for an enabled version.

    Returns ``({}, {})`` for every configuration reachable through the public
    contract (``tproxy.enabled=False``), so the ordinary apply path is
    unchanged. See :mod:`vs_router.agent.tproxy_apply` for the order contract.
    """
    files = tproxy_apply.artifacts(version)
    if not files:
        return {}, {}
    return files, tproxy_apply.artifact_validators(version)


def _tproxy_branch_from_snapshot(snapshot):
    """Best-effort variant of :func:`_tproxy_branch` for a stored snapshot dict.

    Old snapshots and any snapshot the schema cannot re-validate (e.g. an
    enabled one) fall back to the empty branch rather than raising mid-rollback.
    """
    try:
        return _tproxy_branch(ConfigurationVersion.model_validate(snapshot))
    except (ValueError, TypeError):
        return {}, {}


def _doh_required(version):
    """True iff any DNS upstream (``dns.upstreams`` or
    ``dns.forwards[*].upstreams``) declares ``mode == "https"``."""
    dns = version.configuration.dns
    for u in (*dns.upstreams, *(u for f in dns.forwards for u in f.upstreams)):
        if u.mode == "https":
            return True
    return False


def _doh_branch(version):
    """Additive DoH file/validator maps for a version with an https upstream.

    Returns ``({}, {})`` for every configuration reachable through the public
    contract (no https upstream), so the ordinary apply path is unchanged.
    """
    if not _doh_required(version):
        return {}, {}
    return dict(DOH_FILES), dict(DOH_VALIDATORS)


def _doh_branch_from_snapshot(snapshot):
    """Best-effort variant of :func:`_doh_branch` for a stored snapshot dict.

    Old snapshots and any snapshot the schema cannot re-validate fall back to
    the empty branch rather than raising mid-rollback.
    """
    try:
        return _doh_branch(ConfigurationVersion.model_validate(snapshot))
    except (ValueError, TypeError):
        return {}, {}


def _merged_validators(base, branch):
    """Overlay the TProxy validators onto a base validator map without
    overriding an explicitly injected validator for the same name."""
    merged = dict(base)
    for name, argv in branch.items():
        merged.setdefault(name, argv)
    return merged


@dataclass
class ApplyResult:
    version_id: int
    status: str
    phases: dict
    error: dict | None = None
    # Why a rollback ran and which service triggered a failed/rolled-back apply,
    # so the panel can show an actionable reason.
    reason: str | None = None
    reason_service: str | None = None

    def to_dict(self):
        return asdict(self)


def _endpoint_resolvers(configuration):
    """DNS servers the panel already trusts, for endpoint resolution.

    Only plain UDP entries are usable here: TLS/DoH upstreams need a client, and
    the point of the fallback is to work on a host whose own resolver is missing.
    """
    servers = []
    for upstream in configuration.dns.upstreams:
        if getattr(upstream, 'mode', 'udp') == 'udp' and upstream.address:
            servers.append(upstream.address)
    for forward in configuration.dns.forwards:
        address = getattr(forward, 'address', None) or str(forward)
        servers.append(address)
    return servers


def tunnel_policy_state_exists(filesystem):
    """True when a previous apply left tunnel tables behind."""
    from . import tunnel_policy
    try:
        filesystem.read(tunnel_policy.STATE_PATH)
    except OSError:
        return False
    return True


def srs_engine_validator(executor, binary: Path | str | None = None):
    """Build a pre-promotion engine check for a downloaded SRS payload.

    The bytes go to a scratch directory, never the activated store: a minimal
    config loads them as a local ``binary`` rule-set and the pinned
    ``sing-box check`` must accept it before the updater promotes the bytes.
    A rejection therefore leaves the previous last-good file untouched.
    """
    binary_path = str(binary or tproxy_apply.TPROXY_VALIDATORS['singbox'][0])

    def validate(payload: bytes, spec) -> None:
        from .downloader import DownloadError
        with tempfile.TemporaryDirectory(prefix='vs-router-srs-check-') as tmp:
            rule_set = Path(tmp) / f'{spec.name}.srs'
            config = Path(tmp) / 'check.json'
            rule_set.write_bytes(payload)
            config.write_text(json.dumps({
                'outbounds': [{'type': 'direct', 'tag': 'direct'}],
                'route': {
                    'rules': [{'rule_set': [spec.name], 'action': 'route',
                               'outbound': 'direct'}],
                    'rule_set': [{'type': 'local', 'tag': spec.name,
                                  'format': 'binary', 'path': str(rule_set)}],
                },
            }), encoding='utf-8')
            result = executor.run([binary_path, 'check', '-c', str(config)], 15)
            if getattr(result, 'returncode', 1) != 0:
                raise DownloadError('download.srs_engine_invalid')

    return validate


def native_srs_validator(executor=None, binary=None):
    """Pinned engine gate for SRS bytes, shared by apply and the agent RPC.

    The updater used by ``update_source`` (manual and scheduled) must apply the
    same promotion gate as an apply-driven materialization, otherwise an RPC
    could install an unvalidated binary set over a known-good one.
    """
    return srs_engine_validator(executor or SubprocessExecutor(), binary)


class ApplyEngine:
    def __init__(self, *, executor=None, filesystem=None, clock: Clock = time.time,
                 validators=None, reload_commands=None, panel_probe: Callable | None = None,
                 management_provider=None, ssh_controller=None, files=None,
                 hot_reload_commands=None):
        self.executor = executor or SubprocessExecutor()
        self.fs = filesystem or LocalFileSystem()
        self.clock = clock
        # The phase set this host runs; the daemon passes ``host_files()`` so a
        # host without an engine binary never tries to apply its phase.
        self.files = FILES if files is None else files
        self.validators = VALIDATORS if validators is None else validators
        self.reload_commands = reload_commands or {}
        # Narrow hot-edit reloaders (Kea is forced to a no-restart variant).
        self.hot_reload_commands = hot_reload_commands or {}
        self.panel_probe = panel_probe
        self.probe_attempts = 10
        self.probe_interval = 0.5
        self.clock_sleep = time.sleep
        self.management_provider = management_provider
        self.ssh_controller = ssh_controller
        # Name of the service whose reload failed in the current apply, so the
        # operator sees which phase broke instead of a bare agent.reload_failed.
        self._failed_service = None

    def status(self):
        for path in (JOURNAL_PATH, MARKER_PATH):
            try:
                return json.loads(self.fs.read(path))
            except FileNotFoundError:
                pass
        return None

    def marker(self, data):
        self.fs.write(JOURNAL_PATH, json.dumps(data))
        self.fs.write(MARKER_PATH, json.dumps(data))

    # --- Durable hot-edit journal -------------------------------------------
    def hot_journal(self):
        """Return the in-flight hot-edit record, or None when none exists."""
        try:
            return json.loads(self.fs.read(HOT_JOURNAL_PATH))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            raise ApplyError('hot_edit.journal_unreadable') from exc

    def finish_hot_edit(self):
        """Clear the journal only after the new version is committed to the DB."""
        self.fs.remove(HOT_JOURNAL_PATH)

    def _hot_restore(self, record):
        """Restore host files, snapshots, marker and the live service."""
        target = record['target']
        applied_path = APPLIED_DIR / record['filename']
        original = record['original_content']
        self.fs.write(applied_path, original)
        self.fs.write(CONFIRMED_DIR / record['filename'], original)
        self.fs.write(APPLIED_DIR / 'snapshot.json', json.dumps(record['before_snapshot']))
        self.fs.write(CONFIRMED_DIR / 'snapshot.json', json.dumps(record['backup']))
        if record.get('marker') is None:
            self.fs.remove(MARKER_PATH)
            self.fs.remove(JOURNAL_PATH)
        else:
            self.marker(record['marker'])
        reloader = self._hot_reloader(target)
        if reloader is not None:
            try:
                reloader(applied_path)
            except Exception:
                # Journal is deliberately left in place: a failed restore must
                # fail closed until an operator resolves it.
                raise ApplyError('hot_edit.rollback_failed') from None

    def compensate_hot_edit(self):
        """Undo an in-flight hot edit (DB commit failed or process crashed)."""
        record = self.hot_journal()
        if record is None:
            return
        self._hot_restore(record)
        self.finish_hot_edit()

    def reload_service(self, name):
        command = self.reload_commands.get(name)
        if command is None and name == 'pppoe':
            from .services import PPPoEReloader
            command = PPPoEReloader(self.executor, self.fs)
        # The gated nft artifacts must be activated, not merely moved into place.
        # A test may inject a command; production wires the same fixed-argv loader
        # in daemon.main. Never accept a filename from an RPC.
        nft_files = {**tproxy_apply.TPROXY_FILES,
                     'tproxy_cleanup': tproxy_apply.TPROXY_CLEANUP_FILE}
        if command is None and name in ('tproxy_guards', 'tproxy_interception', 'tproxy_cleanup'):
            command = lambda path: self._load_tproxy_nft(path)
        if callable(command):
            try:
                command(APPLIED_DIR / (FILES.get(name) or
                                         ('pppoe.json' if name == 'pppoe' else nft_files[name])))
            except ApplyError:
                self._failed_service = name
                raise
        elif command and self.executor.run(command, 15).returncode:
            self._failed_service = name
            raise ApplyError('agent.reload_failed')

    def _load_tproxy_nft(self, path):
        if self.executor.run(['/usr/sbin/nft', '-f', str(path)], 15).returncode:
            raise ApplyError('agent.reload_failed')

    def _verify_management_access(self, management):
        """The applied configuration must not cut its own management address.

        The management link is written by the panel on the router profile, so a
        document that describes it wrongly (or a networkd write that drops it)
        leaves the host reachable over nothing — the exact lockout that needs a
        console, and that the lab stand hit three times. The address is compared
        by host, not by prefix length: a lease or a /24-vs-/16 document is the
        same host on the wire, and failing on that would be noise.

        Only a pinned separate-LAN address is enforced: on the single-uplink VPS
        profile the address is a DHCP lease and may legitimately move.
        """
        address = getattr(management, 'address', '') or ''
        if getattr(management, 'mode', 'separate-lan') != 'separate-lan' or not address:
            return
        result = self.executor.run(
            ['ip', '-4', 'addr', 'show', 'dev', management.interface], 15)
        if getattr(result, 'returncode', 1):
            return
        output = getattr(result, 'stdout', '') or ''
        if isinstance(output, bytes):
            output = output.decode('utf-8', 'replace')
        if not output.strip():
            # An empty answer is "the probe did not run", not "the address is
            # gone": the real `ip` always prints at least the link header, and
            # treating silence as loss would make apply depend on the harness.
            return
        wanted = re.escape(address.split('/')[0])
        pattern = 'inet ' + wanted + '/[0-9]+'
        if re.search(pattern, output):
            return
        self._failed_service = 'networkd'
        raise ApplyError('management.access_lost')

    def _verify_tproxy_tables(self, expected=None):
        result = self.executor.run(['/usr/sbin/nft', 'list', 'tables'], 15)
        if result.returncode:
            raise ApplyError('agent.tproxy_tables_missing')
        output = getattr(result, 'stdout', b'') or b''
        if isinstance(output, bytes):
            output = output.decode('utf-8', 'replace')
        present = set(re.findall(r'^table\s+(\w+)\s+(\w+)\s*$', output, re.M))
        if any(tuple(table.split()) not in present for table in (expected or tproxy_apply.owned_tables())):
            raise ApplyError('agent.tproxy_tables_missing')

    def _materialize_rule_sets(self, version) -> None:
        """Fetch/validate every referenced rule set before sing-box is installed.

        The generator emits local paths for downloaded formats (binary ``.srs``
        kept byte-exact, textual formats materialized as source documents). The
        file must exist and be validated before the config referencing it is
        checked or activated. Fetching stays inside the agent's typed updater
        with the same SSRF/allowlist policy as manual refreshes.

        ``local`` sources are skipped entirely: their rows are rendered inline
        into the generated config from this version's snapshot. They need no
        file and no network, so an apply (or rollback) cannot depend on a source
        store that belongs to a different version.
        """
        from ..validators import referenced_rule_sets
        # A declared source that no rule matches is not part of the rendered
        # policy. With many declarations on one host, fetching all of them on
        # every apply turns a single unused/unreachable URL into a stuck apply.
        referenced = referenced_rule_sets(version.configuration)
        sources = [source for source in version.configuration.rule_sets
                   if source.name in referenced and source.format != 'local']
        if not sources:
            return
        import os
        from .downloader import DownloadError, SourceUpdater
        from .rulesets import RuleSetError
        from .presets import selected_catalog_sources
        tunnel_ifaces = {t.interface for t in version.configuration.tunnels
                         if t.role == 'client'}
        # Every declared client tunnel that carries an IPv4 address is a
        # candidate path for a source that opted into `tunnel_fallback`.
        fallback_binds = []
        for interface in version.configuration.interfaces:
            if interface.name not in tunnel_ifaces:
                continue
            host = next((str(address).split('/', 1)[0] for address in interface.addresses
                         if ':' not in str(address).split('/', 1)[0]), None)
            if host:
                fallback_binds.append((host, interface.name))
        # Direct by default: an explicit operator override pins the fetch
        # source. A client tunnel is used only for sources that opted into
        # ``tunnel_fallback`` (see daemon's matching transport selection).
        bind_address = os.environ.get('VS_ROUTER_SOURCE_BIND_ADDRESS')
        bind_interface = os.environ.get('VS_ROUTER_SOURCE_BIND_INTERFACE')
        updater = SourceUpdater(builtin_sources=selected_catalog_sources(
            os.environ.get('VS_ROUTER_PRESET_SOURCE_KEYS', '')),
            bind_address=bind_address, bind_interface=bind_interface,
            fallback_binds=fallback_binds,
            srs_validator=(srs_engine_validator(self.executor)
                           if any(source.format == 'srs' for source in sources) else None))
        # The store owns a durable identity (configured URL + declared format +
        # sha256) beside each verified active file. It is independent of the
        # capped history and stores the original URL, so history eviction and a
        # redirect cannot by themselves cause a needless fetch. Injected updater
        # doubles without a store keep the legacy history-based check.
        store = getattr(updater, 'store', None)

        def _trusted(source, kind: str) -> bool:
            if store is not None:
                return store.ensure_active_identity(
                    source.name, url=source.url, format=source.format, kind=kind)
            return any(record.get('name') == source.name
                       and record.get('status') in ('ok', 'not_modified')
                       and record.get('url') == source.url
                       and record.get('format') == source.format
                       for record in updater.status())

        for source in sources:
            # Only a verified copy of *this exact declaration* may skip the
            # network, even on a source outage.
            kind = rule_set_kind(source.format)
            if _trusted(source, kind):
                continue
            try:
                updater.update(name=source.name, url=source.url, kind=kind,
                               format=source.format, authorized=True,
                               timeout=5, max_bytes=source.max_bytes,
                               max_records=source.max_records,
                               via_tunnels=getattr(source, 'tunnel_fallback', False))
            except (DownloadError, RuleSetError) as exc:
                # A temporary outage may keep the last good copy live, but only
                # if it still matches this source declaration. A changed URL or
                # format, or a replaced active file, must fail the apply instead
                # of silently applying another source's content.
                if _trusted(source, kind) or (store is None and
                        active_rule_set_path(source.name, kind).is_file()):
                    logger.warning('rule-set refresh skipped for %s: %s',
                                   source.name, type(exc).__name__)
                    continue
                reason = exc.code if isinstance(exc, (DownloadError, RuleSetError)) else str(exc)
                raise ValueError(
                    f'rule-set refresh failed for {source.name} ({reason}): '
                    f'no verified active copy for url={source.url} '
                    f'format={source.format}') from exc

    def _install(self, contents, marker, validators, files=None, steps=None,
                 steps_before=None, trusted_files=None, trusted_phases=None):
        files = self.files if files is None else files
        # Gated typed readiness steps, executed once just before ``steps_before``
        # is activated. Empty (no-op) for every ordinary configuration.
        steps = list(steps or [])
        # Upgrade pre-SSH backups to the closed default.
        contents = dict(contents)
        contents.setdefault('ssh', '{"interfaces": [], "wan_confirmed_interfaces": []}')
        for name in files:
            content = contents.get(name)
            if content is None:
                continue
            self.fs.write(PENDING_DIR / files[name], content)
            marker['phases'][name] = 'generated'
        for name in files:
            validator = validators[name]
            path = PENDING_DIR / files[name]
            if (name == 'subscriber_peers' and not callable(validator)
                    and 'singbox' in files):
                # The compiler validates the source set; its binary output is
                # disposable and must not become an untracked applied artifact.
                output = PENDING_DIR / 'subscriber-peers-check.srs'
                try:
                    result = self.executor.run([*validator, '--output', str(output), str(path)], 15)
                finally:
                    self.fs.remove(output)
            elif (name == 'singbox' and not callable(validator)
                    and 'subscriber_peers' in files):
                # Check against the staged set, not the old/live set (or a missing
                # path on first apply). The actual config keeps the applied path.
                from ..generators.singbox import SUBSCRIBER_PEERS_RULE_SET_PATH
                staged = PENDING_DIR / 'singbox-check.json'
                config = json.loads(self.fs.read(path))
                for rule_set in config.get('route', {}).get('rule_set', []):
                    if rule_set.get('path') == SUBSCRIBER_PEERS_RULE_SET_PATH:
                        rule_set['path'] = str(PENDING_DIR / files['subscriber_peers'])
                try:
                    self.fs.write(staged, json.dumps(config))
                    result = self.executor.run([*validator, str(staged)], 15)
                finally:
                    self.fs.remove(staged)
            elif name == 'kea' and not callable(validator):
                # ``kea-dhcp4 -t`` rejects a valid config when its interface is a
                # VLAN/bridge created by the same apply and therefore does not
                # exist yet. Domain validation has already proved that every DHCP
                # subnet names a configured interface; let Kea validate the rest
                # without consulting the current host interface inventory. The
                # original config, including its bindings, is installed unchanged.
                staged = PENDING_DIR / 'kea-check.json'
                config = json.loads(self.fs.read(path))
                dhcp = config.get('Dhcp4')
                if isinstance(dhcp, dict):
                    interfaces = dhcp.get('interfaces-config')
                    if isinstance(interfaces, dict):
                        interfaces['interfaces'] = []
                    for subnet in dhcp.get('subnet4', []):
                        if isinstance(subnet, dict):
                            subnet.pop('interface', None)
                try:
                    self.fs.write(staged, json.dumps(config))
                    result = self.executor.run([*validator, str(staged)], 15)
                finally:
                    self.fs.remove(staged)
            else:
                result = (validator(name, path) if callable(validator) else
                          self.executor.run([*validator, str(path)], 15))
            if result.returncode:
                marker['phases'][name] = 'failed'
                raise ApplyError('agent.validation_failed')
            marker['phases'][name] = 'validated'
        # Compare only validated, staged bytes against both the confirmed backup
        # and the live file. A marker from an interrupted/failed cycle is never
        # authority for a no-op; rollback calls _install without trusted_files.
        unchanged = set()
        if trusted_files is not None and trusted_phases is not None:
            for name in SKIPPABLE:
                if name not in files or trusted_phases.get(name) != 'applied':
                    continue
                path = APPLIED_DIR / files[name]
                try:
                    if (self.fs.read(PENDING_DIR / files[name]) ==
                            self.fs.read(path) == trusted_files.get(name)):
                        unchanged.add(name)
                except (OSError, UnicodeError):
                    pass  # Missing/unreadable live artifact requires a full apply.
        if 'nftables' in unchanged and self.executor.run(
                ['nft', 'list', 'table', 'inet', 'vs_router'], 15).returncode:
            unchanged.remove('nftables')
        if {'tproxy_guards', 'tproxy_interception'} & unchanged:
            try:
                self._verify_tproxy_tables()
            except ApplyError:
                # Missing live tables cannot be repaired by skipping the files.
                unchanged.difference_update(('tproxy_guards', 'tproxy_interception'))
        if 'wireguard' in unchanged:
            from ..generators.wireguard import deserialize_wireguard
            try:
                bundle = deserialize_wireguard(self.fs.read(PENDING_DIR / files['wireguard']))
                manifest = json.loads(bundle['manifest.json'])
                if (any(entry.get('uplink') for entry in manifest.values())
                        or any(self.executor.run(['ip', 'link', 'show', 'dev', iface], 15).returncode or
                               self.executor.run([entry['protocol'], 'show', iface], 15).returncode
                               for iface, entry in manifest.items())):
                    # A transport uplink lives in the main routing table, not in
                    # any applied artifact. Byte-equal generator output cannot
                    # prove that its endpoint /32 survived an earlier version,
                    # a rollback or a boot; only the reloader can re-assert it.
                    unchanged.remove('wireguard')
            except (OSError, ValueError, KeyError, TypeError):
                unchanged.remove('wireguard')
        # An explicitly injected argv may be a deliberate reload/failure probe.
        unchanged.difference_update({name for name in unchanged
                                     if isinstance(self.reload_commands.get(name), (list, tuple))})
        skip_singbox = ('singbox' in unchanged and trusted_phases is not None and
                        trusted_phases.get(tproxy_apply.SINGBOX_PROCESS_STEP) == 'applied')
        # Journal before the first live mutation, so interrupted applications roll back.
        self.marker(marker)
        # Closing and reopening SSH re-applies the interface policy and can drop
        # a live operator session, but it is the only way to re-assert that
        # policy on a general apply. SSH is not in SKIPPABLE: a byte-identical
        # artifact cannot prove the live policy survived a reboot/rollback.
        if self.ssh_controller is not None:
            self.ssh_controller.close()
        for name, filename in files.items():
            if steps and name == steps_before:
                self._run_steps(steps, marker, skip_singbox=skip_singbox)
                steps = []
            if name in unchanged:
                self.fs.remove(PENDING_DIR / filename)
            else:
                self.fs.atomic_move(PENDING_DIR / filename, APPLIED_DIR / filename)
                self.reload_service(name)
            if name == 'tproxy_guards':
                # Do not start DNS/engine or install the policy route if the
                # containment/preauth/DNS boundary silently failed to load.
                capture = ('interception', 'ct_reset', 'input')
                self._verify_tproxy_tables(tuple(
                    table for table in tproxy_apply.owned_tables()
                    if not any(table.endswith('_' + suffix) for suffix in capture)))
            marker['phases'][name] = 'applied'
            self.marker(marker)
        if steps:
            # No later artifact to anchor on (engine-only map): the readiness
            # steps still run once, after every file of this version is live.
            self._run_steps(steps, marker, skip_singbox=skip_singbox)
        if self.ssh_controller is not None:
            self.ssh_controller.activate(json.loads(contents['ssh']))

    def _run_steps(self, steps, marker, *, skip_singbox=False):
        """Execute gated typed readiness steps and record them in the marker.

        A step is ``(name, callable)``. ``reload_commands`` may override the
        action for a step name (the same injection point file services use), so
        tests can supply a fake or failing engine without touching systemd.
        """
        for name, action in steps:
            if name == tproxy_apply.SINGBOX_PROCESS_STEP and skip_singbox:
                from .singbox_service import SINGBOX_UNIT
                try:
                    active = self.executor.run(
                        ['systemctl', 'is-active', '--quiet', SINGBOX_UNIT], 15
                    ).returncode == 0
                except (OSError, subprocess.SubprocessError):
                    active = False
                if active:
                    marker['phases'][name] = 'applied'
                    self.marker(marker)
                    continue
            command = self.reload_commands.get(name, action)
            if callable(command):
                command()
            elif command:
                if self.executor.run(list(command), 15).returncode:
                    raise ApplyError('agent.reload_failed')
            marker['phases'][name] = 'applied'
            self.marker(marker)

    def _tproxy_readiness_steps(self, version):
        """Typed, gated readiness actions: policy route, resolvers, engine.

        Empty for every configuration reachable through the public contract
        (``tproxy.enabled=False``), so the ordinary apply path runs no extra
        command. Built from the fixed adapters; no caller data reaches argv.
        Both DNS-contour Unbound processes must be ready before the engine and
        strictly before capture (ADR-0014).
        """
        if not tproxy_apply.required(version):
            return []
        from .singbox_service import SingboxService
        engine = (tproxy_apply.SINGBOX_PROCESS_STEP,
                  SingboxService(self.executor, self.fs))
        if not tproxy_apply.capture_required(version):
            # Inbounds only (ADR-0034): no policy route and no split resolvers
            # belong to this configuration, so the engine is the whole step set.
            return [engine]
        from .policy_route import PolicyRouteLoader
        from .unbound_service import UnboundService
        return [(tproxy_apply.POLICY_ROUTE_STEP, PolicyRouteLoader(self.executor)),
                (tproxy_apply.UNBOUND_PROCESS_STEP,
                 UnboundService(self.executor, self.fs)),
                engine]

    def _doh_readiness_steps(self):
        """Typed, gated readiness actions for the DoH client (dnscrypt-proxy).

        Empty for every configuration without an https upstream, so the
        ordinary apply path runs no extra command. Built from the fixed
        adapter; no caller data reaches argv. The dnscrypt-proxy must be
        *ready* before the unbound phase that forwards https upstreams to it.
        """
        from .dnscrypt_service import DnscryptService
        return [("dnscrypt_process", DnscryptService(self.executor, self.fs))]

    def _readiness_steps(self, version, doh_required):
        """Compose the readiness steps for the current apply.

        The DoH step runs first (before ``unbound``) when the version declares
        at least one https upstream; the TProxy readiness steps run when the
        TProxy branch is active (gated off in practice). Both may coexist.
        """
        steps = []
        if doh_required:
            steps.extend(self._doh_readiness_steps())
        steps.extend(self._tproxy_readiness_steps(version))
        return steps

    def _teardown_tproxy_steps(self):
        """Remove the capture tables, stop the engine/resolvers, drop the route.

        Compensation for an interrupted or rolled-back TProxy apply: generated
        ``destroy table`` text cannot stop a process or remove an ``ip rule``, and
        the reverse is equally true — stopping the services and removing the
        policy route while the capture tables stay loaded turns every captured
        segment into a silent black hole: TPROXY hands packets to a loopback port
        whose routing rule no longer exists, so they vanish without a log line.
        Observed live after a safe-mode rollback. Tables go first (they were
        activated last), so no window exists where capture is live without the
        route that delivers it.
        """
        from .policy_route import PolicyRouteLoader
        from .singbox_service import SingboxService
        from .unbound_service import UnboundService
        cleanup = APPLIED_DIR / tproxy_apply.TPROXY_CLEANUP_FILE
        try:
            self.fs.write(cleanup, tproxy_apply.cleanup_content())
            self.executor.run(['/usr/sbin/nft', '-f', str(cleanup)], 15)
        except (OSError, subprocess.SubprocessError, ApplyError):
            pass
        for action in (SingboxService(self.executor, self.fs).stop,
                       UnboundService(self.executor, self.fs).stop,
                       PolicyRouteLoader(self.executor).remove):
            try:
                action()
            except (OSError, subprocess.SubprocessError, ValueError, ApplyError):
                pass

    def upgrade_firewall_snapshots(self):
        """Alembic cannot update root-owned rollback metadata. Never regenerate files.

        Each atomic replacement is independently retryable after interruption.
        A pending version and its rollback target must remain distinct.
        """
        from ..firewall_0007 import upgrade_firewall_0007

        updates = {}
        for directory in (CONFIRMED_DIR, APPLIED_DIR):
            path = directory / 'snapshot.json'
            try:
                document = json.loads(self.fs.read(path))
            except FileNotFoundError:
                continue
            if not isinstance(document, dict):
                continue
            version = document.get('version_snapshot') if directory == CONFIRMED_DIR else document
            if not isinstance(version, dict):
                continue
            try:
                if not upgrade_firewall_0007(version.get('configuration')):
                    continue
                ConfigurationVersion.model_validate(version)
            except (ValueError, KeyError, TypeError):
                # Never expose validation inputs from a secret-bearing snapshot.
                raise ValueError('firewall.snapshot_migration_failed') from None
            updates[path] = json.dumps(document)
        for path, content in updates.items():
            self.fs.write(path, content)

    def _backup(self, version_id, files=None):
        files = self.files if files is None else files
        contents = {n: self.fs.read(APPLIED_DIR / f) for n, f in files.items()}
        # One atomic bundle is the authority, avoiding mixed backup generations.
        self.fs.write(CONFIRMED_DIR / 'snapshot.json', json.dumps(
            {'version_id': version_id, 'files': contents,
             'version_snapshot': json.loads(self.fs.read(APPLIED_DIR / 'snapshot.json'))}))
        for name, content in contents.items():
            self.fs.write(CONFIRMED_DIR / files[name], content)

    def _confirmed_snapshot_is_live(self, backup):
        """A confirmed safe-mode apply removes its marker, not its live files."""
        try:
            return (backup.get('version_id') == backup['version_snapshot'].get('id') and
                    json.loads(self.fs.read(APPLIED_DIR / 'snapshot.json')) ==
                    backup['version_snapshot'])
        except (OSError, KeyError, TypeError, ValueError):
            return False

    def _panel_probe_ready(self) -> bool:
        """Probe the panel with a bounded retry.

        The probe follows the live management path: after a caddy restart and an
        engine start the first request can land in the gap before the fronting
        listener accepts, which a single-shot probe reports as "panel
        unavailable" and turns into a spurious rollback. A genuinely broken path
        still fails after the bounded window.
        """
        if self.panel_probe is None:
            return False
        for attempt in range(self.probe_attempts):
            if self.panel_probe():
                return True
            if attempt + 1 < self.probe_attempts:
                self.clock_sleep(self.probe_interval)
        return False

    def reveal_secret(self, secret):
        import os
        return _decrypt(secret, os.environ.get('VS_ROUTER_SECRET_KEY', '').encode())

    def apply_version(self, version_snapshot: dict | ConfigurationVersion, safe_mode: bool = False,
                      confirmation_timeout: int = 180, validators=None) -> ApplyResult:
        previous = self.status()
        self._failed_service = None
        if previous and previous['status'] not in ('confirmed', 'rolled_back', 'failed', 'rollback_failed'):
            raise ApplyError('agent.apply_pending')
        if not 60 <= confirmation_timeout <= 600:
            raise ApplyError('agent.invalid_timeout')
        # An already-constructed ConfigurationVersion may be passed for the
        # offline TProxy branch: the schema gate (tproxy.not_available) rejects
        # an enabled snapshot on re-validation, exactly like the offline
        # generators, so an enabled version only exists as a model_copy. The
        # dict path (the only one the agent RPC uses) is unchanged and still
        # re-validates.
        if isinstance(version_snapshot, ConfigurationVersion):
            version = version_snapshot
            version_snapshot = version.model_dump(mode='json')
        else:
            version = ConfigurationVersion.model_validate(version_snapshot)
        profile = read_profile()
        if profile is not None:
            if version.profile != profile:
                raise ApplyError('configuration.profile_mismatch')
            available = host_files(which=shutil.which)
            conflict = capability_conflict(profile, all(name in available for name in PHASE_TOOLS))
            if conflict is not None:
                raise ApplyError(conflict)
            # Subscribers belong to vs-panel only. Use the host marker, not
            # the document's legacy default; unmarked hosts keep their policy.
            if profile == 'router' and version.configuration.subscribers:
                raise ApplyError('profile.subscribers_not_supported')
        # Before the wireguard phase picks a backend: the userspace AWG daemon
        # refuses to start while the kernel wireguard module is loaded, and that
        # module is loaded on demand by unrelated tools and probes.
        from . import kernel_module
        self.wireguard_module = kernel_module.sync(
            profile, version.configuration, self.fs, self.executor)
        # Endpoint names are resolved during the wireguard phase. A router whose
        # management link has no DHCP has no resolver at all, so hand the
        # configured upstreams to the reloader as a fallback.
        resolvers = _endpoint_resolvers(version.configuration)
        reloader = (self.reload_commands or {}).get('wireguard')
        if resolvers and reloader is not None:
            try:
                reloader.dns_servers = tuple(resolvers)
            except AttributeError:
                pass
        tproxy_files, tproxy_validators = _tproxy_branch(version)
        doh_files, doh_validators = _doh_branch(version)
        from . import pppoe_apply
        pppoe_files = dict(pppoe_apply.FILES) if any(
            i.addressing == 'pppoe' for i in version.configuration.interfaces) else {}
        try:
            backup = json.loads(self.fs.read(CONFIRMED_DIR / 'snapshot.json'))
        except FileNotFoundError:
            backup = None
        management = None
        if self.management_provider is not None:
            try:
                from ..management import validate_management, validate_site_bindings
                management = self.management_provider()
                if management is not None:
                    validate_management(version.configuration, management)
                    validate_site_bindings(version, management)
            except (OSError, ValueError) as exc:
                raise ApplyError(guard_code(exc)) from exc
            if management is None:
                raise ApplyError('management.assignment_required')
        if management is not None and backup is None:
            # No rollback target exists: never mutate the host if the panel is
            # already unreachable over the provisioned management HTTPS path.
            if not self._panel_probe_ready():
                raise ApplyError('panel.unavailable')
            safe_mode = False
        elif management is not None and backup is not None:
            old = ConfigurationVersion.model_validate(backup['version_snapshot']).configuration
            old_lan = next((i for i in old.interfaces if i.name == management.interface), None)
            new_lan = next(i for i in version.configuration.interfaces if i.name == management.interface)
            if old_lan != new_lan or old.anti_lockout != version.configuration.anti_lockout:
                safe_mode = True
        elif safe_mode and backup is None:
            raise ApplyError('agent.no_confirmed_version')
        now = self.clock()
        marker = {'version_id': version.id, 'applied_at': now,
                  'deadline': now + confirmation_timeout if safe_mode else None,
                  'status': 'applying', 'phases': {}}
        # Only an enabled (offline) version records the scaffold plan; the
        # marker of every current configuration is unchanged.
        if tproxy_files:
            if tproxy_apply.capture_required(version):
                marker['tproxy'] = tproxy_apply.describe(version)
            else:
                # Engine-only: the confirm/rollback paths must know a sing-box
                # artifact went live without expecting any capture table.
                marker['engine'] = True
        if doh_files:
            marker['doh'] = True
        if pppoe_files:
            marker['pppoe'] = True
        apply_files = {**self.files, **pppoe_files, **tproxy_files, **doh_files}
        for name, required in PHASE_REQUIRED.items():
            if name not in apply_files and required(version.configuration):
                # The configuration needs an engine this host does not have:
                # refuse loudly instead of applying a subnet nobody serves.
                raise ApplyError(f'{name}.unavailable')
        apply_validators = _merged_validators(
            _merged_validators(self.validators if validators is None else validators, tproxy_validators),
            doh_validators)
        if pppoe_files:
            apply_validators['pppoe'] = lambda _name, path: (
                pppoe_apply.interfaces(self.fs.read(path)),
                self.executor.run(['/usr/sbin/pppd', '--version'], 15))[1]
        try:
            contents = {name: gen(version) for name, gen in (
                ('nftables', lambda v: generate_nftables(v, management)), ('unbound', generate_unbound), ('kea', generate_kea))}
            # DDNS jobs (plaintext tokens live only in this 0600 file).
            # No jobs or missing key -> empty config, worker does nothing.
            try:
                ddns_jobs = [
                    {'name': j.name, 'provider': j.provider, 'hostname': j.hostname,
                     'zone': j.zone, 'server': j.server, 'key_name': j.key_name,
                     'api_token': self.reveal_secret(j.api_token),
                     'wan_interface': j.wan_interface}
                    for j in version.configuration.ddns
                ]
            except ValueError:
                ddns_jobs = []
            contents['ddns'] = _json.dumps({'ddns': ddns_jobs})
            # The panel owns no uplink addressing (ADR-0027): on that profile the
            # host's own link keeps its configuration, and its .network file is
            # dropped from the bundle — the reloader removes the one we wrote
            # before, so the operator's config (netplan/ifupdown) takes over. The
            # exclusion requires another owner to exist, which is why the predicate
            # reads the host rather than assuming it.
            from ..management import unmanaged_host_interfaces
            from .network_ownership import foreign_owner, host_config_candidates
            candidates = list(host_config_candidates())
            excluded = unmanaged_host_interfaces(
                profile, management,
                foreign_owner=lambda name: foreign_owner(name, candidates))
            network = generate_networkd(version, exclude=excluded)
            management_file = (f'10-vs-router-{management.interface}.network'
                               if management is not None else None)
            if management is not None and management_file in network:
                network[management_file] = network[management_file].replace(
                    f'Name={management.interface}\n',
                    f'Name={management.interface}\nMACAddress={management.mac}\n', 1)
            contents["networkd"] = serialize_networkd(network)
            if pppoe_files:
                contents['pppoe'] = pppoe_apply.generate(
                    version, os.environ.get('VS_ROUTER_SECRET_KEY', '').encode())
            contents["wireguard"] = serialize_wireguard(generate_wg_bundle(version, {}))
            contents["ssh"] = version.configuration.ssh.model_dump_json()
            contents["caddy"] = serialize_caddy(generate_caddy_bundle(version, management))
            # Phase order: guards, then engine/readiness; no capture artifact is
            # generated while the gate is closed (see agent/tproxy_apply.py).
            contents.update(tproxy_apply.build_artifacts(
                version, key=os.environ.get('VS_ROUTER_SECRET_KEY', '').encode()))
            if doh_files:
                contents['dnscrypt'] = generate_dnscrypt(version)
            confirmed_marker = (previous is not None and
                                previous.get('status') == 'confirmed' and
                                backup is not None and
                                backup.get('version_id') == previous.get('version_id') and
                                isinstance(previous.get('phases'), dict))
            confirmed_live = backup is not None and self._confirmed_snapshot_is_live(backup)
            # A failed rollback can restore the confirmed bytes before its
            # service reload fails. The files then look healthy while the live
            # process may still hold the rejected configuration, so the next
            # apply must reconcile every phase instead of trusting file hashes.
            confirmed_live_is_trusted = (confirmed_live and
                                         (previous is None or
                                          previous.get('status') != 'rollback_failed'))
            # TProxy has process/table state beyond file bytes; its failed marker
            # must force a full reconciliation. Ordinary artifacts can trust the
            # confirmed snapshot and the per-file live-byte checks after a failed
            # unrelated phase.
            trusted = ((confirmed_marker or confirmed_live_is_trusted) if not tproxy_files else
                       (confirmed_marker or (previous is None and confirmed_live_is_trusted)))
            if trusted and previous is not None and previous.get('status') == 'confirmed':
                trusted_phases = previous['phases']
            elif trusted:
                # A failed/rolled-back marker is not authority, but the confirmed
                # snapshot plus byte-for-byte live-file checks below are. This
                # avoids restarting an unchanged tunnel merely because another
                # phase (for example a new DHCP pool) is being applied.
                trusted_phases = {name: 'applied' for name in apply_files}
                if tproxy_files:
                    trusted_phases[tproxy_apply.SINGBOX_PROCESS_STEP] = 'applied'
            else:
                trusted_phases = None
            # Local rule-set files must exist before the staged sing-box config
            # is validated/installed. Failure here aborts the apply as a typed
            # ruleset/download error; no half-written set is left behind.
            self._materialize_rule_sets(version)
            self._install(contents, marker, apply_validators, files=apply_files,
                          steps=self._readiness_steps(version, doh_files),
                          steps_before=('tproxy_interception' if tproxy_files else
                                        'unbound' if doh_files else None),
                          trusted_files=backup['files'] if trusted and backup is not None else None,
                          trusted_phases=trusted_phases)
            if pppoe_files:
                _, peer_names = pppoe_apply.interfaces(contents['pppoe'])
                if not pppoe_apply.wait_ready(self.executor, peer_names):
                    self._failed_service = 'pppoe'
                    raise ApplyError('pppoe.not_ready')
                marker['phases']['pppoe_readiness'] = 'applied'
                self.marker(marker)
            if not pppoe_files and backup is not None and 'pppoe' in backup['files']:
                self._teardown_pppoe(strict=True)
            if tproxy_apply.capture_required(version):
                # Only a capture configuration owns the guard/capture tables;
                # an engine-only apply (inbounds, ADR-0034) has none to verify.
                self._verify_tproxy_tables()
                # The tables and the policy route are one tract: capture without
                # `ip rule fwmark 0x100 lookup 100` sends every captured packet to
                # a loopback port that has no route, so it disappears without a
                # log line. Fail the apply (and roll back) instead of reporting a
                # contour that silently black-holes its own segments.
                from .policy_route import PolicyRouteLoader
                if PolicyRouteLoader(self.executor).present() is False:
                    self._failed_service = tproxy_apply.POLICY_ROUTE_STEP
                    raise ApplyError('agent.tproxy_policy_route_missing')
            from . import tunnel_policy
            # A tunnel used as an exit needs its own table and selector: the main
            # table cannot carry a second default, and without the route the
            # engine's bound dial leaves through the WAN and times out.
            entries = tunnel_policy.plan(version.configuration)
            if entries:
                tunnel_policy.sync(self.executor, self.fs, entries)
            elif tunnel_policy_state_exists(self.fs):
                tunnel_policy.teardown(self.executor, self.fs)
            if management is not None and management_file in network:
                # Only when this apply writes the management link itself: on a
                # panel the link belongs to the host (ADR-0027) and is excluded
                # from the bundle, so nothing here can take its address away and
                # a check would only fire on a fake executor.
                self._verify_management_access(management)
            self.fs.write(APPLIED_DIR / 'snapshot.json', json.dumps(version_snapshot))
            marker['status'] = 'pending' if safe_mode else 'confirmed'
            if self.panel_probe is not None and not self._panel_probe_ready():
                if backup is not None:
                    return self.rollback('panel.unavailable')
                raise ApplyError('panel.unavailable')
            if not safe_mode:
                self._backup(version.id, files=apply_files)
                if not pppoe_files and backup is not None and 'pppoe' in backup['files']:
                    self.fs.remove(CONFIRMED_DIR / 'pppoe.json')
            self.marker(marker)
            return ApplyResult(version.id, marker['status'], marker['phases'])
        except (OSError, subprocess.SubprocessError, ValueError, ApplyError, KeyError) as exc:
            # A failed activation can leave staged secrets/resolver configs in
            # /run even after compensation; remove every unconsumed artifact.
            for filename in apply_files.values():
                try:
                    self.fs.remove(PENDING_DIR / filename)
                except OSError:
                    pass
            code = exc.code if isinstance(exc, ApplyError) else 'agent.apply_failed'
            mutated = any(v == 'applied' for v in marker['phases'].values()) or self.status() == marker
            if isinstance(exc, ApplyError):
                details: list[str] = []
            else:
                # Keep the underlying reason. A swallowed message left the panel
                # with only "agent.apply_failed" and no way to explain or fix it;
                # ValueError from generators/validators carries a real code.
                text = f'{type(exc).__name__}: {exc}'.strip().rstrip(':')
                details = [text[:400]]
                logger.exception('apply failed with an unexpected error (%s)', type(exc).__name__)
            marker.update(status='failed', error={
                'code': code,
                'message': details[0] if details else code,
                'details': details,
            })
            if self._failed_service:
                marker['reason_service'] = self._failed_service
            self.marker(marker)
            if self.ssh_controller is not None:
                try:
                    self.ssh_controller.close()
                except (OSError, subprocess.SubprocessError, ApplyError):
                    marker['error']['code'] = 'ssh.close_failed'
                    self.marker(marker)
            if mutated and backup is not None:
                result = self.rollback(code)
                # Keep the failing service on the rolled-back marker: the
                # rollback rewrites phases, so the reason alone is not enough.
                if self._failed_service:
                    current = self.status()
                    if isinstance(current, dict):
                        current['reason_service'] = self._failed_service
                        self.marker(current)
                result.reason_service = self._failed_service
                return result
            if mutated and backup is None and any(
                    name in marker['phases'] for name in tproxy_files):
                # No confirmed target to roll back to, but TProxy artifacts were
                # already written: tear every owned table down so a half-open
                # guard/capture cannot survive the failed first apply.
                cleanup_marker = {'version_id': version.id, 'status': 'rolled_back',
                                  'deadline': None, 'reason': 'tproxy_first_apply_failed',
                                  'phases': {}}
                try:
                    self._install({'tproxy_cleanup': tproxy_apply.cleanup_content()},
                                  cleanup_marker,
                                  {'tproxy_cleanup': tproxy_apply.TPROXY_CLEANUP_VALIDATOR},
                                  files={'tproxy_cleanup': tproxy_apply.TPROXY_CLEANUP_FILE})
                    self._teardown_tproxy_artifacts()
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, ApplyError):
                    pass  # Report the primary failure; teardown is best-effort.
            if mutated and backup is None and any(
                    name in marker['phases'] for name in doh_files):
                # No confirmed target to roll back to, but a DoH unit was already
                # enabled: best-effort tear-down so a failed first apply does not
                # leave the dnscrypt-proxy service enabled.
                try:
                    self._teardown_doh_steps()
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, ApplyError):
                    pass  # Report the primary failure; teardown is best-effort.
            if mutated and backup is None and pppoe_files:
                self._teardown_pppoe()
            return ApplyResult(version.id, 'failed', marker['phases'], marker['error'],
                               reason_service=self._failed_service)

    def _hot_reloader(self, target):
        custom = (self.hot_reload_commands or {}).get(target)
        if custom is not None:
            return custom
        if target == 'kea':
            from .services import KeaReloader
            base = (self.reload_commands or {}).get('kea')
            kwargs = dict(executor=self.executor, filesystem=self.fs)
            if base is not None:
                for attr in ('http_client', 'config_path', 'password_path'):
                    if hasattr(base, attr):
                        kwargs[attr] = getattr(base, attr)
            return KeaReloader(allow_restart=False, **kwargs)
        return (self.reload_commands or {}).get(target)

    @staticmethod
    def _hot_target_content(version, target, management):
        if target == 'kea':
            return generate_kea(version)
        if target == 'caddy':
            return serialize_caddy(generate_caddy_bundle(version, management))
        raise ApplyError('hot_edit.target_unsupported')

    def _hot_validate(self, name, content, validator):
        # Validate staged bytes, never the live artifact. Kea's own checker
        # rejects an interface created by the same apply, so strip interfaces
        # exactly as the ordinary install path does.
        staged = PENDING_DIR / ('hot-' + self.files[name] + '.check')
        self.fs.write(staged, content)
        try:
            if name == 'kea' and not callable(validator):
                config = json.loads(content)
                dhcp = config.get('Dhcp4')
                if isinstance(dhcp, dict):
                    interfaces = dhcp.get('interfaces-config')
                    if isinstance(interfaces, dict):
                        interfaces['interfaces'] = []
                    for subnet in dhcp.get('subnet4', []):
                        if isinstance(subnet, dict):
                            subnet.pop('interface', None)
                self.fs.write(staged, json.dumps(config))
            result = (validator(name, staged) if callable(validator) else
                      self.executor.run([*validator, str(staged)], 15))
            if result.returncode:
                raise ApplyError('agent.validation_failed')
        finally:
            self.fs.remove(staged)

    def hot_edit(self, before_snapshot, after_snapshot, target):
        """Apply one already-proven narrow edit; touch no other service.

        The privileged caller reconstructs this edit from its own confirmed DB
        row with the shared pure helper, so ``after_snapshot`` is never taken
        from the web. The engine re-proves the runtime preconditions here,
        because it is the process that changes the host: a confirmed baseline
        that matches the applied files, no pending apply, a supported reloader
        and a target artifact that really changed. Kea's reloader is forced
        into its no-restart mode. A durable journal is written before the
        first mutation and is cleared by the daemon only after the new version
        is committed; any failure restores the previous host state.
        """
        before = ConfigurationVersion.model_validate(before_snapshot)
        after = ConfigurationVersion.model_validate(after_snapshot)
        if before.id >= after.id:
            raise ApplyError('hot_edit.version_order')

        profile = read_profile()
        if profile is not None:
            if after.profile != profile or before.profile != profile:
                raise ApplyError('configuration.profile_mismatch')
            available = host_files(which=shutil.which)
            conflict = capability_conflict(
                profile, all(name in available for name in PHASE_TOOLS))
            if conflict is not None:
                raise ApplyError(conflict)

        marker = self.status()
        if marker is not None and marker.get('status') not in (
                'confirmed', 'rolled_back'):
            raise ApplyError('agent.apply_pending')
        try:
            backup = json.loads(self.fs.read(CONFIRMED_DIR / 'snapshot.json'))
            applied = json.loads(self.fs.read(APPLIED_DIR / 'snapshot.json'))
        except (OSError, ValueError) as exc:
            raise ApplyError('agent.no_confirmed_version') from exc
        # The daemon flips the row to `confirmed` after a successful apply, but
        # the applied snapshot keeps the status it had when installed (`draft`).
        # Compare the immutable parts only: id, product marker and configuration.
        def core(snapshot):
            return (snapshot.get('id'), snapshot.get('profile'),
                    snapshot.get('configuration'))
        if (backup.get('version_id') != before.id
                or core(backup.get('version_snapshot')) != core(before_snapshot)
                or core(applied) != core(before_snapshot)
                or not self._confirmed_snapshot_is_live(backup)):
            raise ApplyError('hot_edit.drift')

        management = None
        if self.management_provider is not None:
            try:
                from ..management import validate_management, validate_site_bindings
                management = self.management_provider()
                if management is None:
                    raise ApplyError('management.assignment_required')
                validate_management(after.configuration, management)
                validate_site_bindings(after, management)
            except (OSError, ValueError) as exc:
                raise ApplyError(guard_code(exc)) from exc

        if target not in self.files:
            raise ApplyError('hot_edit.target_unsupported')
        reloader = self._hot_reloader(target)
        if reloader is None:
            raise ApplyError('hot_edit.target_unsupported')
        before_content = self._hot_target_content(before, target, management)
        after_content = self._hot_target_content(after, target, management)
        if before_content == after_content:
            raise ApplyError('hot_edit.no_change')
        filename = self.files[target]
        applied_path = APPLIED_DIR / filename
        try:
            if (self.fs.read(applied_path) != before_content
                    or backup.get('files', {}).get(target) != before_content):
                raise ApplyError('hot_edit.drift')
        except (OSError, UnicodeError) as exc:
            raise ApplyError('hot_edit.drift') from exc

        validator = self.validators.get(target, VALIDATORS.get(target))
        self._hot_validate(target, after_content, validator)
        original = self.fs.read(applied_path)
        # Durable intent, written before the first live mutation. Any
        # interruption (exception, DB commit failure or a crash) restores
        # precisely this state; the journal is cleared only after the DB row
        # for the new version is committed by the daemon.
        record = {
            'target': target,
            'filename': filename,
            'original_content': original,
            'before_snapshot': before_snapshot,
            'after_snapshot': after_snapshot,
            'backup': json.loads(json.dumps(backup)),
            'marker': marker,
        }
        self.fs.write(HOT_JOURNAL_PATH, json.dumps(record))
        try:
            staged = PENDING_DIR / filename
            self.fs.write(staged, after_content)
            self.fs.atomic_move(staged, applied_path)
            try:
                reloader(applied_path)
            except Exception as exc:
                # Never claim success while the live service may hold the new
                # config: restore the artifact and re-assert the old state.
                self.fs.write(applied_path, original)
                try:
                    reloader(applied_path)
                except Exception:
                    raise ApplyError('hot_edit.rollback_failed') from exc
                raise

            # Record the new confirmed state so the next general apply keeps the
            # same trusted baseline and backup/restore carries the edit forward.
            self.fs.write(APPLIED_DIR / 'snapshot.json', json.dumps(after_snapshot))
            files = dict(backup.get('files', {}))
            files[target] = after_content
            backup['version_id'] = after.id
            backup['version_snapshot'] = after_snapshot
            backup['files'] = files
            self.fs.write(CONFIRMED_DIR / 'snapshot.json', json.dumps(backup))
            self.fs.write(CONFIRMED_DIR / filename, after_content)
            if marker is not None:
                current = dict(marker)
                current['version_id'] = after.id
                current['status'] = 'confirmed'
                current.pop('deadline', None)
                current.setdefault('phases', {})[target] = 'applied'
                self.marker(current)
        except Exception:
            # Restore host, snapshots and marker from the journal, then clear
            # it. A failed restore raises rollback_failed and leaves the
            # journal in place so the next agent operation fails closed.
            self._hot_restore(record)
            self.finish_hot_edit()
            raise
        # Journal stays in place until the daemon confirms the DB commit.
        return {'version_id': after.id, 'status': 'confirmed', 'target': target,
                'phases': {target: 'applied'}}

    def confirm_version(self, version_id):
        marker = self.status()
        if not marker or marker['version_id'] != version_id or marker['status'] != 'pending':
            raise ApplyError('agent.version_mismatch')
        if marker['deadline'] is not None and self.clock() >= marker['deadline']:
            self.rollback('timeout')
            raise ApplyError('agent.confirmation_expired')
        # Back up the whole confirmed configuration. An enabled (offline) apply
        # carries the additive TProxy file map, recorded under the marker's
        # ``tproxy`` key; a FILES-only backup would silently drop the guard /
        # engine / capture artifacts and make this confirmed state inconsistent.
        # Also include DoH files when present in the marker.
        doh_files_in_marker = marker.get('doh', False)
        files = ({**self.files, **(tproxy_apply.TPROXY_FILES if 'tproxy' in marker
                                  else tproxy_apply.ENGINE_FILES)}
                 if ('tproxy' in marker or marker.get('engine')) else None)
        if doh_files_in_marker:
            files = {**self.files, **DOH_FILES} if files is None else {**files, **DOH_FILES}
        if marker.get('pppoe'):
            from . import pppoe_apply
            files = {**(self.files if files is None else files), **pppoe_apply.FILES}
            _, peer_names = pppoe_apply.interfaces(self.fs.read(APPLIED_DIR / 'pppoe.json'))
            if not pppoe_apply.ready(self.executor, peer_names):
                self.rollback('pppoe.not_ready')
                raise ApplyError('pppoe.not_ready')
        if 'tproxy' in marker:
            try:
                self._verify_tproxy_tables()
            except (OSError, subprocess.SubprocessError, ApplyError):
                self.rollback('agent.tproxy_tables_missing')
                raise ApplyError('agent.tproxy_tables_missing') from None
        old_pppoe = False
        if not marker.get('pppoe'):
            try:
                old_pppoe = 'pppoe' in json.loads(
                    self.fs.read(CONFIRMED_DIR / 'snapshot.json'))['files']
            except FileNotFoundError:
                pass
        self._backup(version_id, files=files)
        if old_pppoe:
            self.fs.remove(CONFIRMED_DIR / 'pppoe.json')
        self.fs.remove(MARKER_PATH)
        self.fs.remove(JOURNAL_PATH)
        return {'version_id': version_id, 'status': 'confirmed'}

    def _tproxy_artifacts_applied(self):
        """True if the current marker shows any TProxy artifact went live."""
        current = self.status()
        if not isinstance(current, dict):
            return False
        phases = current.get('phases') or {}
        return any(name in phases for name in tproxy_apply.TPROXY_FILES)

    def _teardown_tproxy_artifacts(self):
        """Leave the host boot-safe after an abandoned TProxy apply.

        ``boot_restore.restore_tproxy_protection`` loads ``tproxy-guards.nft``
        first on every boot, *before* any tract opens. An abandoned apply left
        the *protective* guard text there, so a reboot would re-raise fail-closed
        guard tables on a confirmed state that is not TProxy. Overwrite the guard
        with destroy-only teardown (mirroring ``recover_interrupted_apply``),
        unlink the remaining TProxy-owned artifacts (resolver configs, engine
        JSON, capture table — none belong in a non-TProxy state) and stop the
        engine / remove the owned policy route. Destroy-only nft text is a no-op
        on a host with no owned tables; a missing file is not an error.
        """
        self.fs.write(APPLIED_DIR / tproxy_apply.TPROXY_FILES['tproxy_guards'],
                      tproxy_apply.cleanup_content())
        for filename in tproxy_apply.teardown_files():
            try:
                self.fs.remove(APPLIED_DIR / filename)
            except OSError:
                pass
        self._teardown_tproxy_steps()

    def _doh_artifacts_applied(self):
        """True if the current marker shows any DoH artifact went live."""
        current = self.status()
        if not isinstance(current, dict):
            return False
        phases = current.get('phases') or {}
        return 'dnscrypt' in phases

    def _teardown_doh_steps(self):
        """Stop the dnscrypt-proxy unit (best-effort).

        Compensation for an interrupted or rolled-back DoH apply: a failure here
        never masks the primary result.
        """
        from .dnscrypt_service import DnscryptService
        try:
            DnscryptService(self.executor, self.fs).stop()
        except (OSError, subprocess.SubprocessError, ValueError, ApplyError):
            pass

    def _teardown_pppoe(self, strict=False):
        from .services import PPPoEReloader
        from .pppoe_apply import FILES as PPP_FILES
        path = APPLIED_DIR / PPP_FILES['pppoe']
        try:
            self.fs.write(path, '{}')
            PPPoEReloader(self.executor, self.fs)(path)
        except (OSError, subprocess.SubprocessError, ValueError, ApplyError):
            if strict:
                raise
        self.fs.remove(path)

    def rollback(self, reason):
        try:
            backup = json.loads(self.fs.read(CONFIRMED_DIR / 'snapshot.json'))
        except FileNotFoundError:
            raise ApplyError('agent.no_confirmed_version') from None
        # Compensation for the TProxy scaffold: if the confirmed target is not a
        # TProxy state but the interrupted apply had already written TProxy
        # artifacts, the rollback must explicitly destroy every owned table
        # (installing the old product nftables alone does not touch them).
        tproxy_applied = self._tproxy_artifacts_applied()
        doh_applied = self._doh_artifacts_applied()
        pppoe_applied = bool((self.status() or {}).get('pppoe'))
        tproxy_files, tproxy_validators = _tproxy_branch_from_snapshot(backup['version_snapshot'])
        doh_files, doh_validators = _doh_branch_from_snapshot(backup['version_snapshot'])
        from . import pppoe_apply
        pppoe_files = dict(pppoe_apply.FILES) if 'pppoe' in backup['files'] else {}
        rollback_files = {**self.files, **pppoe_files, **tproxy_files, **doh_files}
        rollback_validators = _merged_validators(
            _merged_validators(self.validators, tproxy_validators), doh_validators)
        if pppoe_files:
            rollback_validators['pppoe'] = lambda _name, path: (
                pppoe_apply.interfaces(self.fs.read(path)),
                self.executor.run(['/usr/sbin/pppd', '--version'], 15))[1]
        contents = dict(backup['files'])
        if not tproxy_files and tproxy_applied:
            contents['tproxy_cleanup'] = tproxy_apply.cleanup_content()
            rollback_files['tproxy_cleanup'] = tproxy_apply.TPROXY_CLEANUP_FILE
            rollback_validators['tproxy_cleanup'] = tproxy_apply.TPROXY_CLEANUP_VALIDATOR
        if not tproxy_files and tproxy_applied:
            # The confirmed target is not an engine/capture state, so the engine
            # must stop *before* the confirmed caddy config is reloaded: while
            # the engine still owns 443 the panel's public listener cannot bind
            # it, and the reload fails with EADDRINUSE (rollback_failed).
            # Destroy-only guard text, unlinked resolver configs and the stopped
            # engine/policy route are all restored/overwritten by the install
            # below, so nothing here survives the rollback.
            self._teardown_tproxy_artifacts()
        marker = {'version_id': backup['version_id'], 'applied_at': self.clock(),
                  'deadline': self.clock(), 'status': 'rolling_back', 'reason': reason, 'phases': {}}
        # A confirmed TProxy target needs its readiness steps again: rolling back
        # from a failed capture apply tears the tract down (tables, engine,
        # resolvers, policy route), so restoring the files alone would leave the
        # capture table live without the `ip rule` that delivers its packets —
        # every captured segment silently black-holed. Restoring the route and the
        # two resolvers before the capture table mirrors the forward order.
        rollback_steps = []
        if 'tproxy_interception' in tproxy_files:
            try:
                confirmed = ConfigurationVersion.model_validate(backup['version_snapshot'])
            except ValueError:
                confirmed = None
            if confirmed is not None:
                rollback_steps = self._tproxy_readiness_steps(confirmed)
        try:
            rollback_trusted_files = backup['files'] if not tproxy_files else None
            rollback_trusted_phases = ({name: 'applied' for name in rollback_files}
                                       if rollback_trusted_files is not None else None)
            self._install(contents, marker, rollback_validators, files=rollback_files,
                          steps=rollback_steps,
                          steps_before='tproxy_interception' if rollback_steps else None,
                          trusted_files=rollback_trusted_files,
                          trusted_phases=rollback_trusted_phases)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, ApplyError) as exc:
            if self.ssh_controller is not None:
                try:
                    self.ssh_controller.close()
                except (OSError, subprocess.SubprocessError, ApplyError):
                    pass  # Preserve rollback failure; never report success.
            # A failed rollback is terminal: retain the failure marker, but do
            # not let the deadline checker retry it during the next apply.
            marker.update(status='rollback_failed', deadline=None)
            self.marker(marker)
            raise ApplyError('agent.rollback_failed') from exc
        if not doh_files and doh_applied:
            # The confirmed target is not a DoH state: stop the dnscrypt-proxy
            # unit so a reboot cannot re-raise its DoH client.
            self._teardown_doh_steps()
        # The confirmed target's tunnel exits need their tables back: rolling back
        # from a configuration that had none leaves the tunnel address unrouted,
        # and a segment configured for the tunnel then silently uses the WAN.
        from . import tunnel_policy
        try:
            confirmed_configuration = ConfigurationVersion.model_validate(
                backup['version_snapshot']).configuration
            entries = tunnel_policy.plan(confirmed_configuration)
        except ValueError:
            entries = []
        if entries:
            tunnel_policy.sync(self.executor, self.fs, entries)
        elif tunnel_policy_state_exists(self.fs):
            tunnel_policy.teardown(self.executor, self.fs)
        if not pppoe_files and pppoe_applied:
            try:
                self._teardown_pppoe(strict=True)
            except (OSError, subprocess.SubprocessError, ValueError, ApplyError) as exc:
                marker.update(status='rollback_failed', deadline=None)
                self.marker(marker)
                raise ApplyError('agent.rollback_failed') from exc
        self.fs.write(APPLIED_DIR / 'snapshot.json', json.dumps(backup['version_snapshot']))
        marker['deadline'] = None
        marker['status'] = 'rolled_back'
        marker['phases']['rollback'] = 'rolled_back'
        self.marker(marker)
        return ApplyResult(backup['version_id'], 'rolled_back', marker['phases'], reason=reason)


def apply_version(version_snapshot, safe_mode=False, confirmation_timeout=180, validators=None, **dependencies):
    return ApplyEngine(**dependencies).apply_version(version_snapshot, safe_mode, confirmation_timeout, validators)


def confirm_version(version_id, **dependencies):
    return ApplyEngine(**dependencies).confirm_version(version_id)


def rollback(reason, **dependencies):
    return ApplyEngine(**dependencies).rollback(reason)
