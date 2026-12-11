"""SSRF-guarded downloader for proxy subscriptions and rule-set sources.

Scope
-----
This is the agent-side *mechanism* required by ``docs/sing-box-tproxy-plan.md``
§«Источники списков и обновления» and §«Прокси/подписки»: fetch a subscription
or rule-set with an explicit allowlist for built-in sources, a separate,
explicit authorization for user-supplied sources, redirect/DNS-rebinding
protection, a size cap, a timeout and a format check; then activate the fetched
payload atomically with rollback and keep a version/status history.

It deliberately contains **no scheduler**, **no UI** and **no preset catalog**;
those are described, not implemented (see ``docs/tproxy-sources-downloader.md``).
It opens no configuration gate: ``tproxy.not_available`` is untouched, and
nothing here writes into the ordinary product bundle or the sing-box apply path.

Conditional HTTP is supported: a prior ``ETag``/``Last-Modified`` for the *same*
URL is stored (``validators.json``, separate from the history) and re-sent as
``If-None-Match``/``If-Modified-Since``. A ``304`` keeps the active set and the
previous content and records a ``not_modified`` attempt (a successful contact),
refreshing only the validators.

Threat model
------------
The panel/web process is unprivileged and is assumed able to influence the
source URL (through the config contract). The downloader therefore never trusts
a URL:

* **Scheme.** Only ``https`` is fetched. Plaintext is refused (``http``) unless a
  caller explicitly opts in *and* the host is a built-in allowlist entry — no
  such entry exists today, so external plaintext is effectively banned.
* **Address.** Every hop's hostname is resolved and **every** resolved address is
  rejected if it is loopback, private, link-local, multicast, reserved,
  unspecified or a site-local/ULA/mapped form of the above (see
  :func:`ip_is_forbidden`). This blocks ``127.0.0.1``, ``169.254.169.254`` (cloud
  metadata), RFC1918, CGNAT ``100.64/10`` and friends.
* **Redirects.** Redirects are followed manually, one hop at a time; each target
  is re-checked against the authorized host set and re-resolved/re-validated.
  A redirect off the allowlist is refused.
* **DNS rebinding.** The hostname is resolved exactly once per hop and the
  *validated IP* is what the transport connects to (``connect_ip``), with SNI and
  the ``Host`` header keeping the original name. A second resolution that would
  return an internal address cannot be substituted between check and connect.
* **Size / time.** A per-request byte cap and timeout are enforced by the
  transport and re-checked after the body is read.

Activation is staged then atomically moved; on any failure the previous active
file is restored and a failed history entry is recorded, so a bad fetch never
replaces a working set.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol, Sequence
from urllib.parse import urljoin, urlsplit

from .apply import ApplyError, LocalFileSystem
from . import bootstrap_dns
from .rulesets import (DEFAULT_MAX_RECORDS, RuleSetError, SourceProfile,
                       include_targets, materialize_ruleset, validate_ruleset,
                       validate_srs, without_includes)
from ..ruleset_paths import SOURCES_DIR, active_rule_set_path, rule_set_kind
from .source_schedule import SourceSchedule, is_due, next_run, state_from_history

# ---------------------------------------------------------------------------
# Limits (all overridable per request; the RPC contract clamps them again)
# ---------------------------------------------------------------------------

#: Connectivity failures a different source bind (a client tunnel) may fix.
#: Policy/format/authorization errors are never retried on another path: a
#: forbidden address stays forbidden whichever interface carries the packet.
RETRY_VIA_OTHER_BIND = frozenset({'download.transport_failed', 'download.timeout',
                                  'download.resolve_failed', 'download.resolve_empty'})

DEFAULT_MAX_BYTES = 5_000_000        # 5 MB
DEFAULT_TIMEOUT = 20.0               # seconds, per request
MAX_REDIRECTS = 5
MAX_INCLUDE_DEPTH = 4                # v2fly include: chains
MATERIALIZER_VERSION = 2             # bump when normalization semantics change
MAX_RESOLVED_ADDRESSES = 16
HISTORY_LIMIT = 200
IDENTITY_VERSION = 1                 # durable active-file identity schema version

#: Default on-host store for staged/active sources and history.

_REDIRECTS = frozenset({301, 302, 303, 307, 308})

#: Built-in source catalog. Intentionally EMPTY: the preset catalog (SagerNet /
#: v2fly / RockBlack / hoaxisr / geoip-geosite) is explicitly out of scope for
#: this change (see the plan and ``docs/tproxy-sources-downloader.md``). The
#: allowlist *mechanism* is implemented and tested with an injected registry;
#: populating the real catalog is future work and must carry provenance,
#: licence and version/hash per entry.
BUILTIN_SOURCES: dict[str, "BuiltinSource"] = {}


class DownloadError(ApplyError):
    """A download/activation failure carrying a stable ``*.code`` token.

    Subclasses :class:`~vs_router.agent.apply.ApplyError` so the existing agent
    RPC dispatch maps it to a typed error response without a new branch; the
    optional ``detail`` is for local logging only and never leaves the agent as
    command output.
    """

    def __init__(self, code: str, detail: str | None = None):
        super().__init__(code)
        self.detail = detail


# ---------------------------------------------------------------------------
# SSRF address policy
# ---------------------------------------------------------------------------

#: Extra blocked ranges not covered by ``ipaddress``'s own predicates.
#: ``100.64.0.0/10`` (carrier-grade NAT / shared address space) is *not* marked
#: private by ``ipaddress`` on every Python version, so it is listed explicitly.
_FORBIDDEN_V4_NETS = (ipaddress.ip_network('100.64.0.0/10'),)


def ip_is_forbidden(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if ``address`` must never be reached by a download.

    Covers loopback, private/RFC1918, link-local (incl. ``169.254.169.254``),
    multicast, reserved, unspecified, CGNAT/``100.64/10`` and IPv6 ULA/site-local
    and IPv4-mapped forms of any of those.
    """
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return ip_is_forbidden(address.ipv4_mapped)
    if isinstance(address, ipaddress.IPv4Address):
        if any(address in network for network in _FORBIDDEN_V4_NETS):
            return True
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or getattr(address, 'is_site_local', False)
    )


def default_resolver(host: str) -> list[str]:
    """Resolve ``host`` to a sorted, de-duplicated list of address strings.

    Bootstrap fallback lives in resolve_public; this only calls the OS resolver.
    """
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def resolve_public(host: str, resolver: Callable[[str], list[str]], *,
                   bootstrap_resolver: Callable[[str], list[str]] | None = None) -> list[str]:
    """Resolve ``host`` and reject if any address is forbidden.

    Returns the validated address strings (the caller pins each attempted IP). An IP
    literal is used directly; a hostname goes through ``resolver``. Any forbidden
    address fails the whole host — a split-horizon answer cannot sneak one
    internal record past a public one.
    """
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [literal]
    else:
        try:
            resolved = resolver(host)
        except (OSError, ValueError) as exc:
            if bootstrap_resolver is None:
                raise DownloadError('download.resolve_failed', str(exc)) from exc
            resolved = []
        if not resolved and bootstrap_resolver is not None:
            try:
                resolved = bootstrap_resolver(host)
            except (OSError, ValueError) as exc:
                raise DownloadError('download.resolve_failed', str(exc)) from exc
        try:
            candidates = [ipaddress.ip_address(address) for address in resolved]
        except ValueError as exc:
            raise DownloadError('download.resolve_failed', str(exc)) from exc
    if not candidates:
        raise DownloadError('download.resolve_empty')
    if len(candidates) > MAX_RESOLVED_ADDRESSES:
        raise DownloadError('download.too_many_addresses')
    for address in candidates:
        if ip_is_forbidden(address):
            raise DownloadError('download.forbidden_address', str(address))
    return [str(address) for address in candidates]


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

_HOST_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*'
    r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'
)


def _split(url: str) -> tuple[str, str, int | None]:
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise DownloadError('download.invalid_url', str(exc)) from exc
    if not parsed.hostname:
        raise DownloadError('download.invalid_url')
    return parsed.scheme, parsed.hostname, parsed.port


def _valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOST_RE.match(host))


#: Control characters (incl. CR/LF) must never reach an outgoing header value.
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')


def _header_value(value: str | None) -> str | None:
    """Sanitize an opaque server-supplied validator before storing/re-sending it.

    A conditional request re-sends a value the *server* previously chose; a
    crafted ``ETag`` must not be able to inject a header (CRLF) or an
    unbounded string. Control characters, blanks and over-long values collapse
    to ``None`` (i.e. no conditional header), which is always safe.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or _CONTROL_RE.search(value) or len(value) > 1024:
        return None
    return value


# ---------------------------------------------------------------------------
# Typed request/result
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BuiltinSource:
    """One allowlisted built-in source: exact URL, allowed hosts, kind, format."""
    url: str
    hosts: frozenset[str]
    kind: str = 'rule_set'
    format: str = 'auto'


@dataclass(frozen=True)
class SourceSpec:
    """A fully resolved, validated download request (no raw shell input).

    ``etag``/``last_modified`` are the conditional validators of the previously
    fetched version of this exact URL (if any); they become ``If-None-Match`` /
    ``If-Modified-Since``. They are opaque server strings and are sanitized
    before use (see :func:`_header_value`).
    """
    name: str
    url: str
    kind: str
    format: str
    max_bytes: int
    timeout: float
    builtin: bool
    allowed_hosts: frozenset[str]
    authorized: bool
    etag: str | None = None
    last_modified: str | None = None
    max_records: int = DEFAULT_MAX_RECORDS
    #: Binary (byte-exact) payload, e.g. a ``.srs`` rule-set. Never decoded as
    #: text, never normalized; the transport's validated bytes are what gets
    #: stored and handed to the engine.
    binary: bool = False


@dataclass(frozen=True)
class FetchResult:
    url: str
    content: str
    sha256: str
    size: int
    #: True when the server answered ``304 Not Modified``: the caller must keep
    #: the active set and only refresh attempt/validator bookkeeping.
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None
    #: Exact response bytes. Text consumers keep using ``content``; a binary
    #: promotion uses this field so no byte is lost to a UTF-8 round trip.
    raw: bytes = b""


@dataclass(frozen=True)
class FetchResponse:
    """Transport-level response. ``body`` is raw bytes (size cap applied later)."""
    status: int
    headers: dict[str, str]
    body: bytes


class Transport(Protocol):
    def fetch(self, *, url: str, connect_ip: str, timeout: float, max_bytes: int,
              etag: str | None = None, last_modified: str | None = None) -> FetchResponse: ...


# ---------------------------------------------------------------------------
# Default transport: TLS-pinned HTTP GET (real network; never used in tests)
# ---------------------------------------------------------------------------

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a validated IP but present the original hostname (SNI/Host).

    This is what makes the SSRF check binding: the address that was checked is
    the address that is dialled, independently of any later DNS answer.
    """

    def __init__(self, host, connect_ip, *, context, port=443, timeout=10,
                 bind_address=None, bind_interface=None):
        super().__init__(host, port, timeout=timeout, context=context)
        self._connect_ip = connect_ip
        self._tls_context = context
        self._bind_address = bind_address
        self._bind_interface = bind_interface

    def connect(self):  # noqa: D102 - see class docstring
        if self._bind_interface:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET,
                                getattr(socket, 'SO_BINDTODEVICE', 25),
                                self._bind_interface.encode())
                if self._bind_address:
                    sock.bind((self._bind_address, 0))
                sock.settimeout(self.timeout)
                sock.connect((self._connect_ip, self.port))
            except BaseException:
                sock.close()
                raise
        else:
            source = (self._bind_address, 0) if self._bind_address else None
            sock = socket.create_connection((self._connect_ip, self.port), self.timeout,
                                            source_address=source)
        try:
            self.sock = self._tls_context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class UrllibTransport:
    """HTTPS GET transport whose connection is pinned to a checked IP."""

    def __init__(self, bind_address=None, bind_interface=None):
        self.bind_address = bind_address
        self.bind_interface = bind_interface

    def fetch(self, *, url, connect_ip, timeout, max_bytes,
              etag=None, last_modified=None):
        scheme, host, port = _split(url)
        parsed = urlsplit(url)
        target = parsed.path or '/'
        if parsed.query:
            target = f'{target}?{parsed.query}'
        context = ssl.create_default_context()
        connection = _PinnedHTTPSConnection(
            host, connect_ip, context=context, port=port or (443 if scheme == 'https' else 80),
            timeout=timeout, bind_address=self.bind_address,
            bind_interface=self.bind_interface)
        headers = {
            'Host': parsed.netloc,
            'User-Agent': 'vs-router-downloader/1',
            'Accept': '*/*',
        }
        # Conditional fetch: only ever re-send a sanitized, server-provided value.
        if etag:
            headers['If-None-Match'] = etag
        if last_modified:
            headers['If-Modified-Since'] = last_modified
        try:
            connection.request('GET', target, headers=headers)
            response = connection.getresponse()
            body = response.read(max_bytes + 1)
            headers = {key.lower(): value for key, value in response.getheaders()}
            return FetchResponse(status=response.status, headers=headers, body=body)
        finally:
            connection.close()


# ---------------------------------------------------------------------------
# Fetch loop (redirects + rebinding protection)
# ---------------------------------------------------------------------------

def fetch(spec: SourceSpec, *, transport: Transport, resolver: Callable[[str], list[str]],
          allow_plaintext: bool = False,
          bootstrap_resolver: Callable[[str], list[str]] | None = None) -> FetchResult:
    """Fetch ``spec.url`` under SSRF rules; returns the final body.

    Every hop: scheme check -> host validation -> host authorization -> resolve
    and reject forbidden addresses -> pin the checked IP into the transport. A
    redirect is only followed to an already-authorized host.
    """
    url = spec.url
    deadline = time.monotonic() + spec.timeout
    for hop in range(MAX_REDIRECTS + 1):
        scheme, host, _ = _split(url)
        if scheme != 'https' and not (allow_plaintext and scheme == 'http'):
            raise DownloadError('download.https_required')
        if not _valid_host(host):
            raise DownloadError('download.invalid_host')
        if host not in spec.allowed_hosts:
            raise DownloadError('download.host_not_allowed' if spec.builtin
                                else 'download.host_not_authorized')
        # Validate the entire DNS answer before connecting to *any* address.
        # Pin each attempt; never re-resolve between validation and connection.
        addresses = resolve_public(host, resolver, bootstrap_resolver=bootstrap_resolver)
        last_error: OSError | None = None
        for connect_ip in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DownloadError('download.timeout')
            try:
                response = transport.fetch(url=url, connect_ip=connect_ip,
                                           timeout=remaining, max_bytes=spec.max_bytes,
                                           etag=spec.etag, last_modified=spec.last_modified)
                break
            except (OSError, ssl.SSLError) as exc:
                last_error = exc
        else:
            code = 'download.timeout' if isinstance(last_error, (socket.timeout, TimeoutError)) else 'download.transport_failed'
            raise DownloadError(code, str(last_error)) from last_error
        headers = {key.lower(): value for key, value in (response.headers or {}).items()}
        if response.status in _REDIRECTS:
            if hop >= MAX_REDIRECTS:
                raise DownloadError('download.too_many_redirects')
            location = headers.get('location')
            if not location:
                raise DownloadError('download.invalid_redirect')
            url = urljoin(url, location)
            continue
        if response.status == 304:
            # Not Modified: the active set is unchanged. Only bookkeeping
            # (attempt time + refreshed validators) may be updated by the caller.
            return FetchResult(
                url=url, content='', sha256='', size=0, not_modified=True,
                etag=_header_value(headers.get('etag')) or spec.etag,
                last_modified=_header_value(headers.get('last-modified')) or spec.last_modified)
        if response.status != 200:
            raise DownloadError('download.http_error', str(response.status))
        if len(response.body) > spec.max_bytes:
            raise DownloadError('download.size_exceeded')
        etag = _header_value(headers.get('etag'))
        last_modified = _header_value(headers.get('last-modified'))
        if spec.binary:
            # Byte-exact path: do not UTF-8 decode or normalize a binary set.
            # The SSRF/redirect/size checks above are identical to the text path.
            return FetchResult(url=url, content='', raw=response.body,
                               sha256=hashlib.sha256(response.body).hexdigest(),
                               size=len(response.body),
                               etag=etag, last_modified=last_modified)
        try:
            text = response.body.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise DownloadError('download.decode_failed', str(exc)) from exc
        return FetchResult(url=url, content=text, raw=response.body,
                           sha256=hashlib.sha256(response.body).hexdigest(),
                           size=len(response.body),
                           etag=etag, last_modified=last_modified)
    raise DownloadError('download.too_many_redirects')


# ---------------------------------------------------------------------------
# Format validation
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r'^(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,}$', re.IGNORECASE)
_SCHEME_RE = re.compile(r'(?:vmess|vless|trojan|ss|ssr|hysteria2|tuic|socks)://')


def _json_value(content: str):
    try:
        return json.loads(content)
    except (ValueError, TypeError):
        return None


def _is_json(content: str) -> bool:
    return _json_value(content) is not None


def _is_singbox(content: str) -> bool:
    value = _json_value(content)
    return isinstance(value, dict) and isinstance(value.get('outbounds'), list)


def _is_rule_set(content: str) -> bool:
    value = _json_value(content)
    return (isinstance(value, dict) and isinstance(value.get('rules'), list)
            and 'version' in value)


def _is_clash(content: str) -> bool:
    return any(line.strip().startswith('proxies:') for line in content.splitlines())


def _is_base64(content: str) -> bool:
    try:
        base64.b64decode(''.join(content.split()), validate=True)
    except (ValueError, binascii.Error):
        return False
    return True


def _is_base64_scheme(content: str) -> bool:
    try:
        decoded = base64.b64decode(''.join(content.split()), validate=True)
    except (ValueError, binascii.Error):
        return False
    try:
        return bool(_SCHEME_RE.search(decoded.decode('utf-8', 'ignore')))
    except Exception:  # pragma: no cover - decode('ignore') cannot raise here
        return False


def _line_ok(line: str) -> bool:
    token = line.split('#', 1)[0].strip()
    if not token:
        return True
    for prefix in ('domain:', 'full:', 'keyword:', 'regexp:'):
        if token.startswith(prefix):
            token = token[len(prefix):].strip()
            break
    if not token:
        return False
    if _DOMAIN_RE.match(token):
        return True
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def _is_text(content: str) -> bool:
    lines = [line for line in content.splitlines()]
    meaningful = [line for line in lines
                  if line.strip() and not line.strip().startswith(('#', '//', ';'))]
    if not meaningful:
        return False
    return all(_line_ok(line) for line in meaningful)


#: Order matters for ``auto``: the more specific JSON shapes first, and plain
#: ``json`` last because it matches any JSON document.
_FORMAT_VALIDATORS: dict[str, Callable[[str], bool]] = {
    'sing-box': _is_singbox,
    'rule-set': _is_rule_set,
    'clash': _is_clash,
    'v2ray': _is_base64_scheme,
    'base64': _is_base64,
    'json': _is_json,
    'text': _is_text,
}

_AUTO_ORDER = ('sing-box', 'rule-set', 'clash', 'v2ray', 'base64', 'json', 'text')


def validate_content(content: str, declared: str) -> str:
    """Return the effective format name or raise ``download.invalid_format``.

    ``.srs`` (binary sing-box rule sets) is recognized as a real format but is
    not activatable here: the byte-exact store and pinned compiler are out of
    scope, so asking for it fails closed with ``download.format_unsupported``.
    """
    if declared == 'srs':
        raise DownloadError('download.format_unsupported')
    if declared == 'auto':
        for name in _AUTO_ORDER:
            if _FORMAT_VALIDATORS[name](content):
                return name
        raise DownloadError('download.invalid_format')
    validator = _FORMAT_VALIDATORS.get(declared)
    if validator is None:
        raise DownloadError('download.format_unknown')
    if not validator(content):
        raise DownloadError('download.invalid_format')
    return declared


# ---------------------------------------------------------------------------
# Atomic store
# ---------------------------------------------------------------------------

class SourceStore:
    """Staged/active source files plus an append-only status/version history.

    Uses the same ``FileSystem`` protocol as the apply engine, so the whole
    activation path is exercised against ``FakeFS`` in tests without touching a
    real host.
    """

    def __init__(self, base: Path | str | None = None, *, filesystem=None,
                 clock: Callable[[], float] = time.time):
        self.base = Path(base) if base is not None else SOURCES_DIR
        self.fs = filesystem or LocalFileSystem()
        self.clock = clock

    # -- paths --------------------------------------------------------------
    def active_path(self, name: str, kind: str) -> Path:
        return self.base / 'active' / f'{name}.{kind}'

    def staging_path(self, name: str) -> Path:
        return self.base / 'staging' / name

    def version_path(self, name: str, sha256: str) -> Path:
        return self.base / 'versions' / name / sha256

    def history_path(self) -> Path:
        return self.base / 'history.json'

    def validators_path(self) -> Path:
        return self.base / 'validators.json'

    def _read_or_none(self, path: Path) -> str | None:
        try:
            return self.fs.read(path)
        except FileNotFoundError:
            return None

    def _write(self, path: Path, data: str | bytes, *, binary: bool) -> None:
        """Write text or byte-exact data through the injected filesystem."""
        writer = getattr(self.fs, 'write_bytes', None) if binary else None
        if writer is not None:
            writer(path, data)
        else:
            self.fs.write(path, data)

    def _read(self, path: Path, *, binary: bool):
        reader = getattr(self.fs, 'read_bytes', None) if binary else None
        return reader(path) if reader is not None else self.fs.read(path)

    def read_active(self, name: str, kind: str, *, binary: bool = False):
        try:
            return self._read(self.active_path(name, kind), binary=binary)
        except FileNotFoundError:
            return None

    # -- history ------------------------------------------------------------
    def read_history(self) -> list[dict]:
        raw = self._read_or_none(self.history_path())
        if raw is None:
            return []
        try:
            loaded = json.loads(raw)
        except ValueError:
            return []
        return loaded if isinstance(loaded, list) else []

    def record(self, spec: SourceSpec, *, status: str, sha256: str | None = None,
               size: int | None = None, url: str | None = None,
               format: str | None = None, error: str | None = None,
               via: str | None = None) -> dict:
        entry = {
            'name': spec.name, 'kind': spec.kind, 'status': status,
            'url': url or spec.url, 'format': format, 'sha256': sha256,
            'size': size, 'at': self.clock(), 'error': error, 'via': via,
        }
        history = self.read_history()
        history.append(entry)
        self.fs.write(self.history_path(), json.dumps(history[-HISTORY_LIMIT:]))
        return entry

    # -- conditional validators --------------------------------------------
    def read_validators(self) -> dict:
        """Map ``name -> {url, etag, last_modified}`` for conditional fetches.

        Kept separate from the append-only history so the history entry shape is
        unchanged. Only the latest validator per source is retained.
        """
        raw = self._read_or_none(self.validators_path())
        if raw is None:
            return {}
        try:
            loaded = json.loads(raw)
        except ValueError:
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def latest_validators(self, name: str, url: str, *,
                          version: int | None = None) -> tuple[str | None, str | None]:
        """Return ``(etag, last_modified)`` for ``name`` iff URL and version match.

        A validator is only meaningful for the resource it came from, so a URL
        change drops it (no cross-resource ``304``). A materializer-version
        change also drops it: otherwise a code upgrade would keep serving the
        old, un-normalized active file on a ``304`` forever.
        """
        entry = self.read_validators().get(name)
        if not isinstance(entry, dict) or entry.get('url') != url:
            return (None, None)
        if version is not None and entry.get('version') != version:
            return (None, None)
        return (_header_value(entry.get('etag')), _header_value(entry.get('last_modified')))

    def save_validators(self, name: str, *, url: str, etag: str | None,
                        last_modified: str | None, version: int | None = None) -> None:
        data = self.read_validators()
        data[name] = {'url': url,
                      'etag': _header_value(etag),
                      'last_modified': _header_value(last_modified),
                      'version': version}
        self.fs.write(self.validators_path(), json.dumps(data))

    # -- durable active-file identity --------------------------------------
    # Kept apart from the capped history: apply must be able to prove that the
    # active bytes are the verified copy for a declaration after the history
    # has been shortened or the fetch followed a redirect.

    def identity_path(self) -> Path:
        return self.base / 'identity.json'

    def read_identities(self) -> dict:
        raw = self._read_or_none(self.identity_path())
        if raw is None:
            return {}
        try:
            loaded = json.loads(raw)
        except ValueError:
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def identity(self, name: str) -> dict | None:
        entry = self.read_identities().get(name)
        return entry if isinstance(entry, dict) else None

    def active_digest(self, name: str, kind: str) -> str | None:
        """sha256 of the active bytes, or ``None`` when absent/unreadable.

        Hashing the local file is the cheap check that makes skipping the
        network safe: it proves the active file still is the verified copy a
        successful fetch activated, not a stale or foreign set.
        """
        try:
            raw = self._read(self.active_path(name, kind), binary=True)
        except (OSError, UnicodeError, ValueError):
            return None
        if isinstance(raw, str):
            raw = raw.encode('utf-8')
        return hashlib.sha256(raw).hexdigest()

    def save_identity(self, name: str, *, url: str, format: str, sha256: str,
                      kind: str, size: int | None = None) -> None:
        """Bind a verified payload to the *configured* URL and declared format."""
        data = self.read_identities()
        data[name] = {'version': IDENTITY_VERSION, 'url': url, 'format': format,
                      'sha256': sha256, 'kind': kind, 'size': size}
        self.fs.write(self.identity_path(), json.dumps(data))

    @staticmethod
    def _identity_matches(entry, *, url: str, format: str, kind: str,
                          digest: str) -> bool:
        return (isinstance(entry, dict)
                and entry.get('version') == IDENTITY_VERSION
                and entry.get('url') == url
                and entry.get('format') == format
                and entry.get('kind') == kind
                and isinstance(entry.get('sha256'), str)
                and entry['sha256'] == digest)

    def identity_matches(self, name: str, *, url: str, format: str,
                         kind: str) -> bool:
        """True iff a verified identity describes the current active bytes."""
        digest = self.active_digest(name, kind)
        return (digest is not None
                and self._identity_matches(self.identity(name), url=url,
                                           format=format, kind=kind, digest=digest))

    def ensure_active_identity(self, name: str, *, url: str, format: str,
                               kind: str) -> bool:
        """Verify the active set, migrating a trustworthy history entry once.

        Hosts upgraded from a history-only version have no identity yet. Only a
        successful (``ok``) record with a sha256, carrying the declared URL and
        format and whose digest equals the active bytes is adopted. Failed,
        unhashed, wrong-URL or wrong-format records are never trusted, so a
        changed URL cannot silently inherit another source's active file.
        """
        digest = self.active_digest(name, kind)
        if digest is None:
            return False
        if self._identity_matches(self.identity(name), url=url, format=format,
                                  kind=kind, digest=digest):
            return True
        for entry in reversed(self.read_history()):
            if entry.get('name') != name or entry.get('status') != 'ok':
                continue
            sha = entry.get('sha256')
            if not isinstance(sha, str) or not sha or sha != digest:
                continue
            if entry.get('url') != url or entry.get('format') != format:
                continue
            self.save_identity(name, url=url, format=format, sha256=sha, kind=kind,
                               size=entry.get('size'))
            return True
        return False

    # -- activation ---------------------------------------------------------
    def activate(self, spec: SourceSpec, *, content: str | bytes, sha256: str,
                 size: int, url: str, detected: str, binary: bool = False) -> Path:
        """Stage a version, then atomically replace the active file.

        On any write failure the previous active file is restored (or removed if
        there was none), so a failed activation never leaves a half-written set
        in place. The version and history files are written before the move.
        ``binary=True`` keeps the payload byte-exact end to end.
        """
        active = self.active_path(spec.name, spec.kind)
        try:
            previous = self._read(active, binary=binary)
        except FileNotFoundError:
            previous = None
        staging = self.staging_path(spec.name)
        try:
            self._write(self.version_path(spec.name, sha256), content, binary=binary)
            self._write(staging, content, binary=binary)
            self.fs.atomic_move(staging, active)
        except Exception:
            if previous is not None:
                self._write(active, previous, binary=binary)
            else:
                self.fs.remove(active)
            raise
        return active


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def candidate_config(spec: SourceSpec, detected: str, result: FetchResult) -> dict:
    """Minimal sing-box-shaped document for an injected ``config_validator``.

    It is *not* a full configuration and is never installed: it exists so a
    validator (e.g. a pinned ``sing-box check``) can confirm that a config
    referencing the new set still assembles before activation.
    """
    # A binary payload must be probed as a local ``binary`` set (the engine
    # cannot "check" a URL here); a JSON source materializes as ``source``.
    rendered_format = 'binary' if spec.binary else (
        'source' if detected == 'json' else detected)
    return {
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {
            'rule_set': [{
                'tag': spec.name, 'format': rendered_format, 'url': result.url,
                'size': result.size, 'sha256': result.sha256,
            }],
        },
    }


class SourceUpdater:
    """Fetch -> validate -> assemble-check -> atomically activate -> record."""

    def __init__(self, *, store: SourceStore | None = None, transport: Transport | None = None,
                 resolver: Callable[[str], list[str]] | None = None,
                 bootstrap_resolver: Callable[[str], list[str]] | None = None,
                 builtin_sources: dict[str, BuiltinSource] | None = None,
                 config_validator: Callable[[dict], object] | None = None,
                 srs_validator: Callable[[bytes, SourceSpec], object] | None = None,
                 allow_plaintext: bool = False, clock: Callable[[], float] = time.time,
                 bind_address: str | None = None,
                 bind_interface: str | None = None,
                 fallback_binds: Sequence[tuple[str | None, str | None]] = (),
                 transport_factory: Callable[[str | None, str | None], Transport] | None = None):
        self.store = store or SourceStore(clock=clock)
        self.transport = transport or UrllibTransport(bind_address=bind_address,
                                                     bind_interface=bind_interface)
        # ``bind_address/bind_interface`` are the default path (an operator env
        # override or the historical "first client tunnel"). ``fallback_binds``
        # are the client tunnels tried in order when a source opts in with
        # ``via_tunnels`` and the default path cannot carry the download.
        self._primary = ('default', bind_address, bind_interface)
        self._direct = ('direct', os.environ.get('VS_ROUTER_SOURCE_BIND_ADDRESS'),
                        os.environ.get('VS_ROUTER_SOURCE_BIND_INTERFACE'))
        self._fallbacks: tuple[tuple[str, str | None, str | None], ...] = ()
        self._transport_factory = transport_factory or (
            lambda address, interface: UrllibTransport(bind_address=address,
                                                       bind_interface=interface))
        self._last_via: dict[str, str] = {}
        self.set_fallback_binds(fallback_binds)
        self.resolver = resolver or default_resolver
        self.bootstrap_resolver = (bootstrap_resolver if bootstrap_resolver is not None
                                   else bootstrap_dns.resolve if resolver is None else None)
        self.builtin_sources = BUILTIN_SOURCES if builtin_sources is None else builtin_sources
        self.config_validator = config_validator
        # Optional engine-level gate for downloaded SRS bytes. The caller (apply)
        # injects a pinned ``sing-box check`` probe; the magic/size gate in
        # ``rulesets.validate_srs`` always runs regardless.
        self.srs_validator = srs_validator
        self.allow_plaintext = allow_plaintext

    # -- source path selection ----------------------------------------------
    def set_fallback_binds(self, binds: Sequence[tuple[str | None, str | None]]) -> None:
        """Replace the tunnel candidates tried by ``via_tunnels`` updates."""
        self._fallbacks = tuple(
            ('tunnel:' + (interface or f'#{index}'), address, interface)
            for index, (address, interface) in enumerate(binds))

    def _candidate_binds(self, *, via_tunnels: bool) -> list[tuple[str, str | None, str | None]]:
        """Ordered (label, address, interface) attempts for one source."""
        if not via_tunnels:
            return [self._primary]
        binds = [self._direct, *self._fallbacks]
        seen: set[tuple[str | None, str | None]] = set()
        unique = []
        for bind in binds:
            if bind[1:] in seen:
                continue
            seen.add(bind[1:])
            unique.append(bind)
        return unique

    def _preferred_label(self, name: str, candidates: list) -> str | None:
        """The path that last delivered this source, so a retry starts there."""
        remembered = self._last_via.get(name)
        if remembered and any(bind[0] == remembered for bind in candidates):
            return remembered
        for entry in reversed(self.store.read_history()):
            if entry.get('name') == name and entry.get('status') == 'ok':
                label = entry.get('via')
                if label and any(bind[0] == label for bind in candidates):
                    return label
        return None

    def _fetch_any(self, spec: SourceSpec, name: str, *,
                   via_tunnels: bool) -> tuple[FetchResult, str]:
        """Fetch through the first path that works; remember the winner.

        A connectivity failure on the default path is retried on each declared
        client tunnel only when the source opted in (``via_tunnels``); the
        winning label is recorded in the history so the next attempt starts
        there instead of waiting out the dead path again.
        """
        candidates = self._candidate_binds(via_tunnels=via_tunnels)
        preferred = self._preferred_label(name, candidates)
        ordered = ([bind for bind in candidates if bind[0] == preferred]
                   + [bind for bind in candidates if bind[0] != preferred])
        primary_transport = self.transport
        last_error: DownloadError | None = None
        try:
            for label, address, interface in ordered:
                self.transport = (primary_transport if label == self._primary[0]
                                  else self._transport_factory(address, interface))
                try:
                    result = fetch(spec, transport=self.transport, resolver=self.resolver,
                                   bootstrap_resolver=self.bootstrap_resolver,
                                   allow_plaintext=self.allow_plaintext)
                except DownloadError as exc:
                    if exc.code not in RETRY_VIA_OTHER_BIND:
                        raise
                    last_error = exc
                    continue
                self._last_via[name] = label
                return result, label
        finally:
            self.transport = primary_transport
        assert last_error is not None
        raise last_error

    # -- spec construction --------------------------------------------------
    def build_spec(self, *, name: str, url: str, kind: str = 'rule_set',
                   format: str = 'auto', authorized: bool = False,
                   max_bytes: int = DEFAULT_MAX_BYTES,
                   max_records: int = DEFAULT_MAX_RECORDS,
                   timeout: float = DEFAULT_TIMEOUT,
                   etag: str | None = None,
                   last_modified: str | None = None) -> SourceSpec:
        """Resolve authorization and allowlist for a request, before any I/O."""
        if format == 'local':
            # Local rows are part of the version snapshot; there is nothing to
            # fetch and no URL to authorize. Fail closed before any I/O.
            raise DownloadError('ruleset.local_not_downloadable')
        _, host, _ = _split(url)
        # The active file kind follows the declared format: a binary SRS set
        # needs a byte-exact ``.srs`` path, not a textual ``.rule_set`` path.
        # Callers (including the typed RPC, whose ``kind`` is fixed) may keep
        # saying ``rule_set``; the format decides where the file lands.
        format_kind = rule_set_kind(format)
        if kind == 'rule_set' and format_kind != 'rule_set':
            kind = format_kind
        entry = self.builtin_sources.get(name)
        if entry is not None:
            if url != entry.url:
                raise DownloadError('download.builtin_url_mismatch')
            # An explicit declaration wins over the catalog default: a
            # preset advertises ``auto`` even for a ``.srs`` URL.
            effective = format if format != "auto" else (entry.format or "auto")
            effective_kind = rule_set_kind(effective)
            resolved_kind = (effective_kind if effective_kind != 'rule_set'
                             else (entry.kind or kind))
            return SourceSpec(name=name, url=url, kind=resolved_kind,
                              format=effective, max_bytes=max_bytes,
                              timeout=timeout, builtin=True,
                              allowed_hosts=entry.hosts, authorized=True,
                              etag=etag, last_modified=last_modified,
                              max_records=max_records, binary=(effective == 'srs'))
        if not authorized:
            raise DownloadError('download.user_authorization_required')
        return SourceSpec(name=name, url=url, kind=kind, format=format,
                          max_bytes=max_bytes, timeout=timeout, builtin=False,
                          allowed_hosts=frozenset({host}), authorized=True,
                          etag=etag, last_modified=last_modified,
                          max_records=max_records, binary=(format == 'srs'))

    # -- v2fly include expansion -------------------------------------------
    def _expand_includes(self, content: str, url: str, spec: SourceSpec, *,
                         via_tunnels: bool = False, depth: int = 0,
                         seen: set[str] | None = None) -> str:
        """Replace ``include:name`` lines with the body fetched from the same dir.

        Children use the same opt-in path selection as their parent: a source
        fetched through a client tunnel must not lose its includes when the
        direct uplink is dead. The parent's remembered path is reused, so an
        include chain stays on one bind instead of re-probing each hop.
        """
        names = include_targets(content)
        if not names:
            return content
        if depth >= MAX_INCLUDE_DEPTH:
            raise DownloadError('ruleset.include_depth')
        seen = set() if seen is None else seen
        parts = [without_includes(content)]
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            include_url = urljoin(url, name)
            include_spec = self.build_spec(
                name=name, url=include_url, kind=spec.kind, format=spec.format,
                authorized=True, max_bytes=spec.max_bytes,
                max_records=spec.max_records, timeout=spec.timeout)
            result, _ = self._fetch_any(include_spec, spec.name,
                                        via_tunnels=via_tunnels)
            if result.not_modified:
                continue
            parts.append(self._expand_includes(result.content, result.url, include_spec,
                                               via_tunnels=via_tunnels,
                                               depth=depth + 1, seen=seen))
        return "\n".join(parts)

    # -- manual update ------------------------------------------------------
    def update(self, *, name: str, url: str, kind: str = 'rule_set',
               format: str = 'auto', authorized: bool = False,
               max_bytes: int = DEFAULT_MAX_BYTES,
               max_records: int = DEFAULT_MAX_RECORDS,
               timeout: float = DEFAULT_TIMEOUT,
               via_tunnels: bool = False) -> dict:
        """Run one manual update; returns the history record.

        Security/format/assembly failures raise :class:`DownloadError` (mapped to
        a typed RPC error) and are recorded as ``failed``; the active file is
        left untouched (or restored).
        """
        spec = self.build_spec(name=name, url=url, kind=kind, format=format,
                               authorized=authorized, max_bytes=max_bytes,
                               max_records=max_records, timeout=timeout)
        binary = spec.binary
        materialized_source = spec.format in ("text-domain", "text-cidr", "geosite", "geoip")
        # Apply compares (url, format) with the history to decide whether an
        # activated set still matches the declaration; record it for every
        # format that produces a durable active file.
        durable_source = materialized_source or binary or spec.format == "json"
        validator_version = MATERIALIZER_VERSION if materialized_source else None
        # A conditional request is only safe when the verified active copy is
        # present: a 304 has no body, so a missing/damaged file could never be
        # repaired from it. Drop the validators otherwise and force a full body.
        verified_active = self.active_is_current(
            name=name, url=spec.url, format=format, kind=spec.kind)
        if verified_active:
            etag, last_modified = self.store.latest_validators(
                name, spec.url, version=validator_version)
        else:
            etag, last_modified = None, None
        if etag or last_modified:
            spec = self.build_spec(name=name, url=url, kind=kind, format=format,
                                   authorized=authorized, max_bytes=max_bytes,
                                   max_records=max_records, timeout=timeout,
                                   etag=etag, last_modified=last_modified)
        try:
            result, via = self._fetch_any(spec, name, via_tunnels=via_tunnels)
            if result.not_modified and not self.store.identity_matches(
                    name, url=spec.url, format=format, kind=spec.kind):
                # The copy vanished/changed since the pre-check. Retry once
                # with no conditional headers: that is the only way to get a
                # body when the server answered 304. A full retry result falls
                # through to the normal validation/activation path below.
                retry_spec = self.build_spec(
                    name=name, url=url, kind=kind, format=format,
                    authorized=authorized, max_bytes=max_bytes,
                    max_records=max_records, timeout=timeout)
                result, via = self._fetch_any(retry_spec, name,
                                              via_tunnels=via_tunnels)
                if result.not_modified:
                    raise DownloadError('download.active_missing')
            if result.not_modified:
                # Keep the active set and the previous content; refresh only the
                # validators/attempt bookkeeping. Not a failure.
                self.store.save_validators(name, url=spec.url, etag=result.etag,
                                           last_modified=result.last_modified,
                                           version=validator_version)
                # Record the materialized format too: an apply compares
                # (url, format) with the history to decide whether the active
                # set still matches the declaration.
                return self.store.record(spec, status='not_modified', url=result.url,
                                         format=(spec.format if durable_source else None),
                                         via=via)
            if binary:
                # Byte-exact SRS promotion: validate the magic/size, optionally
                # run the injected engine check, then atomically activate the
                # *original bytes*. Nothing is promoted on any failure.
                payload = result.raw
                profile = SourceProfile(name=spec.name, format='srs', url=spec.url,
                                        max_records=spec.max_records,
                                        max_bytes=spec.max_bytes)
                info = validate_srs(payload, profile)
                if self.srs_validator is not None:
                    try:
                        self.srs_validator(payload, spec)
                    except DownloadError:
                        raise
                    except Exception as exc:
                        raise DownloadError('download.srs_engine_invalid', str(exc)) from exc
                content = payload
                sha256 = info.sha256
                size = info.size
                detected = 'srs'
                recorded_format = 'srs'
            elif spec.format in ("text-domain", "text-cidr", "geosite", "geoip"):
                profile = SourceProfile(name=spec.name, format=spec.format,  # type: ignore[arg-type]
                                        url=spec.url, max_records=spec.max_records,
                                        max_bytes=spec.max_bytes)
                content = result.content
                if spec.format in ("text-domain", "geosite"):
                    content = self._expand_includes(content, result.url, spec,
                                                    via_tunnels=via_tunnels)
                materialized = materialize_ruleset(content, profile)
                payload = materialized.encode("utf-8")
                detected = "source"
                content = materialized
                sha256 = hashlib.sha256(payload).hexdigest()
                size = len(payload)
                recorded_format = spec.format
            elif spec.format == "json":
                # A declared JSON source is a sing-box rule-set document, not
                # arbitrary JSON. Reject a shape the engine could not load.
                profile = SourceProfile(name=spec.name, format='json', url=spec.url,
                                        max_records=spec.max_records,
                                        max_bytes=spec.max_bytes)
                validate_ruleset(result.content, profile)
                document = json.loads(result.content)
                if not isinstance(document, dict) or 'version' not in document:
                    raise RuleSetError('ruleset.format_mismatch', 'missing rule-set version')
                content = result.content
                sha256 = result.sha256
                size = result.size
                detected = 'source'
                recorded_format = 'json'
            else:
                detected = validate_content(result.content, spec.format)
                content = result.content
                sha256 = result.sha256
                size = result.size
                recorded_format = detected
            if self.config_validator is not None:
                try:
                    self.config_validator(candidate_config(spec, detected, result))
                except DownloadError:
                    raise
                except Exception as exc:
                    raise DownloadError('download.config_invalid', str(exc)) from exc
            self.store.activate(spec, content=content, sha256=sha256,
                                size=size, url=result.url, detected=detected,
                                binary=binary)
            # Identity uses the configured URL (never a redirect final hop) and
            # the declared format, so apply's cache check survives both a
            # capped history and a redirect.
            self.store.save_identity(name, url=spec.url, format=format,
                                     sha256=sha256, kind=spec.kind, size=size)
            self.store.save_validators(name, url=spec.url, etag=result.etag,
                                       last_modified=result.last_modified,
                                       version=validator_version)
        except RuleSetError as exc:
            self.store.record(spec, status='failed', error=exc.code)
            raise
        except DownloadError as exc:
            self.store.record(spec, status='failed', error=exc.code)
            raise
        except Exception as exc:  # activation I/O failure -> typed, recorded
            error = DownloadError('download.activation_failed', str(exc))
            self.store.record(spec, status='failed', error=error.code)
            raise error from exc
        return self.store.record(spec, status='ok', sha256=sha256,
                                 size=size, url=result.url, format=recorded_format,
                                 via=via)

    def status(self) -> list[dict]:
        """Return the append-only update history (oldest first)."""
        return self.store.read_history()

    def active_is_current(self, *, name: str, url: str, format: str,
                          kind: str | None = None) -> bool:
        """True when a verified active set matches this exact declaration."""
        if kind is None:
            kind = rule_set_kind(format)
        return self.store.ensure_active_identity(
            name, url=url, format=format, kind=kind)

    # -- scheduled update ---------------------------------------------------
    def run_scheduled(self, *, name: str, url: str, kind: str = 'rule_set',
                      format: str = 'auto', authorized: bool = False,
                      schedule: SourceSchedule, now: float,
                      max_bytes: int = DEFAULT_MAX_BYTES,
                      max_records: int = DEFAULT_MAX_RECORDS,
                      timeout: float = DEFAULT_TIMEOUT,
                      via_tunnels: bool = False,
                      rng=None) -> dict:
        """Run one update iff ``schedule`` says the source is due at ``now``.

        Typed data only: the schedule decision comes from the pure
        :mod:`vs_router.agent.source_schedule` functions applied to the store's
        own history, and the fetch itself reuses :meth:`update` (so the SSRF
        policy, format check and atomic activation are unchanged). Returns a
        plain dict — ``ran``, ``status`` (``not_due``/``ok``/``failed``), the
        recorded entry (if any), a typed ``error`` code (if any) and the
        projected ``next_run`` instant. No shell, no free-form arguments.
        """
        state = state_from_history(self.store.read_history(), name)
        if not is_due(schedule, now=now, state=state):
            return {"ran": False, "status": "not_due", "record": None, "error": None,
                    "next_run": next_run(schedule, now=now, state=state, rng=rng)}
        try:
            record = self.update(name=name, url=url, kind=kind, format=format,
                                 authorized=authorized, max_bytes=max_bytes,
                                 max_records=max_records, timeout=timeout,
                                 via_tunnels=via_tunnels)
        except DownloadError as exc:
            after = state_from_history(self.store.read_history(), name)
            return {"ran": True, "status": "failed", "record": None,
                    "error": exc.code,
                    "next_run": next_run(schedule, now=now, state=after, rng=rng)}
        after = state_from_history(self.store.read_history(), name)
        return {"ran": True, "status": record.get("status", "ok"), "record": record,
                "error": None,
                "next_run": next_run(schedule, now=now, state=after, rng=rng)}
