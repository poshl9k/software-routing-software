#!/usr/bin/env python3
"""Common release downloader for the updater (stdlib + curl).

This is the single download path used by ``update.sh`` for the release
manifest, the pinned source artifact and the optional toolchain bundle. It is a
small Python stdlib wrapper around ``curl`` so that one policy covers all three
fetches:

* HTTPS only, including after redirects (``--proto``/``--proto-redir``), with
  the system trust store and certificate verification left enabled. HTTP,
  TLS and malformed responses fail closed and are **not** retried.
* Only curl's transport/network failures (6, 7, 28, 52, 55, 56) are retried,
  by trying the next source. Sources are: the direct route first, then at most
  two *literal IPv4 source addresses* from host-owned configuration, bound with
  curl's ``--interface``. No interface names, no tunnels, no ``ip route`` calls
  and no other system route changes.
* Every fetch is budgeted. A manifest gets at most 8 seconds (the agent's RPC
  socket must not be held open), the direct attempt gets ~2 seconds so a
  healthy fallback keeps time, and artifacts get a much larger still-bounded
  budget. One logical fetch never exceeds its budget.
* The URL is passed as an argv element (never through a shell), errors are
  reduced to a code and curl's exit status -- a signed URL in the request or
  in curl's stderr is never echoed to a log.

Host-owned configuration (``$VS_ROUTER_UPDATE_CONFIG`` or
``/etc/vs-router/update.json``) may opt in with::

    {"fallback_ipv4": ["192.0.2.10", "198.51.100.20"]}

Absent, malformed or non-literal values are ignored (fail closed to a direct
fetch only). This is additive: the panel/agent/manifest contracts do not
change.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

CONFIG_FILE = Path(os.environ.get('VS_ROUTER_UPDATE_CONFIG', '/etc/vs-router/update.json'))

# Transport failures only. 22 = HTTP error (--fail), 35/51/60/77 = TLS, and a
# bad body (invalid JSON) has no curl error at all: none of them are retried.
NETWORK_EXIT_CODES = frozenset({6, 7, 28, 52, 55, 56})

MAX_FALLBACKS = 2
CONNECT_TIMEOUT = 2.0
MANIFEST_BUDGET = 8.0
MANIFEST_DIRECT_MAX = 2.0
MANIFEST_FALLBACK_MAX = 3.0
ARTIFACT_BUDGET = 1200.0
ARTIFACT_ATTEMPT_MAX = 1200.0
MANIFEST_MAX_BYTES = 256 * 1024
ARTIFACT_MAX_BYTES = 2 * 1024 * 1024 * 1024

# A little grace over curl's own --max-time so a stubborn child cannot outlive
# the logical fetch even if it ignores its deadline.
PROCESS_GRACE = 2.0


class FetchError(Exception):
    """A fail-closed error whose message is safe to print (never a URL)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def load_fallbacks(config_path: Path | str | None = None) -> list[str]:
    """Up to two canonical literal IPv4 source IPs from host-owned config."""
    path = Path(config_path) if config_path is not None else CONFIG_FILE
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        return []
    if not isinstance(data, dict):
        return []
    values = data.get('fallback_ipv4')
    if not isinstance(values, list):
        return []
    result: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        candidate = value.strip()
        try:
            address = ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            continue
        # Literal dotted quad only: no CIDR, no host names, no non-canonical
        # spellings that could smuggle an interface or a route lookup.
        canonical = str(address)
        if canonical != candidate or canonical in result:
            continue
        result.append(canonical)
        if len(result) == MAX_FALLBACKS:
            break
    return result


def validate_url(url: str) -> str:
    """Reject anything that is not a clean, absolute https URL."""
    if not isinstance(url, str) or not url.startswith('https://'):
        raise FetchError('fetch.invalid_url')
    if any(ord(char) < 0x20 or ord(char) == 0x7f for char in url):
        raise FetchError('fetch.invalid_url')
    try:
        parts = urlsplit(url)
        userinfo = (parts.username, parts.password)
    except ValueError:
        raise FetchError('fetch.invalid_url') from None
    if parts.scheme != 'https' or not parts.netloc or any(userinfo):
        raise FetchError('fetch.invalid_url')
    return url


def curl_args(url: str, dest: str, *, interface: str | None, max_time: float) -> list[str]:
    """Build an argv list; no shell, no raw URL as a bare option value."""
    args = [
        'curl', '-q', '--fail', '--location',
        '--proto', '=https', '--proto-redir', '=https', '--tlsv1.2',
        # Environment proxies are implicit tunnels and defeat an explicit
        # source IP; a release download is always a direct HTTPS request.
        '--noproxy', '*', '--silent', '--show-error',
        '--connect-timeout', str(CONNECT_TIMEOUT), '--max-time', str(max_time),
        '--output', dest,
    ]
    if interface:
        args += ['--interface', interface]
    # curl requires a space after long options (no --output=VALUE form). The
    # URL is validated to start with https://, so it cannot be read as an
    # option; no shell is involved in either value.
    args += ['--url', url]
    return args


def _check_output(dest: Path) -> None:
    """Refuse a symlinked or parent-escaping output path (owned temp only)."""
    if '..' in dest.parts:
        raise FetchError('fetch.unsafe_output')
    for node in (dest, *dest.parents):
        if node.is_symlink():
            raise FetchError('fetch.unsafe_output')
    if not dest.parent.is_dir():
        raise FetchError('fetch.unsafe_output')


def _validate(dest: str, kind: str) -> None:
    """Check a completed download before it is published by atomic replace."""
    path = Path(dest)
    size = path.stat().st_size
    if kind == 'manifest':
        if size == 0 or size > MANIFEST_MAX_BYTES:
            raise FetchError('fetch.invalid_response')
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except (ValueError, UnicodeError):
            raise FetchError('fetch.invalid_response') from None
        if not isinstance(data, dict):
            raise FetchError('fetch.invalid_response')
    elif size == 0 or size > ARTIFACT_MAX_BYTES:
        raise FetchError('fetch.invalid_response')


def _run(args: list[str], timeout: float, runner) -> int:
    """Invoke curl; return its exit status (a Python timeout counts as 28)."""
    if runner is not None:
        return runner(args, timeout)
    try:
        result = subprocess.run(args, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 28
    except OSError:
        # curl vanished between the upfront check and exec: a transport
        # failure, never a reason to print argv (which carries the URL).
        return 7
    return result.returncode


def fetch(url: str, dest: str, purpose: str, *, config_path=None,
          clock=None, runner=None) -> None:
    """Download ``url`` to ``dest`` under the common policy; atomic on success.

    ``runner`` and ``clock`` are injectable for tests; production uses curl and
    ``time.monotonic``. A failure leaves the previous ``dest`` byte-identical
    and removes the private temporary file.
    """
    validate_url(url)
    if purpose not in ('manifest', 'artifact', 'toolchain'):
        raise FetchError('fetch.invalid_purpose')
    kind = 'manifest' if purpose == 'manifest' else 'artifact'
    clock = time.monotonic if clock is None else clock
    budget = MANIFEST_BUDGET if kind == 'manifest' else ARTIFACT_BUDGET
    direct_max = MANIFEST_DIRECT_MAX if kind == 'manifest' else ARTIFACT_ATTEMPT_MAX
    fallback_max = MANIFEST_FALLBACK_MAX if kind == 'manifest' else ARTIFACT_ATTEMPT_MAX

    output = Path(dest).absolute()
    _check_output(output)
    sources: list[str | None] = [None, *load_fallbacks(config_path)]
    deadline = clock() + budget

    fd, temporary = tempfile.mkstemp(prefix='.release-fetch-', dir=output.parent)
    os.close(fd)
    try:
        last_code: int | None = None
        for interface in sources:
            remaining = deadline - clock()
            if remaining <= 0.1:
                break
            cap = direct_max if interface is None else fallback_max
            max_time = max(0.1, min(cap, remaining))
            args = curl_args(url, temporary, interface=interface, max_time=max_time)
            code = _run(args, max_time + PROCESS_GRACE, runner)
            if code == 0:
                _validate(temporary, kind)
                os.replace(temporary, output)
                return
            if code not in NETWORK_EXIT_CODES:
                # HTTP (22), TLS (35/51/60/77) and other non-transport errors
                # are final: never burn the fallback budget on them.
                raise FetchError('fetch.curl_error_%d' % code)
            last_code = code
        raise FetchError('fetch.transport_failed' if last_code is not None
                         else 'fetch.timeout')
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Download a release manifest/artifact over verified HTTPS.')
    parser.add_argument('--url', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--purpose', required=True,
                        choices=('manifest', 'artifact', 'toolchain'))
    args = parser.parse_args(argv)
    try:
        if shutil.which('curl') is None:
            raise FetchError('fetch.curl_missing')
        fetch(args.url, args.output, args.purpose)
    except FetchError as exc:
        # Deliberately no URL, no curl stderr: a signed URL must not leak.
        print(f'[vs-router-fetch] ERROR: {exc.code}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
