"""Online release update: read-only status and a privileged apply (ADR-0010).

The panel never mutates the host itself. `status` fetches the host-configured
release manifest and compares it with the recorded installed release (read-only).
`apply_update` rechecks the requested commit against that manifest, then starts a
detached `systemd-run` unit wrapping `backend/packaging/update-run.sh`, so the
request cannot install arbitrary code and never blocks the agent's RPC loop.

Both manifest checks go through the installed shared downloader
(`backend/packaging/release-fetch.py`): direct first, then the host-configured
`fallback_ipv4` source addresses. The agent keeps no second copy of that
download/retry algorithm. The resolved config path is handed to the downloader
and to the detached worker unchanged, so every child reads identical config.

The manifest URL is host-owned configuration (`/etc/vs-router/update.json`, or
`$VS_ROUTER_UPDATE_MANIFEST_URL`), never a panel-supplied value.
"""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

from .apply import ApplyError
from ..api.release import read_release

CONFIG_FILE = Path(os.environ.get('VS_ROUTER_UPDATE_CONFIG', '/etc/vs-router/update.json'))
STATE_FILE = Path(os.environ.get('VS_ROUTER_UPDATE_STATE', '/run/vs-router/update-state.json'))
REPO_ROOT = Path(os.environ.get('VS_ROUTER_REPO_ROOT', '/opt/vs-router'))
UNIT = 'vs-router-update.service'
MANIFEST_TIMEOUT = 10  # whole RPC budget; the shared script targets <=8s direct
FETCH_SCRIPT = 'backend/packaging/release-fetch.py'
CONFIG_ENV = 'VS_ROUTER_UPDATE_CONFIG'

COMMIT = re.compile(r'^[0-9a-f]{40}$')
SHA256 = re.compile(r'^[0-9a-f]{64}$')


def read_config(path=None) -> dict:
    """Host-owned update configuration; always returns a dict-shaped result."""
    manifest_url = os.environ.get('VS_ROUTER_UPDATE_MANIFEST_URL')
    if not manifest_url:
        try:
            data = json.loads(Path(CONFIG_FILE if path is None else path).read_text())
            candidate = data.get('manifest_url') if isinstance(data, dict) else None
            manifest_url = candidate if isinstance(candidate, str) else None
        except (OSError, ValueError):
            manifest_url = None
    return {'manifest_url': manifest_url or None}


def selected_config_path(path=None) -> Path:
    """The one host config path shared by the agent and every child it starts."""
    return CONFIG_FILE if path is None else Path(path)


def fetch_entry() -> Path:
    """Resolve the installed shared downloader at call time."""
    root = Path(os.environ.get('VS_ROUTER_REPO_ROOT', REPO_ROOT))
    entry = root / FETCH_SCRIPT
    if not entry.is_file():
        raise ApplyError('update.fetcher_missing')
    return entry


def shared_manifest_opener(config=None) -> Callable[[str, int], str]:
    """Production opener: delegate manifest download to the shared script.

    The script owns direct-first fetching and the up-to-two ``fallback_ipv4``
    source addresses read from the selected host config; the agent never
    reimplements either. Bytes land in a scratch file, so status stays read-only
    and no secret-bearing material is logged.
    """
    config_path = str(selected_config_path(config))

    def open_manifest(url: str, timeout: int) -> str:
        script = fetch_entry()
        with tempfile.TemporaryDirectory(prefix='vs-router-release-') as scratch:
            output = Path(scratch) / 'manifest.json'
            args = ['python3', str(script), '--url', url,
                    '--output', str(output), '--purpose', 'manifest']
            env = {**os.environ, CONFIG_ENV: config_path}
            try:
                result = subprocess.run(args, capture_output=True, text=True,
                                        check=False, timeout=min(timeout, MANIFEST_TIMEOUT),
                                        env=env)
            except (OSError, subprocess.SubprocessError):
                raise ApplyError('update.manifest_unavailable') from None
            if result.returncode != 0:
                raise ApplyError('update.manifest_unavailable')
            try:
                return output.read_text()
            except OSError:
                raise ApplyError('update.manifest_unavailable') from None

    return open_manifest


def fetch_manifest(url: str, opener: Callable[[str, int], str] | None = None,
                   timeout: int = MANIFEST_TIMEOUT, *, config=None) -> dict:
    """Validate a host-configured manifest; https-only, fail-closed.

    Without an injected opener the shared fallback-capable downloader is used.
    """
    if not isinstance(url, str) or not url.startswith('https://'):
        raise ApplyError('update.manifest_invalid')
    opener = shared_manifest_opener(config) if opener is None else opener
    try:
        payload = opener(url, timeout)
        data = json.loads(payload)
    except ApplyError:
        raise
    except Exception:
        raise ApplyError('update.manifest_unavailable') from None
    if not isinstance(data, dict):
        raise ApplyError('update.manifest_invalid')
    commit, semver = data.get('commit'), data.get('semver')
    source_url, source_sha256 = data.get('source_url'), data.get('source_sha256')
    if not (isinstance(commit, str) and COMMIT.fullmatch(commit)):
        raise ApplyError('update.manifest_invalid')
    if not (isinstance(source_url, str) and source_url.startswith('https://')):
        raise ApplyError('update.manifest_invalid')
    if not (isinstance(source_sha256, str) and SHA256.fullmatch(source_sha256)):
        raise ApplyError('update.manifest_invalid')
    return {
        'commit': commit,
        'semver': semver if isinstance(semver, str) else 'unknown',
        'source_url': source_url,
        'source_sha256': source_sha256,
    }


def recheck_manifest(url: str, *, config=None, opener=None,
                     timeout: int = MANIFEST_TIMEOUT) -> dict:
    """Single decision-time manifest recheck, used by status and apply alike."""
    return fetch_manifest(url, opener=opener, timeout=timeout, config=config)


def read_state(path=None) -> dict | None:
    """Outcome of the last detached update, written by update-run.sh."""
    try:
        data = json.loads(Path(STATE_FILE if path is None else path).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get('status') not in ('running', 'success', 'failed'):
        return None
    return {
        'status': data['status'],
        'release': data.get('release') if isinstance(data.get('release'), str) else None,
        'started_at': data.get('started_at') if isinstance(data.get('started_at'), str) else None,
        'finished_at': data.get('finished_at') if isinstance(data.get('finished_at'), str) else None,
        'exit_code': data.get('exit_code') if isinstance(data.get('exit_code'), int) else None,
    }


def unit_is_active() -> bool:
    """Whether the detached update unit is currently running."""
    try:
        result = subprocess.run(['systemctl', 'is-active', '--quiet', UNIT], timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def release_status(config_path=None, state_path=None, *, opener=None,
                   unit_active: bool | None = None) -> dict:
    """Read-only comparison of the installed release with the published one."""
    manifest_url = read_config(config_path)['manifest_url']
    current = read_release()
    status = {
        'configured': bool(manifest_url),
        'manifest_url': manifest_url,
        'current': current,
        'available': None,
        'update_available': False,
        'running': unit_is_active() if unit_active is None else unit_active,
        'last': read_state(state_path),
        'error': None,
    }
    if not manifest_url:
        return status
    try:
        manifest = recheck_manifest(manifest_url, config=config_path, opener=opener)
    except ApplyError as exc:
        status['error'] = exc.code
        return status
    status['available'] = {'commit': manifest['commit'], 'semver': manifest['semver']}
    status['update_available'] = manifest['commit'] != current['commit']
    return status


def update_entry() -> Path:
    """Resolve the host-owned updater entry at call time."""
    root = Path(os.environ.get('VS_ROUTER_REPO_ROOT', REPO_ROOT))
    entry = root / 'backend/packaging/update-run.sh'
    if not entry.is_file():
        raise ApplyError('update.entry_missing')
    return entry


def _spawn(release: str, manifest_url: str, config=None) -> None:
    """Start the detached updater; never block the RPC loop on the build.

    ``systemd-run`` does not inherit the caller's environment, so the selected
    config path is injected explicitly for the unit; the session fallback gets
    the identical env for its Popen.
    """
    script = str(update_entry())
    config_path = str(selected_config_path(config))
    env = {**os.environ, CONFIG_ENV: config_path}
    args = ['/bin/bash', script, '--release', release, '--manifest-url', manifest_url]
    systemd_run = ['systemd-run', f'--unit={UNIT.removesuffix(".service")}', '--collect',
                   f'--setenv={CONFIG_ENV}={config_path}', '--']
    try:
        subprocess.run([*systemd_run, *args], check=True, timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    except (OSError, subprocess.SubprocessError):
        # Fallback for a host without systemd-run: detach a session of our own.
        subprocess.Popen(args, start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)


def apply_update(release: str, *, opener=None, unit_active: bool | None = None,
                 spawn: Callable[[str, str, Path], None] | None = None,
                 config_path=None) -> dict:
    """Recheck the pinned commit against the manifest, then start the update."""
    if not isinstance(release, str) or not COMMIT.fullmatch(release):
        raise ApplyError('update.invalid_release')
    config = selected_config_path(config_path)
    manifest_url = read_config(config)['manifest_url']
    if not manifest_url:
        raise ApplyError('update.not_configured')
    running = unit_is_active() if unit_active is None else unit_active
    if running:
        raise ApplyError('update.already_running')
    manifest = recheck_manifest(manifest_url, config=config, opener=opener)
    if manifest['commit'] != release:
        raise ApplyError('update.release_mismatch')
    update_entry()
    (spawn or _spawn)(release, manifest_url, config)
    return {'started': True, 'release': release}
