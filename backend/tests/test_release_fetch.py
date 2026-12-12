"""Tests for the shared release downloader (packaging/release-fetch.py).

The downloader is exercised with an injected curl runner or a fake curl on
PATH; no test touches the network, the host config or system routes.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FETCHER = ROOT / 'backend/packaging/release-fetch.py'
URL = 'https://example.invalid/owner/repo/releases/download/v1/release.json'
MANIFEST_BODY = json.dumps({
    'commit': 'a' * 40,
    'source_url': 'https://example.invalid/vs-router.tar.gz',
    'source_sha256': 'b' * 64,
}).encode()


def load_module():
    spec = importlib.util.spec_from_file_location('release_fetch', FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rf = load_module()


class Clock:
    """Deterministic monotonic clock for the deadline tests."""

    def __init__(self, start=0.0, step=0.0):
        self.value = start
        self.step = step

    def __call__(self):
        value = self.value
        self.value += self.step
        return value


def runner_with(codes, body=MANIFEST_BODY):
    """A fake curl: writes the body on success, records the argv it received."""
    calls = []

    def runner(args, timeout):
        output = args[args.index('--output') + 1]
        calls.append((args, timeout))
        code = codes[len(calls) - 1] if len(calls) - 1 < len(codes) else codes[-1]
        if code == 0:
            Path(output).write_bytes(body)
        else:
            Path(output).write_bytes(b'partial response from a failed transfer')
        return code

    return runner, calls


# --- host-owned configuration ------------------------------------------------
def test_fallbacks_are_opt_in_literal_ipv4_only(tmp_path):
    config = tmp_path / 'update.json'
    config.write_text(json.dumps({
        'manifest_url': URL,
        'fallback_ipv4': ['192.0.2.1', 'not-an-ip', '198.51.100.7',
                          '203.0.113.9', '192.0.2.1', '10.0.0.0/8'],
    }))
    assert rf.load_fallbacks(config) == ['192.0.2.1', '198.51.100.7']


@pytest.mark.parametrize('payload', [
    'not json', '[]', '"192.0.2.1"', '{}',
    json.dumps({'fallback_ipv4': '192.0.2.1'}),
    json.dumps({'fallback_ipv4': ['::1', 'example.invalid']}),
])
def test_missing_or_invalid_config_falls_back_to_direct_only(tmp_path, payload):
    config = tmp_path / 'update.json'
    config.write_text(payload)
    assert rf.load_fallbacks(config) == []
    assert rf.load_fallbacks(tmp_path / 'absent.json') == []


def test_config_path_override_is_honoured(tmp_path, monkeypatch):
    config = tmp_path / 'custom.json'
    config.write_text(json.dumps({'fallback_ipv4': ['203.0.113.4']}))
    monkeypatch.setattr(rf, 'CONFIG_FILE', config)
    assert rf.load_fallbacks() == ['203.0.113.4']


# --- URL and argv safety -----------------------------------------------------
@pytest.mark.parametrize('bad', [
    'http://example.invalid/release.json',
    'ftp://example.invalid/release.json',
    'https://user:secret@example.invalid/release.json',
    'https://example.invalid/release.json\nsigned=1',
    'https://',
    'https://[bad/release.json',
    '',
])
def test_only_clean_absolute_https_urls_are_accepted(bad):
    with pytest.raises(rf.FetchError) as exc:
        rf.validate_url(bad)
    assert exc.value.code == 'fetch.invalid_url'
    assert rf.validate_url(URL) == URL


def test_curl_invocation_is_argv_safe_and_https_pinned():
    args = rf.curl_args(URL, '/tmp/out', interface=None, max_time=2.0)
    assert isinstance(args, list) and args[0] == 'curl'
    assert args[1] == '-q'  # no ~/.curlrc injecting a proxy or --insecure
    assert args[-2:] == ['--url', URL]
    assert args[args.index('--output') + 1] == '/tmp/out'
    assert args[args.index('--proto') + 1] == '=https'
    assert args[args.index('--proto-redir') + 1] == '=https'
    assert '--tlsv1.2' in args
    assert '--noproxy' in args and args[args.index('--noproxy') + 1] == '*'
    assert not any(arg in ('-k', '--insecure') for arg in args)
    assert '--interface' not in args
    bound = rf.curl_args(URL, '/tmp/out', interface='192.0.2.1', max_time=3.0)
    assert bound[bound.index('--interface') + 1] == '192.0.2.1'


# --- retry policy ------------------------------------------------------------
@pytest.mark.parametrize('code', [6, 7, 28, 52, 55, 56])
def test_network_errors_move_to_the_next_source(tmp_path, code):
    config = tmp_path / 'update.json'
    config.write_text(json.dumps({'fallback_ipv4': ['192.0.2.1']}))
    runner, calls = runner_with([code, 0])
    rf.fetch(URL, str(tmp_path / 'out.json'), 'manifest',
             config_path=config, clock=Clock(), runner=runner)
    assert len(calls) == 2
    assert '--interface' not in calls[0][0]
    assert calls[1][0][calls[1][0].index('--interface') + 1] == '192.0.2.1'
    assert (tmp_path / 'out.json').read_bytes() == MANIFEST_BODY


@pytest.mark.parametrize('code', [22, 35, 51, 60, 77, 3, 99])
def test_http_tls_and_other_errors_are_not_retried(tmp_path, code):
    config = tmp_path / 'update.json'
    config.write_text(json.dumps({'fallback_ipv4': ['192.0.2.1']}))
    runner, calls = runner_with([code, 0])
    with pytest.raises(rf.FetchError) as exc:
        rf.fetch(URL, str(tmp_path / 'out.json'), 'manifest',
                 config_path=config, clock=Clock(), runner=runner)
    assert exc.value.code == 'fetch.curl_error_%d' % code
    assert len(calls) == 1  # no fallback burned on a non-transport failure


def test_invalid_response_is_final_and_never_published(tmp_path):
    config = tmp_path / 'update.json'
    config.write_text(json.dumps({'fallback_ipv4': ['192.0.2.1']}))
    runner, calls = runner_with([0], body=b'<html>not a manifest</html>')
    with pytest.raises(rf.FetchError) as exc:
        rf.fetch(URL, str(tmp_path / 'out.json'), 'manifest',
                 config_path=config, clock=Clock(), runner=runner)
    assert exc.value.code == 'fetch.invalid_response'
    assert len(calls) == 1
    assert not (tmp_path / 'out.json').exists()


def test_exhausted_network_errors_fail_closed(tmp_path):
    config = tmp_path / 'update.json'
    config.write_text(json.dumps({'fallback_ipv4': ['192.0.2.1', '198.51.100.7']}))
    runner, calls = runner_with([7])
    with pytest.raises(rf.FetchError) as exc:
        rf.fetch(URL, str(tmp_path / 'out.json'), 'manifest',
                 config_path=config, clock=Clock(), runner=runner)
    assert exc.value.code == 'fetch.transport_failed'
    assert len(calls) == 3  # direct, then at most two fallbacks


# --- budget ------------------------------------------------------------------
def test_manifest_budget_gives_direct_two_seconds_and_keeps_fallback_time(tmp_path):
    config = tmp_path / 'update.json'
    config.write_text(json.dumps({'fallback_ipv4': ['192.0.2.1', '198.51.100.7']}))
    runner, calls = runner_with([7])
    with pytest.raises(rf.FetchError):
        rf.fetch(URL, str(tmp_path / 'out.json'), 'manifest',
                 config_path=config, clock=Clock(step=1.0), runner=runner)
    limits = [call[0][call[0].index('--max-time') + 1] for call in calls]
    assert limits == ['2.0', '3.0', '3.0']
    assert sum(float(limit) for limit in limits) <= rf.MANIFEST_BUDGET


def test_manifest_size_is_capped_and_no_partial_replaces_the_destination(tmp_path):
    destination = tmp_path / 'out.json'
    destination.write_bytes(b'PREVIOUS VERIFIED MANIFEST')
    config = tmp_path / 'update.json'
    config.write_text('{}')
    runner, calls = runner_with([0], body=b'x' * (rf.MANIFEST_MAX_BYTES + 1))
    with pytest.raises(rf.FetchError) as exc:
        rf.fetch(URL, str(destination), 'manifest',
                 config_path=config, clock=Clock(), runner=runner)
    assert exc.value.code == 'fetch.invalid_response'
    assert destination.read_bytes() == b'PREVIOUS VERIFIED MANIFEST'
    assert not list(tmp_path.glob('.release-fetch-*'))  # no partial left behind


def test_success_replaces_atomically_and_cleans_the_temp(tmp_path):
    destination = tmp_path / 'out.json'
    destination.write_bytes(b'old')
    runner, _ = runner_with([0])
    rf.fetch(URL, str(destination), 'manifest',
             config_path=tmp_path / 'absent.json', clock=Clock(), runner=runner)
    assert json.loads(destination.read_bytes())['commit'] == 'a' * 40
    assert not list(tmp_path.glob('.release-fetch-*'))


def test_artifact_and_toolchain_use_the_larger_budget(tmp_path):
    for purpose, body in (('artifact', b'archive bytes'), ('toolchain', b'toolchain bytes')):
        config = tmp_path / (purpose + '.json')
        config.write_text('{}')
        runner, calls = runner_with([0], body=body)
        destination = tmp_path / (purpose + '.tar.gz')
        rf.fetch(URL, str(destination), purpose,
                 config_path=config, clock=Clock(), runner=runner)
        assert destination.read_bytes() == body
        assert float(calls[0][0][calls[0][0].index('--max-time') + 1]) > rf.MANIFEST_BUDGET


def test_symlinked_output_path_is_refused(tmp_path):
    real = tmp_path / 'real'
    real.mkdir()
    destination = tmp_path / 'out.json'
    destination.symlink_to(real / 'out.json')
    with pytest.raises(rf.FetchError) as exc:
        rf.fetch(URL, str(destination), 'manifest',
                 config_path=tmp_path / 'absent.json', clock=Clock(),
                 runner=runner_with([0])[0])
    assert exc.value.code == 'fetch.unsafe_output'
    assert not (real / 'out.json').exists()


# --- CLI ---------------------------------------------------------------------
def test_cli_reports_errors_without_echoing_a_signed_url(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rf.shutil, 'which', lambda name: '/usr/bin/curl')
    signed = URL + '?X-Amz-Signature=LEAK-ME'
    def fetcher(url, dest, purpose):
        assert url == signed
        raise rf.FetchError('fetch.curl_error_22')

    monkeypatch.setattr(rf, 'fetch', fetcher)
    code = rf.main(['--url', signed, '--output', str(tmp_path / 'out'),
                    '--purpose', 'manifest'])
    assert code == 1
    error = capsys.readouterr().err
    assert 'fetch.curl_error_22' in error
    assert signed not in error and 'LEAK-ME' not in error


def test_cli_rejects_an_unknown_purpose(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        rf.main(['--url', URL, '--output', str(tmp_path / 'out'), '--purpose', 'other'])
    assert exc.value.code == 2
    assert 'LEAK' not in capsys.readouterr().err


@pytest.mark.skipif(os.name == 'nt' or shutil.which('curl') is None,
                    reason='needs real curl on POSIX')
def test_generated_argv_is_accepted_by_real_curl(tmp_path):
    """Guard the curl flag syntax: --output=VALUE/--url=VALUE are not valid."""
    with pytest.raises(rf.FetchError) as exc:
        rf.fetch('https://nonexistent.invalid.example/release.json',
                 str(tmp_path / 'out.json'), 'manifest',
                 config_path=tmp_path / 'absent.json')
    assert exc.value.code == 'fetch.transport_failed'  # curl 6/7, not exit 2
    assert not (tmp_path / 'out.json').exists()


@pytest.mark.skipif(os.name == 'nt', reason='fake curl needs a POSIX shell')
def test_cli_end_to_end_with_a_fake_curl(tmp_path):
    """Real CLI subprocess: curl argv, purpose and error redaction, no network."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    argv_log = tmp_path / 'argv.txt'
    curl = bin_dir / 'curl'
    curl.write_text('#!/bin/sh\n'
                    f'printf "%s\\n" "$*" >> "{argv_log}"\n'
                    'out=; prev=; for a in "$@"; do if [ "$prev" = --output ]; then out=$a; fi; prev=$a; done\n'
                    'if [ "${CURL_CODE:-0}" = 0 ]; then\n'
                    '  printf "%s" "$CURL_BODY" > "$out"\n'
                    'else\n'
                    '  printf "%s\\n" "$CURL_STDERR" >&2\n'
                    '  exit "$CURL_CODE"\n'
                    'fi\n')
    curl.chmod(0o755)
    env = {**os.environ, 'PATH': str(bin_dir) + os.pathsep + os.environ['PATH'],
           'CURL_BODY': MANIFEST_BODY.decode()}
    dest = tmp_path / 'release.json'
    result = subprocess.run([sys.executable, str(FETCHER), '--url', URL,
                             '--output', str(dest), '--purpose', 'manifest'],
                            env=env, text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(dest.read_text())['commit'] == 'a' * 40
    assert '--url ' + URL in argv_log.read_text()
    assert '--purpose' not in argv_log.read_text()  # the fetcher consumes it

    env['CURL_CODE'] = '22'
    env['CURL_STDERR'] = 'curl says: ' + URL + '?X-Amz-Signature=LEAK-ME'
    failed = subprocess.run([sys.executable, str(FETCHER), '--url', URL,
                             '--output', str(tmp_path / 'other.json'), '--purpose', 'manifest'],
                            env=env, text=True, capture_output=True, timeout=15)
    assert failed.returncode == 1
    assert 'LEAK-ME' not in failed.stderr and URL not in failed.stderr
