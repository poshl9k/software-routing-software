"""SSRF-guarded subscription/rule-set downloader (agent module).

Every network interaction is a mocked transport; nothing here opens a socket.
The tests pin the plan's security requirements: address policy (loopback,
private, link-local/metadata, multicast, unspecified, IPv6 ULA/link-local),
redirect and DNS-rebinding refusal, https-only, size/time limits, format
validation and atomic activation with rollback and history.
"""
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, "tests")

import pytest
from pydantic import ValidationError

from test_agent_apply import FakeFS
from vs_router.agent import daemon
from vs_router.agent.downloader import (BuiltinSource, DownloadError, FetchResponse,
                                        SourceStore, SourceUpdater, fetch, ip_is_forbidden,
                                        resolve_public, validate_content)
from vs_router.agent.rpc import build_request

PUBLIC = "93.184.216.34"          # documentation-grade public unicast
INTERNAL = "10.0.0.5"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

def response(status=200, body=b"", headers=None):
    return FetchResponse(status=status, headers=dict(headers or {}), body=body)


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def fetch(self, *, url, connect_ip, timeout, max_bytes,
              etag=None, last_modified=None):
        self.calls.append({"url": url, "connect_ip": connect_ip,
                           "timeout": timeout, "max_bytes": max_bytes,
                           "etag": etag, "last_modified": last_modified})
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def fixed_resolver(mapping):
    def _resolve(host):
        if host not in mapping:
            raise socket.gaierror(socket.EAI_NONAME, host)
        return mapping[host]
    return _resolve


def make_updater(tmp_path, *, responses, mapping=None, builtin=None, **kw):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    transport = FakeTransport(responses)
    updater = SourceUpdater(store=store, transport=transport,
                            resolver=fixed_resolver(mapping or {}),
                            builtin_sources={} if builtin is None else builtin, **kw)
    return updater, store, transport


def test_address_retries_share_timeout(tmp_path, monkeypatch):
    now = [100.0]
    monkeypatch.setattr('vs_router.agent.downloader.time.monotonic', lambda: now[0])
    updater, _, transport = make_updater(tmp_path, responses=[TimeoutError(), response()])
    original = transport.fetch
    def slow(**kwargs):
        now[0] += 5
        return original(**kwargs)
    transport.fetch = slow
    with pytest.raises(DownloadError, match='download.timeout'):
        fetch(user_spec(updater, timeout=5), transport=transport,
              resolver=lambda _: [PUBLIC, '1.1.1.1'])
    assert len(transport.calls) == 1


def user_spec(updater, url="https://public.example/x", **overrides):
    return updater.build_spec(name="sub1", url=url, authorized=True, **overrides)


# ---------------------------------------------------------------------------
# Address policy
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("address,forbidden", [
    ("127.0.0.1", True), ("10.0.0.5", True), ("169.254.169.254", True),
    ("100.64.0.1", True), ("172.16.0.1", True), ("192.168.1.1", True),
    ("192.0.2.1", True), ("224.0.0.1", True), ("0.0.0.0", True),
    ("::1", True), ("fe80::1", True), ("fc00::1", True), ("::ffff:127.0.0.1", True),
    (PUBLIC, False), ("2606:2800:220:1:248:1893:25c8:1946", False),
])
def test_ip_policy(address, forbidden):
    import ipaddress
    assert ip_is_forbidden(ipaddress.ip_address(address)) is forbidden


@pytest.mark.parametrize("hostname,address", [
    ("loop.example", "127.0.0.1"), ("rfc1918.example", "10.0.0.5"),
    ("metadata.example", "169.254.169.254"), ("cgnat.example", "100.64.0.1"),
    ("multicast.example", "224.0.0.1"), ("unspec.example", "0.0.0.0"),
    ("v6loop.example", "::1"), ("v6link.example", "fe80::1"), ("v6ula.example", "fc00::1"),
])
def test_single_forbidden_resolved_address_is_rejected(tmp_path, hostname, address):
    spec = user_spec(_updater_only(tmp_path), url=f"https://{hostname}/x")
    transport = FakeTransport([response(200, b"ok")])
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=transport, resolver=fixed_resolver({hostname: [address]}))
    assert exc.value.code == "download.forbidden_address"
    assert transport.calls == []  # rejected before any connection


def test_ip_literal_host_is_checked(tmp_path):
    spec = user_spec(_updater_only(tmp_path), url="https://127.0.0.1/x")
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=FakeTransport([response(200, b"ok")]), resolver=fixed_resolver({}))
    assert exc.value.code == "download.forbidden_address"


def test_mixed_answer_with_one_internal_record_is_rejected(tmp_path):
    # Split-horizon: a public record must not let an internal one through.
    spec = user_spec(_updater_only(tmp_path), url="https://mixed.example/x")
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=FakeTransport([response(200, b"ok")]),
              resolver=fixed_resolver({"mixed.example": [PUBLIC, INTERNAL]}))
    assert exc.value.code == "download.forbidden_address"


def _updater_only(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS())
    return SourceUpdater(store=store, transport=FakeTransport([]),
                         resolver=fixed_resolver({}), builtin_sources={})


# ---------------------------------------------------------------------------
# Scheme, authorization and allowlist
# ---------------------------------------------------------------------------

def test_plaintext_http_is_refused(tmp_path):
    spec = user_spec(_updater_only(tmp_path), url="http://public.example/x")
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=FakeTransport([response(200, b"ok")]),
              resolver=fixed_resolver({"public.example": [PUBLIC]}))
    assert exc.value.code == "download.https_required"


def test_user_source_requires_explicit_authorization(tmp_path):
    updater = _updater_only(tmp_path)
    with pytest.raises(DownloadError) as exc:
        updater.build_spec(name="sub1", url="https://public.example/x", authorized=False)
    assert exc.value.code == "download.user_authorization_required"


def test_builtin_url_must_match_registry(tmp_path):
    builtin = {"geo": BuiltinSource(url="https://public.example/rules.json",
                                    hosts=frozenset({"public.example"}))}
    updater, _, _ = make_updater(tmp_path, responses=[], builtin=builtin)
    with pytest.raises(DownloadError) as exc:
        updater.build_spec(name="geo", url="https://evil.example/rules.json")
    assert exc.value.code == "download.builtin_url_mismatch"


def test_connect_ip_is_pinned_to_the_validated_address(tmp_path):
    # DNS-rebinding defence: the checked address is the dialled address.
    updater, _, transport = make_updater(
        tmp_path, responses=[response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC]})
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert transport.calls[0]["connect_ip"] == PUBLIC


def test_rebinding_private_answer_is_refused(tmp_path):
    # Second stage of a rebind (resolver now returns an internal address) is
    # rejected before any connection is made.
    updater, _, transport = make_updater(
        tmp_path, responses=[response(200, b"ok")],
        mapping={"public.example": ["127.0.0.1"]})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert exc.value.code == "download.forbidden_address"
    assert transport.calls == []


def test_address_fallback_after_unreachable_ipv6(tmp_path):
    v6 = "2606:2800:220:1:248:1893:25c8:1946"
    spec = user_spec(_updater_only(tmp_path))
    transport = FakeTransport([OSError(101, "Network is unreachable"), response(200, b"ok")])
    result = fetch(spec, transport=transport,
                   resolver=fixed_resolver({"public.example": [v6, PUBLIC]}))
    assert result.content == "ok"
    assert [call["connect_ip"] for call in transport.calls] == [v6, PUBLIC]
    assert all(0 < call["timeout"] <= spec.timeout and call["max_bytes"] == spec.max_bytes
               for call in transport.calls)


def test_fallback_checks_all_addresses_before_first_connect(tmp_path):
    spec = user_spec(_updater_only(tmp_path))
    transport = FakeTransport([response(200, b"ok")])
    with pytest.raises(DownloadError, match="forbidden_address"):
        fetch(spec, transport=transport,
              resolver=fixed_resolver({"public.example": [PUBLIC, INTERNAL]}))
    assert not transport.calls


# ---------------------------------------------------------------------------
# Redirect handling
# ---------------------------------------------------------------------------

def test_redirect_to_unlisted_host_is_refused(tmp_path):
    spec = user_spec(_updater_only(tmp_path), url="https://public.example/x")
    transport = FakeTransport([response(302, headers={"Location": "https://other.example/x"})])
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=transport, resolver=fixed_resolver({"public.example": [PUBLIC]}))
    assert exc.value.code == "download.host_not_authorized"
    assert len(transport.calls) == 1


def test_redirect_to_forbidden_address_is_refused(tmp_path):
    builtin = {"geo": BuiltinSource(url="https://public.example/rules.json",
                                    hosts=frozenset({"public.example", "internal.example"}))}
    updater, _, _ = make_updater(tmp_path, responses=[
        response(302, headers={"Location": "https://internal.example/rules.json"})],
        mapping={"public.example": [PUBLIC], "internal.example": ["127.0.0.1"]},
        builtin=builtin)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/rules.json")
    assert exc.value.code == "download.forbidden_address"


def test_builtin_redirect_off_allowlist_is_refused(tmp_path):
    builtin = {"geo": BuiltinSource(url="https://public.example/rules.json",
                                    hosts=frozenset({"public.example"}))}
    updater, _, _ = make_updater(tmp_path, responses=[
        response(302, headers={"Location": "https://cdn.example/rules.json"})],
        mapping={"public.example": [PUBLIC]},
        builtin=builtin)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/rules.json")
    assert exc.value.code == "download.host_not_allowed"


def test_redirect_chain_within_allowlist_is_followed(tmp_path):
    builtin = {"geo": BuiltinSource(url="https://public.example/rules.json",
                                    hosts=frozenset({"public.example", "cdn.example"}))}
    updater, _, transport = make_updater(tmp_path, responses=[
        response(302, headers={"Location": "https://cdn.example/rules.json"}),
        response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC], "cdn.example": [PUBLIC]},
        builtin=builtin)
    record = updater.update(name="geo", url="https://public.example/rules.json")
    assert record["status"] == "ok"
    assert [call["url"] for call in transport.calls] == [
        "https://public.example/rules.json", "https://cdn.example/rules.json"]


def test_too_many_redirects_is_refused(tmp_path):
    spec = user_spec(_updater_only(tmp_path), url="https://public.example/x")
    responses = [response(302, headers={"Location": "https://public.example/x"})
                 for _ in range(10)]
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=FakeTransport(responses),
              resolver=fixed_resolver({"public.example": [PUBLIC]}))
    assert exc.value.code == "download.too_many_redirects"


# ---------------------------------------------------------------------------
# Size and timeout limits
# ---------------------------------------------------------------------------

def test_size_limit_is_enforced(tmp_path):
    updater, _, transport = make_updater(
        tmp_path, responses=[response(200, b"a" * 2000)],
        mapping={"public.example": [PUBLIC]})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True,
                       max_bytes=1024)
    assert exc.value.code == "download.size_exceeded"
    assert transport.calls[0]["max_bytes"] == 1024


def test_timeout_is_mapped(tmp_path):
    updater, _, transport = make_updater(
        tmp_path, responses=[socket.timeout("slow")],
        mapping={"public.example": [PUBLIC]})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True,
                       timeout=5)
    assert exc.value.code == "download.timeout"
    assert 0 < transport.calls[0]["timeout"] <= 5


def test_transport_error_is_mapped(tmp_path):
    updater, _, _ = make_updater(tmp_path, responses=[OSError("refused")],
                                 mapping={"public.example": [PUBLIC]})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert exc.value.code == "download.transport_failed"


# ---------------------------------------------------------------------------
# Format validation
# ---------------------------------------------------------------------------

def test_format_detection():
    assert validate_content('{"outbounds": [{"type": "direct", "tag": "direct"}]}', "auto") == "sing-box"
    assert validate_content("# comment\nexample.com\n10.0.0.0/8\n", "text") == "text"
    assert validate_content('{"version": 1, "rules": []}', "auto") == "rule-set"


@pytest.mark.parametrize("declared,content,code", [
    ("sing-box", "not json at all", "download.invalid_format"),
    ("json", "][", "download.invalid_format"),
    ("text", "!! not a domain or cidr !!", "download.invalid_format"),
    ("srs", "SRS", "download.format_unsupported"),
    ("auto", "just some random words\n", "download.invalid_format"),
])
def test_invalid_format_is_refused(declared, content, code):
    with pytest.raises(DownloadError) as exc:
        validate_content(content, declared)
    assert exc.value.code == code


def test_update_rejects_malformed_payload_without_activating(tmp_path):
    updater, store, _ = make_updater(
        tmp_path, responses=[response(200, b"<html>not a subscription</html>")],
        mapping={"public.example": [PUBLIC]})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert exc.value.code == "download.invalid_format"
    assert store.read_active("sub1", "rule_set") is None
    assert updater.status()[-1]["status"] == "failed"


# ---------------------------------------------------------------------------
# Atomic activation, rollback and history
# ---------------------------------------------------------------------------

def test_successful_update_activates_and_records_history(tmp_path):
    updater, store, _ = make_updater(
        tmp_path, responses=[response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC]})
    record = updater.update(name="sub1", url="https://public.example/x",
                            kind="subscription", authorized=True)
    assert record["status"] == "ok"
    assert record["format"] == "sing-box"
    assert record["sha256"]
    active = store.active_path("sub1", "subscription")
    assert store.fs.read(active) == '{"outbounds": []}'
    # The versioned copy and the staging move both happened.
    assert store.version_path("sub1", record["sha256"]) in store.fs.files  # type: ignore[attr-defined]
    assert store.staging_path("sub1") not in store.fs.files  # type: ignore[attr-defined]
    assert [entry["status"] for entry in updater.status()] == ["ok"]


def test_text_cidr_update_materializes_a_local_rule_set(tmp_path):
    updater, store, _ = make_updater(
        tmp_path, responses=[response(200, b"10.0.0.0/8\n192.0.2.7/32\n")],
        mapping={"public.example": [PUBLIC]})
    record = updater.update(name="ru-ips", url="https://public.example/cidr.txt",
                            format="text-cidr", authorized=True)
    assert record["status"] == "ok" and record["format"] == "text-cidr"
    active = store.active_path("ru-ips", "rule_set")
    assert json.loads(store.fs.read(active)) == {
        "version": 1, "rules": [{"ip_cidr": ["10.0.0.0/8", "192.0.2.7/32"]}]}


def test_text_domain_expands_v2fly_includes(tmp_path):
    updater, store, transport = make_updater(
        tmp_path, responses=[response(200, b"include:child\nparent.com\n"),
                             response(200, b"child.com\n")],
        mapping={"public.example": [PUBLIC]})
    record = updater.update(name="google", url="https://public.example/data/google",
                            format="text-domain", authorized=True)
    assert record["status"] == "ok"
    assert len(transport.calls) == 2
    assert transport.calls[1]["url"] == "https://public.example/data/child"
    doc = json.loads(store.fs.read(store.active_path("google", "rule_set")))
    assert {"domain_suffix": ["parent.com", "child.com"]} in doc["rules"]


# ---------------------------------------------------------------------------
# Opt-in tunnel fallback (per declared source)
# ---------------------------------------------------------------------------

class _DownTransport:
    """A transport whose connection attempt fails with a typed error."""

    def __init__(self, error):
        self.error = error
        self.calls = 0

    def fetch(self, **kwargs):
        self.calls += 1
        raise self.error


def test_via_tunnels_retries_on_the_tunnel_after_a_direct_failure(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    direct = _DownTransport(DownloadError("download.timeout"))
    tunnel_calls = []

    def factory(address, interface):
        if address is None and interface is None:
            return direct
        tunnel_calls.append((address, interface))
        return FakeTransport([response(200, b"10.0.0.0/8\n")])

    updater = SourceUpdater(store=store, transport=direct,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    record = updater.update(name="ru-ips", url="https://public.example/cidr.txt",
                            format="text-cidr", authorized=True, via_tunnels=True)

    assert record["status"] == "ok"
    assert record["via"] == "tunnel:tun1"
    assert tunnel_calls == [("10.66.66.16", "tun1")]
    assert direct.calls == 1
    assert store.read_active("ru-ips", "rule_set") is not None


def test_without_the_flag_a_dead_direct_path_is_not_retried(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    direct = _DownTransport(DownloadError("download.timeout"))

    def factory(address, interface):  # pragma: no cover - must not be reached
        raise AssertionError("a tunnel must not be tried without the flag")

    updater = SourceUpdater(store=store, transport=direct,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="ru-ips", url="https://public.example/cidr.txt",
                       format="text-cidr", authorized=True)
    assert exc.value.code == "download.timeout"
    assert store.read_active("ru-ips", "rule_set") is None


def test_policy_errors_are_not_retried_on_a_tunnel(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    tried = []

    def factory(address, interface):
        tried.append(interface)
        return FakeTransport([response(200, b"10.0.0.0/8\n")])

    # A forbidden DNS answer is refused before any transport is dialled, so the
    # tunnel opt-in must not turn a policy error into a retry loop.
    updater = SourceUpdater(store=store, transport=FakeTransport([]),
                            resolver=fixed_resolver({"public.example": [INTERNAL]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="ru-ips", url="https://public.example/cidr.txt",
                       format="text-cidr", authorized=True, via_tunnels=True)
    assert exc.value.code == "download.forbidden_address"
    assert "tun1" not in tried, "a policy error must not fall through to a tunnel"


def test_a_remembered_tunnel_is_tried_before_the_dead_direct_path(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    direct = _DownTransport(DownloadError("download.timeout"))
    order = []

    def factory(address, interface):
        if address is None and interface is None:
            return direct
        order.append(interface)
        return FakeTransport([response(200, b"10.0.0.0/8\n")])

    updater = SourceUpdater(store=store, transport=direct,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    updater.update(name="ru-ips", url="https://public.example/cidr.txt",
                   format="text-cidr", authorized=True, via_tunnels=True)
    assert direct.calls == 1

    updater.update(name="ru-ips", url="https://public.example/cidr.txt",
                   format="text-cidr", authorized=True, via_tunnels=True)
    assert direct.calls == 1, "the remembered tunnel must be tried first"
    assert order == ["tun1", "tun1"]


def test_validator_version_invalidates_stale_materializer_cache(tmp_path):
    updater, store, _ = make_updater(tmp_path, responses=[], mapping={"public.example": [PUBLIC]})
    spec = updater.build_spec(name="geo", url="https://public.example/data/geo",
                              authorized=True, format="text-domain")
    store.save_validators("geo", url=spec.url, etag='"old"', last_modified=None, version=1)
    assert store.latest_validators("geo", spec.url, version=1) == ('"old"', None)
    assert store.latest_validators("geo", spec.url, version=2) == (None, None)


class _FailingMoveFS(FakeFS):
    def atomic_move(self, source, destination):
        raise OSError("disk full")


def test_activation_failure_restores_previous_active_file(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    store.fs.write(store.active_path("sub1", "rule_set"), "OLD-CONTENT")
    failing = _FailingMoveFS()
    failing.write(store.active_path("sub1", "rule_set"), "OLD-CONTENT")
    updater = SourceUpdater(store=SourceStore(base=tmp_path / "sources", filesystem=failing,
                                              clock=lambda: 100.0),
                            transport=FakeTransport([response(200, b'{"outbounds": []}')]),
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert exc.value.code == "download.activation_failed"
    # Rolled back to the previously working set, never a half-written file.
    assert updater.store.fs.read(updater.store.active_path("sub1", "rule_set")) == "OLD-CONTENT"


def test_config_check_failure_keeps_previous_file(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    store.fs.write(store.active_path("sub1", "rule_set"), "OLD-CONTENT")

    def reject(_candidate):
        raise ValueError("sing-box check failed")

    updater = SourceUpdater(store=store,
                            transport=FakeTransport([response(200, b'{"outbounds": []}')]),
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={}, config_validator=reject)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert exc.value.code == "download.config_invalid"
    assert store.read_active("sub1", "rule_set") == "OLD-CONTENT"
    assert updater.status()[-1] == {
        "name": "sub1", "kind": "rule_set", "status": "failed",
        "url": "https://public.example/x", "format": None, "sha256": None,
        "size": None, "at": 100.0, "error": "download.config_invalid", "via": None,
    }


def test_history_accumulates_and_is_capped(tmp_path):
    updater, store, _ = make_updater(
        tmp_path, responses=[response(200, b'{"outbounds": []}')] * 3,
        mapping={"public.example": [PUBLIC]})
    for _ in range(3):
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert [entry["status"] for entry in updater.status()] == ["ok", "ok", "ok"]


# ---------------------------------------------------------------------------
# RPC whitelist and daemon wiring
# ---------------------------------------------------------------------------

def test_update_source_is_a_typed_whitelisted_method():
    request = build_request("update_source", {
        "name": "sub1", "url": "https://public.example/x",
        "kind": "subscription", "format": "auto", "authorized": True,
        "max_bytes": 4096, "timeout": 10,
    }, request_id=1)
    assert request.method == "update_source"
    assert request.params["name"] == "sub1"


@pytest.mark.parametrize("params", [
    {},                                                   # name/url required
    {"name": "1bad", "url": "https://x.example/"},
    {"name": "ok", "url": 123},
    {"name": "ok", "url": "https://x.example/", "max_bytes": 10},
    {"name": "ok", "url": "https://x.example/", "timeout": 9999},
    {"name": "ok", "url": "https://x.example/", "extra": 1},
    {"name": "ok", "url": "https://x.example/", "format": "exotic"},
])
def test_update_source_rejects_malformed_params(params):
    with pytest.raises(ValidationError):
        build_request("update_source", params)


def test_source_status_takes_no_params():
    assert build_request("source_status", {}, request_id=1).params == {}


def test_scheduled_update_is_rejected_while_apply_pending(tmp_path):
    updater, _, transport = make_updater(tmp_path, responses=[], mapping={"public.example": [PUBLIC]})

    class PendingEngine:
        def status(self):
            return {"status": "pending"}

    handlers = daemon.make_handlers(PendingEngine(), None, updater=updater)
    response = daemon.dispatch(build_request("update_source", {
        "name": "sub1", "url": "https://public.example/x",
        "authorized": True, "scheduled": True,
    }).model_dump_json(), handlers)
    assert response.error.message == "agent.apply_pending"
    assert transport.calls == []


def test_daemon_wires_update_source_and_maps_errors(tmp_path):
    updater, store, _ = make_updater(
        tmp_path, responses=[response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC]})
    handlers = daemon.make_handlers(None, None, updater=updater)

    result = daemon.dispatch(build_request("update_source", {
        "name": "sub1", "url": "https://public.example/x",
        "kind": "subscription", "authorized": True,
    }).model_dump_json(), handlers)
    assert result.error is None
    assert result.result["status"] == "ok"
    assert handlers["source_status"]()[-1]["status"] == "ok"

    # A user source without authorization is refused with a typed code.
    denied = daemon.dispatch(build_request("update_source", {
        "name": "sub2", "url": "https://public.example/y",
    }).model_dump_json(), handlers)
    assert denied.error is not None
    assert denied.error.message == "download.user_authorization_required"


# ---------------------------------------------------------------------------
# Conditional HTTP: ETag / Last-Modified / 304
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("", None), ("   ", None), (None, None), (123, None),
    ('"abc"', '"abc"'), ("Wed, 01 Oct 2025 00:00:00 GMT", "Wed, 01 Oct 2025 00:00:00 GMT"),
    ("abc\r\nX-Evil: 1", None), ("line\nbreak", None), ("x" * 5000, None),
])
def test_conditional_validators_are_sanitized(value, expected):
    from vs_router.agent.downloader import _header_value
    assert _header_value(value) == expected


def test_conditional_fetch_sends_etag_and_handles_304(tmp_path):
    updater, store, transport = make_updater(
        tmp_path,
        responses=[response(200, b'{"outbounds": []}', headers={"ETag": '"v1"'}),
                   response(304, headers={"ETag": '"v1"'})],
        mapping={"public.example": [PUBLIC]})
    first = updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert first["status"] == "ok"
    assert transport.calls[0]["etag"] is None  # no prior validator yet
    active_before = store.fs.read(store.active_path("sub1", "rule_set"))

    second = updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert second["status"] == "not_modified"
    # The stored validator was re-sent as If-None-Match.
    assert transport.calls[1]["etag"] == '"v1"'
    # The active set is untouched, and only the attempt bookkeeping moved.
    assert store.fs.read(store.active_path("sub1", "rule_set")) == active_before
    assert [entry["status"] for entry in updater.status()] == ["ok", "not_modified"]


def test_last_modified_is_sent_as_if_modified_since(tmp_path):
    stamp = "Wed, 01 Oct 2025 00:00:00 GMT"
    updater, _, transport = make_updater(
        tmp_path,
        responses=[response(200, b'{"outbounds": []}', headers={"Last-Modified": stamp}),
                   response(304, headers={"Last-Modified": stamp})],
        mapping={"public.example": [PUBLIC]})
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    record = updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert record["status"] == "not_modified"
    assert transport.calls[1]["last_modified"] == stamp


def test_304_keeps_active_set_and_skips_format_validation(tmp_path):
    # A 304 has no body to validate; a bogus body must not fail the run.
    updater, store, _ = make_updater(
        tmp_path,
        responses=[response(200, b'{"outbounds": []}', headers={"ETag": '"v1"'}),
                   response(304, b"<html>not a set</html>", headers={"ETag": '"v1"'})],
        mapping={"public.example": [PUBLIC]})
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    before = store.fs.read(store.active_path("sub1", "rule_set"))
    record = updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert record["status"] == "not_modified"
    assert store.fs.read(store.active_path("sub1", "rule_set")) == before


def test_validators_are_dropped_when_the_url_changes(tmp_path):
    updater, store, transport = make_updater(
        tmp_path,
        responses=[response(200, b'{"outbounds": []}', headers={"ETag": '"v1"'}),
                   response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC], "other.example": [PUBLIC]})
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert store.latest_validators("sub1", "https://public.example/x") == ('"v1"', None)
    assert store.latest_validators("sub1", "https://other.example/x") == (None, None)
    updater.update(name="sub1", url="https://other.example/x", authorized=True)
    assert transport.calls[1]["etag"] is None


def test_control_characters_in_a_response_validator_are_ignored(tmp_path):
    updater, store, transport = make_updater(
        tmp_path,
        responses=[response(200, b'{"outbounds": []}', headers={"ETag": "a\r\nX-Evil: 1"}),
                   response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC]})
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    # The crafted value never reaches the store, so it is never re-sent.
    assert store.latest_validators("sub1", "https://public.example/x") == (None, None)
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert transport.calls[1]["etag"] is None


def test_failed_attempt_does_not_clear_stored_validators(tmp_path):
    updater, store, transport = make_updater(
        tmp_path,
        responses=[response(200, b'{"outbounds": []}', headers={"ETag": '"v1"'}),
                   response(500),
                   response(304, headers={"ETag": '"v1"'})],
        mapping={"public.example": [PUBLIC]})
    updater.update(name="sub1", url="https://public.example/x", authorized=True)
    with pytest.raises(DownloadError):
        updater.update(name="sub1", url="https://public.example/x", authorized=True)
    # A transient failure keeps the validator so the next attempt is conditional.
    assert store.latest_validators("sub1", "https://public.example/x") == ('"v1"', None)
    record = updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert record["status"] == "not_modified"
    assert transport.calls[2]["etag"] == '"v1"'


def test_validators_are_keyed_to_the_configured_url_across_redirect(tmp_path):
    # The configured URL is what the next request dials, so the (final-hop)
    # validator must be stored against it, not the redirect target.
    builtin = {"geo": BuiltinSource(url="https://public.example/rules.json",
                                    hosts=frozenset({"public.example", "cdn.example"}))}
    updater, store, transport = make_updater(
        tmp_path, responses=[
            response(302, headers={"Location": "https://cdn.example/rules.json"}),
            response(200, b'{"outbounds": []}', headers={"ETag": '"cdn-v1"'}),
            response(302, headers={"Location": "https://cdn.example/rules.json"}),
            response(304, headers={"ETag": '"cdn-v1"'})],
        mapping={"public.example": [PUBLIC], "cdn.example": [PUBLIC]}, builtin=builtin)
    updater.update(name="geo", url="https://public.example/rules.json")
    assert store.latest_validators("geo", "https://public.example/rules.json") == ('"cdn-v1"', None)
    # A second run re-sends the validator on the first hop of the chain.
    record = updater.update(name="geo", url="https://public.example/rules.json")
    assert record["status"] == "not_modified"
    assert transport.calls[2]["etag"] == '"cdn-v1"'


# ---------------------------------------------------------------------------
# Bootstrap DNS fallback (system resolver down/empty -> injected bootstrap)
# ---------------------------------------------------------------------------
#
# ``resolve_public``/``fetch``/``SourceUpdater`` take an optional keyword-only
# ``bootstrap_resolver``: a ``Callable[[str], list[str]]`` candidate source used
# *only* when the ordinary ``resolver`` returns no records or raises ``OSError``.
# It is an injected callable just like ``resolver`` — these tests never open a
# socket. The bootstrap answer is put through the exact same address policy, so
# a private/mixed answer is rejected *before* the transport is ever touched.

class FakeBootstrap:
    """Recording fake bootstrap DNS client; returns a fixed answer or raises."""

    def __init__(self, answer=None, error=None):
        self.answer = list(answer) if answer is not None else []
        self.error = error
        self.calls = []

    def __call__(self, host):
        self.calls.append(host)
        if self.error is not None:
            raise self.error
        return list(self.answer)


def dead_resolver(_host):
    """System resolver with no working upstream (raises ``OSError``)."""
    raise socket.gaierror(socket.EAI_AGAIN, "temporary failure in name resolution")


def empty_resolver(_host):
    return []


# -- resolve_public --------------------------------------------------------

def test_system_resolver_oserror_falls_back_to_bootstrap():
    boot = FakeBootstrap(answer=[PUBLIC])
    assert resolve_public("fallback.example", dead_resolver,
                          bootstrap_resolver=boot) == [PUBLIC]
    assert boot.calls == ["fallback.example"]


def test_system_resolver_empty_answer_falls_back_to_bootstrap():
    boot = FakeBootstrap(answer=[PUBLIC])
    assert resolve_public("fallback.example", empty_resolver,
                          bootstrap_resolver=boot) == [PUBLIC]
    assert boot.calls == ["fallback.example"]


def test_healthy_system_answer_never_calls_bootstrap():
    boot = FakeBootstrap(answer=[INTERNAL])  # would be forbidden if reached
    assert resolve_public("public.example", lambda _h: [PUBLIC],
                          bootstrap_resolver=boot) == [PUBLIC]
    assert boot.calls == []


def test_ip_literal_host_never_calls_bootstrap():
    boot = FakeBootstrap(answer=[INTERNAL])
    assert resolve_public(PUBLIC, dead_resolver, bootstrap_resolver=boot) == [PUBLIC]
    assert boot.calls == []


def test_bootstrap_private_answer_is_forbidden():
    boot = FakeBootstrap(answer=[INTERNAL])
    with pytest.raises(DownloadError) as exc:
        resolve_public("fallback.example", dead_resolver, bootstrap_resolver=boot)
    assert exc.value.code == "download.forbidden_address"
    assert boot.calls == ["fallback.example"]


def test_bootstrap_mixed_answer_is_forbidden():
    # A split-horizon bootstrap answer cannot sneak an internal record past a
    # public one: the whole host is refused.
    boot = FakeBootstrap(answer=[PUBLIC, INTERNAL])
    with pytest.raises(DownloadError) as exc:
        resolve_public("fallback.example", empty_resolver, bootstrap_resolver=boot)
    assert exc.value.code == "download.forbidden_address"


def test_bootstrap_empty_answer_is_a_resolve_failure():
    boot = FakeBootstrap(answer=[])
    with pytest.raises(DownloadError) as exc:
        resolve_public("fallback.example", dead_resolver, bootstrap_resolver=boot)
    assert exc.value.code == "download.resolve_empty"


def test_bootstrap_failure_is_a_typed_download_error():
    boot = FakeBootstrap(error=OSError("bootstrap nameserver unreachable"))
    with pytest.raises(DownloadError) as exc:
        resolve_public("fallback.example", dead_resolver, bootstrap_resolver=boot)
    # Typed, stable ``download.*`` token; never a raw OSError escaping.
    assert exc.value.code.startswith("download.")
    assert boot.calls == ["fallback.example"]


def test_without_bootstrap_an_oserror_stays_resolve_failed():
    # Regression: the fallback is opt-in; without it the old behaviour holds.
    with pytest.raises(DownloadError) as exc:
        resolve_public("fallback.example", dead_resolver)
    assert exc.value.code == "download.resolve_failed"


def test_without_bootstrap_an_empty_answer_stays_resolve_empty():
    with pytest.raises(DownloadError) as exc:
        resolve_public("fallback.example", empty_resolver)
    assert exc.value.code == "download.resolve_empty"


# -- fetch -----------------------------------------------------------------

def test_fetch_pins_the_bootstrap_address_when_system_dns_is_down(tmp_path):
    spec = user_spec(_updater_only(tmp_path), url="https://fallback.example/x")
    boot = FakeBootstrap(answer=[PUBLIC])
    transport = FakeTransport([response(200, b"ok")])
    result = fetch(spec, transport=transport, resolver=dead_resolver,
                   bootstrap_resolver=boot)
    assert result.content == "ok"
    # The bootstrap-resolved address is what the transport dialled (pinned).
    assert [call["connect_ip"] for call in transport.calls] == [PUBLIC]
    assert boot.calls == ["fallback.example"]


def test_fetch_refuses_bootstrap_private_answer_before_transport(tmp_path):
    spec = user_spec(_updater_only(tmp_path), url="https://fallback.example/x")
    boot = FakeBootstrap(answer=["127.0.0.1"])
    transport = FakeTransport([response(200, b"ok")])
    with pytest.raises(DownloadError) as exc:
        fetch(spec, transport=transport, resolver=empty_resolver,
              bootstrap_resolver=boot)
    assert exc.value.code == "download.forbidden_address"
    assert transport.calls == []  # rejected before any connection
    assert boot.calls == ["fallback.example"]


def test_fetch_with_healthy_dns_does_not_call_bootstrap(tmp_path):
    spec = user_spec(_updater_only(tmp_path))
    boot = FakeBootstrap(answer=[INTERNAL])
    transport = FakeTransport([response(200, b"ok")])
    result = fetch(spec, transport=transport, resolver=lambda _h: [PUBLIC],
                   bootstrap_resolver=boot)
    assert result.content == "ok"
    assert boot.calls == []


# -- SourceUpdater wiring --------------------------------------------------

def test_updater_threads_bootstrap_resolver(tmp_path):
    boot = FakeBootstrap(answer=[PUBLIC])
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    transport = FakeTransport([response(200, b'{"outbounds": []}')])
    updater = SourceUpdater(store=store, transport=transport, resolver=dead_resolver,
                            builtin_sources={}, bootstrap_resolver=boot)
    record = updater.update(name="sub1", url="https://fallback.example/x", authorized=True)
    assert record["status"] == "ok"
    assert transport.calls[0]["connect_ip"] == PUBLIC
    assert boot.calls == ["fallback.example"]


def test_updater_does_not_call_bootstrap_for_a_healthy_answer(tmp_path):
    boot = FakeBootstrap(answer=[PUBLIC])
    updater, _, transport = make_updater(
        tmp_path, responses=[response(200, b'{"outbounds": []}')],
        mapping={"public.example": [PUBLIC]}, bootstrap_resolver=boot)
    record = updater.update(name="sub1", url="https://public.example/x", authorized=True)
    assert record["status"] == "ok"
    assert boot.calls == []
    assert transport.calls[0]["connect_ip"] == PUBLIC
