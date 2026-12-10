"""Durable local SRS/JSON materialization: fetch, validate, promote, reference.

The engine never downloads rule sets itself: every referenced set becomes a
stable local file that the secure updater activates atomically. These tests
exercise the byte-exact binary path, the rule-set-shaped JSON path, the
pre-promotion validation gates, the last-good store and the per-source tunnel
fallback. All transports and executors are injected; no network or host change.
"""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_agent_apply import FakeFS
from test_downloader import (PUBLIC, _DownTransport, FakeTransport, fixed_resolver,
                             make_updater, response)
from test_singbox_outbounds import version as contract_version
from vs_router.agent import daemon
from vs_router.agent.rpc import build_request
from vs_router.agent.apply import ApplyEngine, LocalFileSystem, srs_engine_validator
from vs_router.agent.downloader import (BuiltinSource, DownloadError, SourceStore,
                                        SourceUpdater, fetch)
from vs_router.agent.rulesets import RuleSetError, SourceProfile, validate_srs
from vs_router.generators.singbox import generate_singbox
from vs_router.ruleset_paths import active_rule_set_path
from vs_router.schema import ConfigurationVersion
from vs_router.validators import referenced_rule_sets

SRS = b"SRS\x01" + bytes(range(32)) + b"\xff\x00trailing"


# ---------------------------------------------------------------------------
# Strict SRS gate
# ---------------------------------------------------------------------------

def test_validate_srs_is_strict_about_magic_and_size():
    profile = SourceProfile(name="geo", format="srs", url="https://example.org/geo.srs")
    info = validate_srs(SRS, profile)
    assert info.activatable is True
    assert info.sha256 == hashlib.sha256(SRS).hexdigest()
    with pytest.raises(RuleSetError) as exc:
        validate_srs(b"NOT-SRS", profile)
    assert exc.value.code == "ruleset.srs_magic_missing"
    with pytest.raises(RuleSetError) as exc:
        validate_srs(SRS, profile.model_copy(update={"max_bytes": 4}))
    assert exc.value.code == "ruleset.too_large"


# ---------------------------------------------------------------------------
# Byte-exact activation and validation before promotion
# ---------------------------------------------------------------------------

def _binary_updater(tmp_path, responses, **kw):
    return make_updater(tmp_path, responses=responses,
                        mapping={"public.example": [PUBLIC]}, **kw)


def test_srs_is_stored_byte_exact(tmp_path):
    updater, store, transport = _binary_updater(tmp_path, [response(200, SRS)])
    record = updater.update(name="geo", url="https://public.example/geo.srs",
                            kind="srs", format="srs", authorized=True)
    assert record["status"] == "ok" and record["format"] == "srs"
    assert record["sha256"] == hashlib.sha256(SRS).hexdigest()
    assert store.fs.read(store.active_path("geo", "srs")) == SRS
    assert store.version_path("geo", record["sha256"]) in store.fs.files  # type: ignore[attr-defined]
    assert transport.calls[0]["connect_ip"] == PUBLIC


def test_bad_srs_magic_is_refused_and_last_good_is_kept(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    previous = b"SRS\x01last-good-bytes"
    store.fs.write(store.active_path("geo", "srs"), previous)
    updater = SourceUpdater(store=store,
                            transport=FakeTransport([response(200, b"NOT-A-SET")]),
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={})
    with pytest.raises(RuleSetError) as exc:
        updater.update(name="geo", url="https://public.example/geo.srs",
                       kind="srs", format="srs", authorized=True)
    assert exc.value.code == "ruleset.srs_magic_missing"
    assert store.fs.read(store.active_path("geo", "srs")) == previous
    assert updater.status()[-1]["status"] == "failed"


def test_engine_validator_runs_before_promotion_and_can_reject(tmp_path):
    seen = []

    def validate(payload, spec):
        seen.append(payload)
        if payload != SRS:
            raise ValueError("engine rejects the binary shape")

    updater, store, _ = _binary_updater(
        tmp_path, [response(200, b"SRS\x01malformed-but-magic-ok")],
        srs_validator=validate)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/geo.srs",
                       kind="srs", format="srs", authorized=True)
    assert exc.value.code == "download.srs_engine_invalid"
    assert seen == [b"SRS\x01malformed-but-magic-ok"]
    assert store.read_active("geo", "srs", binary=True) is None

    # A passing validator promotes the exact bytes it was given.
    updater, store, _ = _binary_updater(
        tmp_path, [response(200, SRS)], srs_validator=validate)
    updater.update(name="geo", url="https://public.example/geo.srs",
                   kind="srs", format="srs", authorized=True)
    assert seen[-1] == SRS
    assert store.read_active("geo", "srs", binary=True) == SRS


def test_srs_activation_failure_restores_previous_bytes(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    previous = b"SRS\x01previous"
    store.fs.write(store.active_path("geo", "srs"), previous)

    class BadMove(FakeFS):
        def atomic_move(self, source, destination):
            raise OSError("disk full")

    failing = BadMove()
    failing.files[store.active_path("geo", "srs")] = previous
    updater = SourceUpdater(store=SourceStore(base=tmp_path / "sources",
                                              filesystem=failing, clock=lambda: 100.0),
                            transport=FakeTransport([response(200, SRS)]),
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={})
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/geo.srs",
                       kind="srs", format="srs", authorized=True)
    assert exc.value.code == "download.activation_failed"
    assert failing.files[store.active_path("geo", "srs")] == previous


def test_binary_conditional_fetch_keeps_active_bytes_on_304(tmp_path):
    updater, store, transport = _binary_updater(tmp_path, [
        response(200, SRS, headers={"ETag": '"v1"'}),
        response(304, headers={"ETag": '"v1"'}),
    ])
    assert updater.update(name="geo", url="https://public.example/geo.srs",
                          kind="srs", format="srs", authorized=True)["status"] == "ok"
    record = updater.update(name="geo", url="https://public.example/geo.srs",
                            kind="srs", format="srs", authorized=True)
    assert record["status"] == "not_modified" and record["format"] == "srs"
    assert transport.calls[1]["etag"] == '"v1"'
    assert store.read_active("geo", "srs", binary=True) == SRS


def test_rpc_shaped_srs_update_still_uses_the_binary_kind(tmp_path):
    # The typed RPC only allows ``kind=rule_set``; the format decides the file.
    updater, store, _ = _binary_updater(tmp_path, [response(200, SRS)])
    record = updater.update(name="geo", url="https://public.example/geo.srs",
                            kind="rule_set", format="srs", authorized=True)
    assert record["status"] == "ok"
    assert store.read_active("geo", "srs", binary=True) == SRS


def test_catalog_auto_format_does_not_downgrade_an_srs_source(tmp_path):
    builtin = {"geo": BuiltinSource(url="https://public.example/geo.srs",
                                    hosts=frozenset({"public.example"}))}
    updater = make_updater(tmp_path, responses=[response(200, SRS)],
                           mapping={"public.example": [PUBLIC]}, builtin=builtin)[0]
    spec = updater.build_spec(name="geo", url="https://public.example/geo.srs",
                              format="srs")
    assert spec.kind == "srs" and spec.binary is True


# ---------------------------------------------------------------------------
# JSON source documents
# ---------------------------------------------------------------------------

def test_json_source_is_validated_as_a_rule_set_document(tmp_path):
    body = b'{"version": 1, "rules": [{"domain_suffix": ["example.com"]}]}'
    updater, store, _ = _binary_updater(tmp_path, [response(200, body)])
    record = updater.update(name="ru", url="https://public.example/ru.json",
                            format="json", authorized=True)
    assert record["status"] == "ok" and record["format"] == "json"
    assert json.loads(store.read_active("ru", "rule_set")) == {
        "version": 1, "rules": [{"domain_suffix": ["example.com"]}]}


def test_arbitrary_json_is_refused(tmp_path):
    updater, store, _ = _binary_updater(tmp_path, [response(200, b'{"unexpected": 1}')])
    with pytest.raises(RuleSetError) as exc:
        updater.update(name="ru", url="https://public.example/ru.json",
                       format="json", authorized=True)
    assert exc.value.code == "ruleset.format_mismatch"
    assert store.read_active("ru", "rule_set") is None


# ---------------------------------------------------------------------------
# Opt-in per-source tunnel fallback applies to binary sets too
# ---------------------------------------------------------------------------

def test_srs_falls_back_to_a_tunnel_only_when_the_source_opts_in(tmp_path, monkeypatch):
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    direct = _DownTransport(DownloadError("download.timeout"))
    tunnel_calls = []

    def factory(address, interface):
        tunnel_calls.append((address, interface))
        if address is None and interface is None:
            return direct  # the default-path candidate is still down
        return FakeTransport([response(200, SRS)])

    updater = SourceUpdater(store=store, transport=direct,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    record = updater.update(name="geo", url="https://public.example/geo.srs",
                            kind="srs", format="srs", authorized=True,
                            via_tunnels=True)
    assert record["status"] == "ok" and record["via"] == "tunnel:tun1"
    assert tunnel_calls == [(None, None), ("10.66.66.16", "tun1")]
    assert store.read_active("geo", "srs", binary=True) == SRS


def test_srs_policy_error_is_not_retried_on_a_tunnel(tmp_path, monkeypatch):
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)

    tried = []

    def factory(address, interface):
        tried.append(interface)
        return FakeTransport([response(200, SRS)])

    updater = SourceUpdater(store=store, transport=FakeTransport([]),
                            resolver=fixed_resolver({"public.example": ["10.0.0.5"]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/geo.srs",
                       kind="srs", format="srs", authorized=True, via_tunnels=True)
    assert exc.value.code == "download.forbidden_address"
    assert tried == [None], "a policy error must not fall through to a tunnel"


def test_fetch_does_not_decode_binary_payloads(tmp_path):
    spec = make_updater(tmp_path, responses=[], mapping={})[0].build_spec(
        name="geo", url="https://public.example/geo.srs", authorized=True, format="srs")
    result = fetch(spec, transport=FakeTransport([response(200, SRS)]),
                   resolver=fixed_resolver({"public.example": [PUBLIC]}))
    assert result.raw == SRS and result.content == ""


# ---------------------------------------------------------------------------
# Generator references only local files
# ---------------------------------------------------------------------------

def test_json_source_is_a_local_source_entry():
    generated = generate_singbox(contract_version(
        tproxy={"rules": [{"name": "r", "rule_sets": ["ru"]}]},
        rule_sets=[{"name": "ru", "format": "json",
                    "url": "https://example.org/ru.json"}]))
    assert generated["route"]["rule_set"] == [
        {"type": "local", "tag": "ru", "format": "source",
         "path": str(active_rule_set_path("ru"))}]


# ---------------------------------------------------------------------------
# Apply-side materialization and engine gate
# ---------------------------------------------------------------------------

class _RecordingUpdater:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        _RecordingUpdater.instances.append(self)

    def status(self):
        return []

    def update(self, **kwargs):
        self.calls.append(kwargs)
        return {"status": "ok"}


def _version_with_sources():
    return ConfigurationVersion.model_validate({"configuration": {
        "interfaces": [{"name": "wg1", "addresses": ["10.66.66.16/24"]}],
        "tunnels": [{"name": "client_vpn", "interface": "wg1", "role": "client",
                     "protocol": "wg", "endpoint": "vpn.example:51820",
                     "server_public_key": "S" * 44,
                     "private_key": {"encrypted": True, "ciphertext": "gAAAAplaceholder"}}],
        "rule_sets": [
            {"name": "geo", "format": "srs", "url": "https://example.org/geo.srs",
             "tunnel_fallback": True},
            {"name": "ru", "format": "json", "url": "https://example.org/ru.json"},
            {"name": "ips", "format": "text-cidr", "url": "https://example.org/ips.txt"},
        ],
        "routing_rules": [{"name": "all", "rule_sets": ["geo", "ru", "ips"]}],
    }})


def test_apply_materializes_every_format_with_a_local_kind(monkeypatch):
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    monkeypatch.setattr('vs_router.agent.downloader.SourceUpdater', _RecordingUpdater)
    _RecordingUpdater.instances.clear()
    ApplyEngine(filesystem=FakeFS())._materialize_rule_sets(_version_with_sources())
    updater = _RecordingUpdater.instances[-1]
    assert updater.kwargs['fallback_binds'] == [("10.66.66.16", "wg1")]
    assert updater.kwargs['bind_address'] is None
    assert updater.kwargs['bind_interface'] is None
    assert callable(updater.kwargs['srs_validator'])
    assert [call['kind'] for call in updater.calls] == ["srs", "rule_set", "rule_set"]
    assert [call['format'] for call in updater.calls] == ["srs", "json", "text-cidr"]
    assert [call['via_tunnels'] for call in updater.calls] == [True, False, False]


class _Engine:
    def __init__(self, returncode=0):
        self.returncode = returncode
        self.calls = []
        self.configs = []

    def run(self, argv, timeout):
        self.calls.append((argv, timeout))
        self.configs.append(json.loads(Path(argv[3]).read_text()))
        return SimpleNamespace(returncode=self.returncode)


def test_srs_engine_validator_gates_on_pinned_check():
    engine = _Engine()
    srs_engine_validator(engine, binary="/usr/local/lib/vs-router/sing-box")(
        SRS, SimpleNamespace(name="geo"))
    argv, timeout = engine.calls[0]
    assert argv[0] == "/usr/local/lib/vs-router/sing-box"
    assert argv[1:3] == ["check", "-c"]
    assert timeout == 15
    config = engine.configs[0]
    assert config['route']['rule_set'][0] == {
        'type': 'local', 'tag': 'geo', 'format': 'binary',
        'path': str(Path(argv[3]).parent / 'geo.srs')}

    rejected = _Engine(returncode=1)
    with pytest.raises(DownloadError) as exc:
        srs_engine_validator(rejected, binary="/usr/local/lib/vs-router/sing-box")(
            SRS, SimpleNamespace(name="geo"))
    assert exc.value.code == "download.srs_engine_invalid"


def test_local_filesystem_keeps_srs_bytes_and_group_readable(tmp_path):
    fs = LocalFileSystem()
    path = tmp_path / "sources" / "geo.srs"
    fs.write(path, SRS)
    assert path.read_bytes() == SRS
    assert fs.read_bytes(path) == SRS
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


# ---------------------------------------------------------------------------
# Only tags the engine actually matches are materialized
# ---------------------------------------------------------------------------

def _many_sources_version():
    names = ["geo_direct", "geo_group", "geo_legacy", "geo_logical", "geo_dns"]
    names += [f"unused{i:02d}" for i in range(75)]
    declared = [{"name": name, "format": "text-cidr",
                 "url": f"https://example.org/{name}.txt"} for name in names]
    return ConfigurationVersion.model_validate({"configuration": {
        "rule_sets": declared,
        "rule_groups": [{"name": "group_a", "sources": ["geo_group"]}],
        "routing_rules": [
            {"name": "direct", "rule_sets": ["geo_direct"]},
            {"name": "grouped", "rule_groups": ["group_a"]},
        ],
        "tproxy": {
            "rules": [
                {"name": "legacy", "rule_sets": ["geo_legacy"]},
                {"name": "split", "logical_mode": "or",
                 "logical_rules": [
                     {"name": "part", "rule_sets": ["geo_logical"]},
                     {"name": "other", "ip_cidr": ["203.0.113.0/24"]},
                 ]},
            ],
            "dns": {"servers": [{"tag": "up", "server": "9.9.9.9"}],
                    "rules": [{"name": "dns", "rule_sets": ["geo_dns"],
                               "server": "up"}]},
        },
    }})


def test_referenced_rule_sets_spans_product_group_legacy_logical_and_dns():
    version = _many_sources_version()
    assert referenced_rule_sets(version.configuration) == {
        "geo_direct", "geo_group", "geo_legacy", "geo_logical", "geo_dns"}


def test_apply_fetches_only_referenced_sources(monkeypatch):
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    monkeypatch.setattr('vs_router.agent.downloader.SourceUpdater', _RecordingUpdater)
    _RecordingUpdater.instances.clear()
    ApplyEngine(filesystem=FakeFS())._materialize_rule_sets(_many_sources_version())
    fetched = {call['name'] for call in _RecordingUpdater.instances[-1].calls}
    assert fetched == {"geo_direct", "geo_group", "geo_legacy", "geo_logical", "geo_dns"}
    assert all(call['format'] == 'text-cidr' for call in _RecordingUpdater.instances[-1].calls)


# ---------------------------------------------------------------------------
# The daemon's shared updater (manual + scheduled) gates SRS the same way
# ---------------------------------------------------------------------------

def test_daemon_updater_wires_the_native_srs_validator():
    captured = []

    class CapturingUpdater:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            captured.append(kwargs)

        def set_fallback_binds(self, binds):
            self.binds = binds

        def status(self):
            return []

        def update(self, **kwargs):
            return {"status": "ok"}

    original = daemon.make_handlers
    # make_handlers takes the updater through get_updater(); patch the class it
    # imports lazily so this test never constructs a real transport.
    import vs_router.agent.downloader as downloader_module
    old_class = downloader_module.SourceUpdater
    downloader_module.SourceUpdater = CapturingUpdater
    try:
        handlers = original(None, None)
        result = daemon.dispatch(build_request('update_source', {
            'name': 'geo', 'url': 'https://public.example/geo.srs',
            'format': 'srs', 'authorized': True,
        }).model_dump_json(), handlers)
    finally:
        downloader_module.SourceUpdater = old_class
    assert result.error is None
    assert captured and callable(captured[0]['srs_validator'])


def test_scheduled_update_uses_the_same_gated_updater():
    captured = []

    class CapturingUpdater:
        def __init__(self, **kwargs):
            captured.append(kwargs)

        def set_fallback_binds(self, binds):
            pass

        def status(self):
            return []

        def update(self, **kwargs):
            return {"status": "ok"}

    import vs_router.agent.downloader as downloader_module
    old_class = downloader_module.SourceUpdater
    downloader_module.SourceUpdater = CapturingUpdater
    try:
        class ConfirmedEngine:
            def status(self):
                return {"status": "confirmed"}

        handlers = daemon.make_handlers(ConfirmedEngine(), None)
        result = daemon.dispatch(build_request('update_source', {
            'name': 'geo', 'url': 'https://public.example/geo.srs',
            'format': 'srs', 'authorized': True, 'scheduled': True,
        }).model_dump_json(), handlers)
    finally:
        downloader_module.SourceUpdater = old_class
    assert result.error is None
    assert captured and callable(captured[0]['srs_validator'])


def test_native_validator_uses_pinned_binary():
    engine = _Engine()
    from vs_router.agent.apply import native_srs_validator
    native_srs_validator(engine, binary="/usr/local/lib/vs-router/sing-box")(
        SRS, SimpleNamespace(name="geo"))
    assert engine.calls[0][0][0] == "/usr/local/lib/vs-router/sing-box"


# ---------------------------------------------------------------------------
# Include children follow the same opt-in fallback as their parent
# ---------------------------------------------------------------------------

def test_include_children_use_the_parent_tunnel_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    direct = _DownTransport(DownloadError("download.timeout"))
    tunnel = FakeTransport([response(200, b"include:child\nparent.com\n"),
                            response(200, b"child.com\n")])

    def factory(address, interface):
        if address is None and interface is None:
            return direct
        return tunnel

    updater = SourceUpdater(store=store, transport=direct,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    record = updater.update(name="geo", url="https://public.example/data/parent",
                            format="text-domain", authorized=True, via_tunnels=True)
    assert record["status"] == "ok" and record["via"] == "tunnel:tun1"
    assert [call["url"] for call in tunnel.calls] == [
        "https://public.example/data/parent", "https://public.example/data/child"]
    document = json.loads(store.read_active("geo", "rule_set"))
    assert {"domain_suffix": ["parent.com", "child.com"]} in document["rules"]


def test_include_children_are_not_fetched_through_a_tunnel_without_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_ADDRESS', raising=False)
    monkeypatch.delenv('VS_ROUTER_SOURCE_BIND_INTERFACE', raising=False)
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    direct = _DownTransport(DownloadError("download.timeout"))
    tried = []

    def factory(address, interface):
        tried.append(interface)
        return FakeTransport([response(200, b"child.com\n")])

    updater = SourceUpdater(store=store, transport=direct,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={},
                            fallback_binds=[("10.66.66.16", "tun1")],
                            transport_factory=factory)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/data/parent",
                       format="text-domain", authorized=True)
    assert exc.value.code == "download.timeout"
    assert tried == [], "without opt-in the default transport is used directly"

def test_native_validator_rejection_preserves_last_good_bytes(tmp_path):
    store = SourceStore(base=tmp_path / "sources", filesystem=FakeFS(), clock=lambda: 100.0)
    previous = b"SRS\x01last-good"
    store.fs.write(store.active_path("geo", "srs"), previous)
    rejected = _Engine(returncode=1)
    from vs_router.agent.apply import native_srs_validator
    updater, _, _ = _binary_updater(
        tmp_path, [response(200, SRS)],
        srs_validator=native_srs_validator(rejected, binary="/usr/local/lib/vs-router/sing-box"))
    updater.store = store
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url="https://public.example/geo.srs",
                       kind="srs", format="srs", authorized=True)
    assert exc.value.code == "download.srs_engine_invalid"
    assert store.read_active("geo", "srs", binary=True) == previous
