"""Focused tests for durable per-source cache identity on the apply path.

Covers audit-rules-2026-12-10 items 2, 3 and 5: a verified identity that is
independent of the capped history, cheap verification of the active bytes
before a fetch is skipped, and recovery from a 304 when the local copy is gone.
Every transport and filesystem is injected; no network or host change.
"""
import hashlib
import json

import pytest

from test_agent_apply import FakeFS
from test_downloader import (PUBLIC, FakeTransport, fixed_resolver, make_updater,
                             response)
from vs_router.agent.apply import ApplyEngine
from vs_router.agent.downloader import (BuiltinSource, DownloadError, SourceStore,
                                        SourceUpdater)
from vs_router.schema import ConfigurationVersion

URL = "https://public.example/geo.srs"
URL2 = "https://public.example/geo-v2.srs"
SRS = b"SRS\x01" + bytes(range(32)) + b"\xff\x00trailing"
OTHER = b"SRS\x01" + bytes(range(32)) + b"\x00\xffother"


def _store(tmp_path):
    return SourceStore(base=tmp_path / "sources", filesystem=FakeFS(),
                       clock=lambda: 100.0)


def _seeded(tmp_path, *, url=URL, payload=SRS):
    store = _store(tmp_path)
    transport = FakeTransport([response(200, payload)])
    updater = SourceUpdater(store=store, transport=transport,
                            resolver=fixed_resolver({"public.example": [PUBLIC]}),
                            builtin_sources={})
    updater.update(name="geo", url=url, kind="srs", format="srs", authorized=True)
    return store, transport


def _version(url=URL, format="srs"):
    return ConfigurationVersion.model_validate({"configuration": {
        "rule_sets": [{"name": "geo", "format": format, "url": url}],
        "routing_rules": [{"name": "all", "rule_sets": ["geo"]}],
    }})


def _bind(store, transport, monkeypatch):
    """Make apply construct a *real* updater bound to our in-memory store."""
    class BoundUpdater(SourceUpdater):
        def __init__(self, **kwargs):
            kwargs.pop("builtin_sources", None)
            super().__init__(store=store, transport=transport,
                             resolver=fixed_resolver({"public.example": [PUBLIC]}),
                             builtin_sources={}, **kwargs)

    monkeypatch.setattr("vs_router.agent.downloader.SourceUpdater", BoundUpdater)


# ---------------------------------------------------------------------------
# Identity is durable, byte-verified and bound to the configured URL
# ---------------------------------------------------------------------------

def test_identity_saved_on_success_and_digest_matches_active_bytes(tmp_path):
    store, _ = _seeded(tmp_path)
    entry = store.identity("geo")
    assert entry == {"version": 1, "url": URL, "format": "srs",
                     "sha256": hashlib.sha256(SRS).hexdigest(),
                     "kind": "srs", "size": len(SRS)}
    assert store.active_digest("geo", "srs") == entry["sha256"]
    assert store.identity_matches("geo", url=URL, format="srs", kind="srs")


def test_materialized_text_identity_matches_active_bytes(tmp_path):
    url = "https://public.example/ips.txt"
    updater = make_updater(tmp_path, responses=[response(200, b"10.0.0.0/8\n")],
                           mapping={"public.example": [PUBLIC]})[0]
    updater.update(name="ips", url=url, format="text-cidr", authorized=True)
    store = updater.store
    assert store.identity("ips")["format"] == "text-cidr"
    assert store.identity_matches("ips", url=url, format="text-cidr",
                                  kind="rule_set")


def test_identity_rejects_changed_url_format_or_active_bytes(tmp_path):
    store, _ = _seeded(tmp_path)
    assert not store.identity_matches("geo", url=URL2, format="srs", kind="srs")
    assert not store.identity_matches("geo", url=URL, format="json", kind="srs")
    store.fs.write(store.active_path("geo", "srs"), OTHER)
    assert not store.identity_matches("geo", url=URL, format="srs", kind="srs")


def test_redirect_still_records_the_configured_url(tmp_path):
    store = _store(tmp_path)
    builtin = {"geo": BuiltinSource(url=URL,
                                    hosts=frozenset({"public.example", "cdn.example"}))}
    transport = FakeTransport([
        response(302, headers={"Location": "https://cdn.example/geo.srs"}),
        response(200, SRS)])
    updater = SourceUpdater(store=store, transport=transport,
                            resolver=fixed_resolver(
                                {"public.example": [PUBLIC], "cdn.example": [PUBLIC]}),
                            builtin_sources=builtin)
    updater.update(name="geo", url=URL, format="srs")
    assert transport.calls[-1]["url"] == "https://cdn.example/geo.srs"
    assert store.identity("geo")["url"] == URL  # original, not the redirect hop
    assert store.identity_matches("geo", url=URL, format="srs", kind="srs")


# ---------------------------------------------------------------------------
# Migration only from trustworthy successful history (item 2 + item 5)
# ---------------------------------------------------------------------------

def test_migration_requires_ok_sha_matching_url_format_and_bytes(tmp_path):
    store = _store(tmp_path)
    digest = hashlib.sha256(SRS).hexdigest()
    store.fs.write(store.active_path("geo", "srs"), SRS)
    untrusted = [
        {"name": "geo", "status": "failed", "url": URL, "format": "srs", "sha256": digest},
        {"name": "geo", "status": "ok", "url": URL, "format": "srs", "sha256": None},
        {"name": "geo", "status": "ok", "url": URL2, "format": "srs", "sha256": digest},
        {"name": "geo", "status": "ok", "url": URL, "format": "json", "sha256": digest},
        {"name": "other", "status": "ok", "url": URL, "format": "srs", "sha256": digest},
    ]
    store.fs.write(store.history_path(), json.dumps(untrusted))
    assert not store.ensure_active_identity("geo", url=URL, format="srs", kind="srs")
    assert store.identity("geo") is None

    good = {"name": "geo", "status": "ok", "url": URL, "format": "srs",
            "sha256": digest, "size": len(SRS)}
    store.fs.write(store.history_path(), json.dumps(untrusted + [good]))
    assert store.ensure_active_identity("geo", url=URL, format="srs", kind="srs")
    assert store.identity("geo")["url"] == URL
    assert store.identity("geo")["sha256"] == digest

    # A replaced active file invalidates both the identity and the migration.
    store.fs.write(store.active_path("geo", "srs"), OTHER)
    assert not store.identity_matches("geo", url=URL, format="srs", kind="srs")
    assert not store.ensure_active_identity("geo", url=URL, format="srs", kind="srs")


# ---------------------------------------------------------------------------
# Apply: no network on a verified hit, no silent stale fallback on a miss
# ---------------------------------------------------------------------------

def test_apply_skips_network_after_history_eviction(tmp_path, monkeypatch):
    monkeypatch.delenv("VS_ROUTER_SOURCE_BIND_ADDRESS", raising=False)
    monkeypatch.delenv("VS_ROUTER_SOURCE_BIND_INTERFACE", raising=False)
    store, _ = _seeded(tmp_path)
    store.fs.write(store.history_path(), "[]")  # shortened history
    idle = FakeTransport([])  # any fetch attempt raises IndexError
    _bind(store, idle, monkeypatch)

    ApplyEngine(filesystem=FakeFS())._materialize_rule_sets(_version())
    assert idle.calls == []


@pytest.mark.parametrize("url,format", [(URL2, "srs"), (URL, "json")])
def test_apply_fails_loudly_when_a_changed_source_cannot_refresh(
        tmp_path, monkeypatch, url, format):
    monkeypatch.delenv("VS_ROUTER_SOURCE_BIND_ADDRESS", raising=False)
    monkeypatch.delenv("VS_ROUTER_SOURCE_BIND_INTERFACE", raising=False)
    store, _ = _seeded(tmp_path)
    store.fs.write(store.history_path(), "[]")
    down = FakeTransport([TimeoutError()])
    _bind(store, down, monkeypatch)

    with pytest.raises(ValueError) as exc:
        ApplyEngine(filesystem=FakeFS())._materialize_rule_sets(
            _version(url=url, format=format))
    message = str(exc.value)
    assert "geo" in message and "download.timeout" in message
    assert store.read_active("geo", "srs", binary=True) == SRS  # old bytes kept
    assert len(down.calls) == 1


def test_apply_keeps_verified_copy_when_refresh_fails(tmp_path, monkeypatch):
    """A temporary outage must not block apply while a verified copy is live."""
    monkeypatch.delenv("VS_ROUTER_SOURCE_BIND_ADDRESS", raising=False)
    monkeypatch.delenv("VS_ROUTER_SOURCE_BIND_INTERFACE", raising=False)
    store, _ = _seeded(tmp_path)
    store.fs.write(store.history_path(), "[]")
    down = FakeTransport([TimeoutError()])
    _bind(store, down, monkeypatch)

    # A different declared URL cannot be trusted; simulate a concurrent
    # prefetch landing the new declaration between the two identity checks.
    store.save_identity("geo", url=URL2, format="srs",
                        sha256=hashlib.sha256(SRS).hexdigest(), kind="srs", size=len(SRS))
    ApplyEngine(filesystem=FakeFS())._materialize_rule_sets(_version(url=URL2))
    assert store.read_active("geo", "srs", binary=True) == SRS


# ---------------------------------------------------------------------------
# 304 repair (item 3)
# ---------------------------------------------------------------------------

def test_missing_active_drops_conditional_headers(tmp_path):
    updater, store, transport = make_updater(tmp_path, responses=[
        response(200, SRS, headers={"ETag": '"v1"'}), response(200, SRS)],
        mapping={"public.example": [PUBLIC]})
    updater.update(name="geo", url=URL, kind="srs", format="srs", authorized=True)
    store.fs.remove(store.active_path("geo", "srs"))

    record = updater.update(name="geo", url=URL, kind="srs", format="srs",
                            authorized=True)
    assert record["status"] == "ok"
    assert transport.calls[1]["etag"] is None
    assert store.read_active("geo", "srs", binary=True) == SRS


def test_304_with_vanished_copy_retries_once_unconditionally(tmp_path, monkeypatch):
    updater, store, transport = make_updater(tmp_path, responses=[
        response(200, SRS, headers={"ETag": '"v1"'}),
        response(304, headers={"ETag": '"v1"'}),
        response(200, SRS)], mapping={"public.example": [PUBLIC]})
    updater.update(name="geo", url=URL, kind="srs", format="srs", authorized=True)

    real_digest = store.active_digest
    calls = []

    def digest(*args, **kwargs):
        calls.append(1)
        return real_digest(*args, **kwargs) if len(calls) == 1 else None

    monkeypatch.setattr(store, "active_digest", digest)
    record = updater.update(name="geo", url=URL, kind="srs", format="srs",
                            authorized=True)
    assert record["status"] == "ok"
    assert len(transport.calls) == 3
    assert transport.calls[1]["etag"] == '"v1"'
    assert transport.calls[2]["etag"] is None
    assert store.read_active("geo", "srs", binary=True) == SRS


def test_304_that_cannot_repair_is_a_typed_failure(tmp_path, monkeypatch):
    updater, store, transport = make_updater(tmp_path, responses=[
        response(200, SRS, headers={"ETag": '"v1"'}),
        response(304, headers={"ETag": '"v1"'}),
        response(304, headers={"ETag": '"v1"'})], mapping={"public.example": [PUBLIC]})
    updater.update(name="geo", url=URL, kind="srs", format="srs", authorized=True)
    # The copy is gone; the first digest read sees a stale pre-check result,
    # then the post-304 check sees the truth.
    store.fs.remove(store.active_path("geo", "srs"))
    calls = []

    def digest(*args, **kwargs):
        calls.append(1)
        return hashlib.sha256(SRS).hexdigest() if len(calls) == 1 else None

    monkeypatch.setattr(store, "active_digest", digest)
    with pytest.raises(DownloadError) as exc:
        updater.update(name="geo", url=URL, kind="srs", format="srs", authorized=True)
    assert exc.value.code == "download.active_missing"
    assert store.read_active("geo", "srs", binary=True) is None
    assert updater.status()[-1]["status"] == "failed"
