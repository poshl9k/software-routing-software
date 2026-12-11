"""The single ``local`` rule-set format: schema, inline rendering and no I/O.

Local rows live in the version snapshot. The generator renders them as an
inline sing-box rule-set, so a version switch (including rollback) is a pure
function of that version. No network, no host files, no downloader state.
"""
import pytest
from pydantic import ValidationError

from test_agent_apply import FakeFS
from test_api import api, sign_in
from test_routing_rules import document, rule
from vs_router.agent.apply import ApplyEngine
from vs_router.agent.catalog_prefetch import (
    CatalogSrsSource, PrefetchConfig, select_missing,
)
from vs_router.agent.downloader import DownloadError, SourceUpdater
from vs_router.agent.presets import sources_view
from vs_router.agent.rpc import build_request
from vs_router.agent import daemon
from vs_router.agent.source_schedule import SourceSchedule
from vs_router.agent.source_update_job import run as run_source_job
from vs_router.api.configuration import parse_configuration
from vs_router.generators.singbox import generate_singbox
from vs_router.local_rules import LocalRuleError, render_local_rules, validate_local_entry
from vs_router.schema import ConfigurationVersion, LocalRuleEntry, RuleSetSource

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


ROWS = [
    {"type": "domain", "value": "example.org"},
    {"type": "domain_suffix", "value": "*.tracker.example.net"},
    {"type": "regex", "value": r"^ads\d+\.example\.org$"},
    {"type": "cidr", "value": "10.0.0.0/8"},
    {"type": "cidr", "value": "10.0.0.0/9"},
    {"type": "ip", "value": "2001:db8::1"},
]

RENDERED = [
    {"domain": ["example.org"]},
    {"domain_suffix": ["tracker.example.net"]},
    {"domain_regex": [r"^ads\d+\.example\.org$"]},
    {"ip_cidr": ["10.0.0.0/8"]},            # adjacent networks collapsed
    {"ip_cidr": ["2001:db8::1/128"]},       # IPv6 literal
]


def local(name="my-list", rows=None):
    return RuleSetSource(name=name, format="local", url="",
                         entries=list(ROWS if rows is None else rows))


def rendered_rows(rows=None):
    return render_local_rules([LocalRuleEntry.model_validate(row)
                               for row in (ROWS if rows is None else rows)])


def configuration_with_local(rows=None, name="my-list"):
    data = document()
    data["rule_sets"] = [local(name, rows).model_dump(mode="json")]
    data["routing_rules"] = [rule("blocked", ip_cidr=[], rule_sets=[name])]
    return parse_configuration(data)


# ---------------------------------------------------------------------------
# Contract: one format, five entry types, strict validation
# ---------------------------------------------------------------------------

def test_local_source_roundtrip_accepts_all_types_and_canonicalizes():
    source = local()
    assert source.url == ""
    dumped = source.model_dump(mode="json")
    assert dumped["format"] == "local"
    assert [row["type"] for row in dumped["entries"]] == [
        "domain", "domain_suffix", "regex", "cidr", "cidr", "ip"]
    assert dumped["entries"][1]["value"] == "tracker.example.net"
    # An `ip` row is stored bare; the /128 mask is added when rendering.
    assert dumped["entries"][5]["value"] == "2001:db8::1"
    assert dumped["entries"][3]["value"] == "10.0.0.0/8"
    assert local(rows=[{"type": "domain_suffix", "value": "example.org"}]).entries[0].value \
        == "example.org"


def test_invalid_entry_names_its_index():
    bad = [
        {"type": "domain", "value": "good.example.org"},
        {"type": "ip", "value": "192.0.2.1"},
        {"type": "cidr", "value": "2001:db8::/129"},
    ]
    with pytest.raises(ValidationError) as exc:
        local(rows=bad)
    assert "entries[2]" in str(exc.value)


@pytest.mark.parametrize("kind,value,code", [
    ("domain", "not_a_domain", "ruleset.local_domain_invalid"),
    ("domain", "1.2.3.4", "ruleset.local_domain_invalid"),
    ("ip", "999.1.1.1", "ruleset.local_ip_invalid"),
    ("cidr", "nope", "ruleset.local_cidr_invalid"),
    ("regex", "(?=ads)example", "ruleset.local_regex_not_re2"),
    ("regex", r"(a)\1", "ruleset.local_regex_not_re2"),
    ("regex", "[", "ruleset.local_regex_invalid"),
    ("domain", " ", "ruleset.local_entry_empty"),
])
def test_local_entry_codes(kind, value, code):
    with pytest.raises(ValidationError, match=code):
        LocalRuleEntry.model_validate({"type": kind, "value": value})


def test_local_rejects_nonempty_url_and_empty_entries():
    with pytest.raises(ValidationError, match="ruleset.local_url_must_be_empty"):
        RuleSetSource(name="x", format="local", url="https://x/list", entries=ROWS)
    with pytest.raises(ValidationError, match="ruleset.local_empty"):
        RuleSetSource(name="x", format="local", entries=[])


def test_remote_sources_are_unchanged():
    remote = RuleSetSource(name="x", format="srs", url="https://x/list.srs")
    assert remote.entries == ()
    assert "entries" not in remote.model_dump(mode="json")
    assert remote.model_dump(mode="json")["url"] == "https://x/list.srs"
    with pytest.raises(ValidationError, match="ruleset.url_required"):
        RuleSetSource(name="x", format="srs")
    with pytest.raises(ValidationError, match="ruleset.local_entries_only"):
        RuleSetSource(name="x", format="srs", url="https://x/list.srs", entries=ROWS)
    with pytest.raises(ValidationError, match="ruleset.https_required"):
        RuleSetSource(name="x", format="srs", url="http://x/list.srs")


# ---------------------------------------------------------------------------
# Renderer: RE2, IPv6, CIDR collapse, deterministic OR grouping
# ---------------------------------------------------------------------------

def test_render_separates_alternatives_with_collapse_and_ipv6():
    rules = rendered_rows()
    assert all(len(rule) == 1 for rule in rules)  # OR, never AND
    assert rules == RENDERED


def test_render_is_order_independent_and_dedupes():
    assert rendered_rows(list(reversed(ROWS))) == RENDERED
    assert rendered_rows(ROWS + ROWS) == RENDERED


def test_renderer_rejects_non_re2_regex():
    with pytest.raises(LocalRuleError) as exc:
        validate_local_entry("regex", "(?=ads)example")
    assert exc.value.code == "ruleset.local_regex_not_re2"


# ---------------------------------------------------------------------------
# Generator: inline rule-set from the snapshot
# ---------------------------------------------------------------------------

def test_generator_emits_inline_rule_set():
    version = ConfigurationVersion(configuration=configuration_with_local())
    config = generate_singbox(version)
    entry = next(e for e in config["route"]["rule_set"] if e["tag"] == "my-list")
    assert entry == {"type": "inline", "tag": "my-list", "rules": RENDERED}
    assert not {"path", "url", "format"} & set(entry)
    assert {"rule_set": ["my-list"], "action": "route", "outbound": "direct"} \
        in config["route"]["rules"]


def test_generator_expands_inline_source_through_group_and_dns_rule():
    data = document()
    data["rule_sets"] = [local().model_dump(mode="json")]
    data["rule_groups"] = [{"name": "local-group", "sources": ["my-list"]}]
    data["routing_rules"] = [rule("blocked", ip_cidr=[], rule_groups=["local-group"])]
    data["tproxy"] = {
        "dns": {"servers": [{"tag": "resolver", "type": "udp", "server": "1.1.1.1"}],
                "rules": [{"name": "local-dns", "rule_sets": ["my-list"],
                           "server": "resolver"}]},
    }
    config = generate_singbox(ConfigurationVersion(configuration=parse_configuration(data)))
    assert {"rule_set": ["my-list"], "action": "route", "outbound": "direct"} \
        in config["route"]["rules"]
    assert any(e.get("tag") == "my-list" and e.get("type") == "inline"
               for e in config["route"]["rule_set"])
    assert config["dns"]["rules"]


def test_version_switch_and_rollback_regenerate_inline_rows():
    def generated(rows):
        configuration = configuration_with_local(rows)
        config = generate_singbox(ConfigurationVersion(configuration=configuration))
        return next(e for e in config["route"]["rule_set"] if e["tag"] == "my-list")

    first = [{"type": "domain", "value": "first.example"}]
    second = [{"type": "domain", "value": "second.example"}]
    assert generated(first) == {"type": "inline", "tag": "my-list",
                                "rules": [{"domain": ["first.example"]}]}
    assert generated(second) == {"type": "inline", "tag": "my-list",
                                 "rules": [{"domain": ["second.example"]}]}
    assert generated(first) == generated(first)


# ---------------------------------------------------------------------------
# Apply: skip local entirely, never fetch or write a file
# ---------------------------------------------------------------------------

def test_apply_skips_local_without_fetch_or_file(monkeypatch):
    import vs_router.agent.downloader as downloader

    def forbidden(*args, **kwargs):
        raise AssertionError("a local source must never instantiate a downloader")

    monkeypatch.setattr(downloader, "SourceUpdater", forbidden)
    fs = FakeFS()
    version = ConfigurationVersion(configuration=configuration_with_local())
    ApplyEngine(filesystem=fs)._materialize_rule_sets(version)
    assert fs.files == {}  # inline rows need no on-disk rule-set


# ---------------------------------------------------------------------------
# No download path: timer, prefetch, RPC guards
# ---------------------------------------------------------------------------

class FakeClient:
    def __init__(self):
        self.calls = []

    def call(self, method, params=None):
        self.calls.append((method, params))
        return [] if method == "source_status" else {"status": "confirmed"}


def test_schedule_and_prefetch_never_touch_a_local_tag():
    client = FakeClient()
    config = PrefetchConfig(enabled=True, batch=4)
    catalog = [CatalogSrsSource(name="my-list", url="https://x/my-list.srs")]
    count = run_source_job(client, SourceSchedule(mode="interval", interval_hours=1),
                           [local()], now=10_000.0, prefetch=config, catalog=catalog)
    assert count == 0
    assert all(method != "update_source" for method, _ in client.calls)
    assert select_missing(catalog=catalog, history=[], config=config,
                          declared=[local()], now=10_000.0) == ()


def test_manual_update_of_local_format_is_a_typed_error():
    handlers = daemon.make_handlers(None, None)
    result = daemon.dispatch(build_request("update_source", {
        "name": "my-list", "url": "", "format": "local", "authorized": True,
    }).model_dump_json(), handlers)
    assert result.error is not None
    assert result.error.message == "ruleset.local_not_downloadable"

    updater = SourceUpdater(builtin_sources={})
    with pytest.raises(DownloadError) as exc:
        updater.build_spec(name="my-list", url="https://x/list.json",
                           format="local", authorized=True)
    assert exc.value.code == "ruleset.local_not_downloadable"


# ---------------------------------------------------------------------------
# Panel status view and API
# ---------------------------------------------------------------------------

def test_sources_view_reports_local_without_staleness():
    now = 10_000.0
    declared = [local().model_dump(mode="json")]
    history = [{"name": "my-list", "status": "failed", "at": now - 10,
                "url": "https://old/list", "format": "srs"}]
    row = sources_view(declared, history, now=now)[0]
    assert row["status"] == "local" and row["stale"] is False
    assert row["updatable"] is False and row["kind"] == "local"
    assert row["url"] == "" and row["sha256"] is None
    assert row["entries"] == declared[0]["entries"]


async def test_api_status_and_manual_refresh(api, monkeypatch):
    client, _, _ = api
    from vs_router.api import rulesets as rulesets_module

    await sign_in(client)
    remote = {"name": "remote", "format": "srs", "url": "https://example.org/ru.srs"}
    assert (await client.post("/api/draft", json={"rule_sets": [
        local().model_dump(mode="json"), remote]})).status_code == 201
    calls = []
    now = 10_000.0

    def fake_call(method, body):
        calls.append((method, body))
        if method == "source_status":
            return [{"name": "remote", "status": "ok", "at": now - 40 * 24 * 3600,
                     "url": remote["url"], "format": "srs", "sha256": "old"}]
        return {"status": "ok"}

    monkeypatch.setattr(rulesets_module, "agent_call", fake_call)
    response = await client.get("/api/rulesets")
    assert response.status_code == 200
    rows = {row["name"]: row for row in response.json()}
    assert rows["my-list"]["status"] == "local" and not rows["my-list"]["stale"]
    assert rows["remote"]["stale"] is True

    refreshed = await client.post("/api/rulesets/update", json={
        "name": "remote", "url": remote["url"], "authorized": True})
    assert refreshed.status_code == 200
    assert any(method == "update_source" for method, _ in calls)

    before = len(calls)
    rejected = await client.post("/api/rulesets/update", json={
        "name": "my-list", "url": remote["url"], "authorized": True})
    assert rejected.status_code == 400
    assert rejected.json()["code"] == "ruleset.local_not_downloadable"
    assert len(calls) == before
