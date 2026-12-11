"""General-apply reconciliation baseline + narrow persisted hot edits.

Offline proof only: adapters are spies, no host services are touched and no
claim about zero downtime is made (docs/router-hot-apply-audit.md).
"""
from types import SimpleNamespace

import pytest

from vs_router.agent import apply as apply_mod
from vs_router.agent.apply import (
    APPLIED_DIR, CONFIRMED_DIR, FILES, MARKER_PATH, ApplyEngine,
)
from vs_router.agent.rpc import build_request
from vs_router.hot_edit import HotEditRefused, ObjectEdit, build_bounded_edit
from vs_router.schema import ConfigurationVersion

pytestmark = pytest.mark.anyio


def anyio_backend():
    return "asyncio"


MAC = "aa:bb:cc:dd:ee:01"
SUBNET = "192.168.10.0/24"
IP1 = "192.168.10.20"
IP2 = "192.168.10.21"
SECRET = {"encrypted": True, "ciphertext": "gAAAAABtestciphertext"}
REDACTED = {"redacted": True}


class FakeFS:
    def __init__(self):
        self.files = {}

    def write(self, path, content):
        self.files[path] = content

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def remove(self, path):
        self.files.pop(path, None)

    def atomic_move(self, source, destination):
        self.write(destination, self.read(source))
        self.remove(source)


class Executor:
    def __init__(self):
        self.calls = []

    def run(self, argv, timeout):
        self.calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class SSH:
    def __init__(self):
        self.events = []

    def close(self):
        self.events.append("close")

    def activate(self, _config):
        self.events.append("activate")


def document(**updates):
    base = {
        "id": 1,
        "status": "draft",
        "profile": "router",
        "configuration": {
            "interfaces": [
                {"name": "eth1", "zone": "lan", "addresses": ["192.168.10.1/24"]},
                {"name": "eth2", "zone": "wan", "addresses": ["203.0.113.10/24"]},
            ],
            "dhcp_subnets": [{
                "id": 7, "interface": "eth1", "subnet": SUBNET,
                "pools": [{"start": "192.168.10.100", "end": "192.168.10.200"}],
                "routers": ["192.168.10.1"], "dns_servers": ["192.168.10.1"],
                "reservations": [{"hw_address": MAC, "ip_address": IP1, "hostname": "phone"}],
            }],
            "sites": [{
                "name": "main", "hostname": "router.example",
                "upstream": "http://127.0.0.1:8080",
                "certificate_mode": "passthrough", "wan_address": "203.0.113.10",
            }],
        },
    }
    base.update(updates)
    return base


@pytest.mark.parametrize(('field', 'value'), [('hostname', 'another.example'), ('wan_address', None)])
def test_publication_changes_require_review(field, value):
    config = ConfigurationVersion.model_validate(document()).configuration
    before = config.sites[0].model_dump(mode='json')
    with pytest.raises(HotEditRefused) as refused:
        build_bounded_edit(config, ObjectEdit('site', before, {**before, field: value}))
    assert refused.value.code == 'hot_edit.scope'


def secret_document():
    doc = document()["configuration"]
    site = dict(doc["sites"][0])
    site.update({"certificate_mode": "manual", "certificate": SECRET,
                 "private_key": SECRET})
    return document(configuration={**doc, "sites": [site]})


def version(i=1, **updates):
    data = document(id=i, **updates)
    return ConfigurationVersion.model_validate(data)


def reservation_edit(i, ip, hostname="phone"):
    cfg = document()["configuration"]
    subnet = dict(cfg["dhcp_subnets"][0])
    subnet["reservations"] = [{"hw_address": MAC, "ip_address": ip, "hostname": hostname}]
    return version(i, configuration={**cfg, "dhcp_subnets": [subnet]})


def site_edit(i, upstream):
    cfg = document()["configuration"]
    site = dict(cfg["sites"][0])
    site["upstream"] = upstream
    return version(i, configuration={**cfg, "sites": [site]})


def rig():
    fs, executor, ssh = FakeFS(), Executor(), SSH()
    engine = ApplyEngine(filesystem=fs, executor=executor, clock=lambda: 100.0,
                         ssh_controller=ssh)
    events = []
    engine.reload_commands = {name: (lambda path, name=name: events.append(name))
                              for name in FILES}
    validators = {name: (lambda _name, _path: SimpleNamespace(returncode=0))
                  for name in FILES}
    return engine, fs, executor, ssh, events, validators


def apply(engine, validators, ver):
    result = engine.apply_version(ver, validators=validators)
    assert result.status == "confirmed", result.error
    return result


def hot_rig():
    engine, fs, executor, ssh, events, validators = rig()
    engine.hot_reload_commands = {name: (lambda path, name=name: events.append(name))
                                  for name in FILES}
    return engine, fs, executor, ssh, events, validators


def before_reservation():
    return {"hw_address": MAC, "ip_address": IP1, "hostname": "phone"}


def after_reservation():
    return {"hw_address": MAC, "ip_address": IP2, "hostname": "phone"}


# --- Shared, authoritative bounded-edit helper ------------------------------


def test_shared_helper_reconstructs_bounded_reservation_edit():
    base = version(1).configuration
    bounded = build_bounded_edit(
        base, ObjectEdit("dhcp_reservation", before_reservation(), after_reservation(), 7))
    assert bounded.target == "kea"
    assert bounded.configuration.dhcp_subnets[0].reservations[0].ip_address == IP2
    assert bounded.configuration.sites == base.sites
    assert bounded.configuration.interfaces == base.interfaces
    assert bounded.changed_paths == ("dhcp_subnets[0].reservations[0].ip_address",)


def test_shared_helper_enforces_domain_validation_on_result():
    base = version(1).configuration
    bad = {**after_reservation(), "ip_address": "not-an-ip"}
    with pytest.raises(HotEditRefused, match="after_invalid"):
        build_bounded_edit(base, ObjectEdit("dhcp_reservation", before_reservation(), bad, 7))


def test_shared_helper_refuses_cross_object_scope():
    base = version(1).configuration
    with pytest.raises(HotEditRefused, match="identity_change"):
        build_bounded_edit(base, ObjectEdit(
            "dhcp_reservation", before_reservation(),
            {**after_reservation(), "hw_address": "aa:bb:cc:dd:ee:09"}, 7))
    with pytest.raises(HotEditRefused, match="reservation_invalid"):
        build_bounded_edit(base, ObjectEdit(
            "dhcp_reservation", before_reservation(),
            {**after_reservation(), "ssh": {"interfaces": []}}, 7))


def test_shared_helper_preserves_site_secrets_from_storage():
    base = ConfigurationVersion.model_validate(secret_document()).configuration
    before = {
        "name": "main", "hostname": "router.example",
        "upstream": "http://127.0.0.1:8080", "certificate_mode": "manual",
        "wan_address": "203.0.113.10",
        "certificate": REDACTED, "private_key": REDACTED,
    }
    after = {**before, "upstream": "http://127.0.0.1:9090"}
    bounded = build_bounded_edit(base, ObjectEdit("site", before, after))
    site = bounded.configuration.sites[0]
    assert site.certificate.model_dump(mode="json") == SECRET
    assert site.private_key.model_dump(mode="json") == SECRET
    assert site.upstream == after["upstream"]
    assert bounded.target == "caddy"


def test_shared_helper_refuses_resolved_or_changed_site_secrets():
    base = ConfigurationVersion.model_validate(secret_document()).configuration
    before = {
        "name": "main", "hostname": "router.example",
        "upstream": "http://127.0.0.1:8080", "certificate_mode": "manual",
        "wan_address": "203.0.113.10",
        "certificate": REDACTED, "private_key": REDACTED,
    }
    changed = {**SECRET, "ciphertext": "gAAAAABchangedciphertext"}
    for secret in ({"plaintext": "x"}, changed):
        after = {**before, "certificate": secret,
                 "upstream": "http://127.0.0.1:9090"}
        with pytest.raises(HotEditRefused, match="secret_unsupported"):
            build_bounded_edit(base, ObjectEdit("site", before, after))


# --- General apply: broad skips reverted, every service reconciled ----------


def test_general_apply_reloads_all_services_after_a_single_object_edit():
    engine, fs, executor, ssh, events, validators = rig()
    apply(engine, validators, version(1))
    events.clear()
    ssh.events.clear()
    apply(engine, validators, reservation_edit(2, IP2))
    # The phases added by the broad skip (SSH, networkd, unbound, kea, caddy,
    # ddns) are never skipped now. nftables/wireguard keep their original,
    # live-state-proven skip and may legitimately be absent here.
    for name in ("unbound", "kea", "caddy", "networkd", "ddns", "ssh"):
        assert name in events, (name, events)
    assert ssh.events == ["close", "activate"]
    events.clear()
    ssh.events.clear()
    apply(engine, validators, site_edit(3, "http://127.0.0.1:9090"))
    for name in ("unbound", "kea", "caddy", "networkd", "ddns", "ssh"):
        assert name in events, (name, events)
    assert ssh.events == ["close", "activate"]


def test_general_apply_rebinds_networkd_and_ssh_when_dependencies_change():
    engine, fs, executor, ssh, events, validators = rig()
    apply(engine, validators, version(1))
    events.clear()
    ssh.events.clear()
    cfg = document()["configuration"]
    interfaces = [dict(cfg["interfaces"][0],
                       addresses=["192.168.10.5/24"]), cfg["interfaces"][1]]
    changed = {**cfg, "interfaces": interfaces,
               "ssh": {"interfaces": ["eth1"], "wan_confirmed_interfaces": []}}
    apply(engine, validators, version(2, configuration=changed))
    assert "networkd" in events
    assert ssh.events == ["close", "activate"]


def test_general_apply_reloads_a_service_with_a_missing_live_artifact():
    engine, fs, executor, ssh, events, validators = rig()
    apply(engine, validators, version(1))
    fs.remove(APPLIED_DIR / "kea.json")
    events.clear()
    apply(engine, validators, version(2))
    assert "kea" in events


def test_ssh_change_still_closes_and_reopens_ssh():
    engine, fs, executor, ssh, events, validators = rig()
    apply(engine, validators, version(1))
    assert ssh.events == ["close", "activate"]
    ssh.events.clear()
    cfg = document()["configuration"]
    changed = {**cfg, "ssh": {"interfaces": ["eth1"], "wan_confirmed_interfaces": []}}
    apply(engine, validators, version(2, configuration=changed))
    assert ssh.events == ["close", "activate"]


def test_untrusted_baseline_reloads_every_service():
    engine, fs, executor, ssh, events, validators = rig()
    apply(engine, validators, version(1))
    engine.marker({"version_id": 99, "status": "rollback_failed", "phases": {}})
    events.clear()
    apply(engine, validators, reservation_edit(2, IP2))
    assert set(FILES) <= set(events)


def test_general_apply_after_reboot_reasserts_ssh_and_networkd():
    engine, fs, executor, ssh, events, validators = rig()
    apply(engine, validators, version(1))
    # /run is volatile: after a reboot only the durable /etc journal remains.
    fs.remove(MARKER_PATH)
    events.clear()
    ssh.events.clear()
    apply(engine, validators, version(2))
    assert "networkd" in events
    assert ssh.events == ["close", "activate"]


# --- Agent-side narrow path -------------------------------------------------


def test_agent_hot_edit_changes_only_the_target_file():
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, version(1))
    caddy_before = fs.read(APPLIED_DIR / "caddy.conf")
    events.clear()
    base = version(1).model_dump(mode="json")
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    result = engine.hot_edit(base, after, "kea")
    assert result["target"] == "kea" and result["status"] == "confirmed"
    assert events == ["kea"]
    assert fs.read(APPLIED_DIR / "caddy.conf") == caddy_before
    assert __import__("json").loads(fs.read(APPLIED_DIR / "snapshot.json"))["id"] == 2
    assert engine.hot_journal() is not None


def test_agent_hot_edit_rejects_pending_apply():
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, version(1))
    engine.marker({"version_id": 2, "status": "pending", "phases": {}})
    base = version(1).model_dump(mode="json")
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    with pytest.raises(apply_mod.ApplyError, match="apply_pending"):
        engine.hot_edit(base, after, "kea")
    assert engine.hot_journal() is None


def test_agent_hot_edit_rejects_drift():
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, version(1))
    events.clear()
    base = version(99).model_dump(mode="json")
    after = reservation_edit(100, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    with pytest.raises(apply_mod.ApplyError, match="drift"):
        engine.hot_edit(base, after, "kea")
    assert events == []
    assert engine.hot_journal() is None


def test_agent_hot_edit_rejects_no_change():
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, version(1))
    base = version(1).model_dump(mode="json")
    after = version(2).model_dump(mode="json")
    after["status"] = "confirmed"
    with pytest.raises(apply_mod.ApplyError, match="no_change"):
        engine.hot_edit(base, after, "kea")
    assert engine.hot_journal() is None


def test_agent_hot_edit_compensates_when_db_commit_would_fail():
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, version(1))
    original = fs.read(APPLIED_DIR / "kea.json")
    original_snapshot = fs.read(APPLIED_DIR / "snapshot.json")
    base = version(1).model_dump(mode="json")
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    engine.hot_edit(base, after, "kea")
    assert fs.read(APPLIED_DIR / "kea.json") != original
    engine.compensate_hot_edit()
    assert fs.read(APPLIED_DIR / "kea.json") == original
    assert fs.read(APPLIED_DIR / "snapshot.json") == original_snapshot
    assert engine.hot_journal() is None


def test_agent_hot_edit_reloader_failure_fails_closed():
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, version(1))
    original = fs.read(APPLIED_DIR / "kea.json")

    def always_fail(_path):
        raise RuntimeError("control channel down")

    engine.hot_reload_commands["kea"] = always_fail
    base = version(1).model_dump(mode="json")
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    with pytest.raises(apply_mod.ApplyError, match="rollback_failed"):
        engine.hot_edit(base, after, "kea")
    assert fs.read(APPLIED_DIR / "kea.json") == original
    assert engine.hot_journal() is not None


def test_kea_no_restart_reloader_probes_before_writing():
    from pathlib import Path
    from vs_router.agent.services import KeaReloader

    fs = FakeFS()
    password_path = Path("/etc/kea/kea-api-password")
    config_path = Path("/etc/kea/kea-dhcp4.conf")
    staged = Path("/run/hot-kea.json")
    fs.write(password_path, "pw")
    fs.write(staged, "{}")
    commands = []
    calls = []

    class Exec:
        def run(self, argv, timeout):
            commands.append(list(argv))
            return SimpleNamespace(returncode=0)

    def unavailable(_request, timeout):
        calls.append("probe")
        raise OSError("control socket unavailable")

    reloader = KeaReloader(executor=Exec(), filesystem=fs, http_client=unavailable,
                           config_path=config_path, password_path=password_path,
                           allow_restart=False)
    with pytest.raises(apply_mod.ApplyError, match="kea.reload_unsupported"):
        reloader(staged)
    assert config_path not in fs.files
    assert not any("restart" in c for c in commands)
    assert calls == ["probe"]


# --- API contract -----------------------------------------------------------

from sqlalchemy import func, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

import vs_router.api.hot_edit as hot_module  # noqa: E402
from vs_router.api.errors import APIError  # noqa: E402
from vs_router.db import UserRow, save_version  # noqa: E402
from test_api import api, sign_in  # noqa: E402,F401


def _store_confirmed(engine, i=1, status="confirmed", doc=None):
    data = (doc or document(id=i))["configuration"]
    with Session(engine) as db:
        save_version(db, ConfigurationVersion(
            id=i, status=status, profile="router", configuration=data))
        db.commit()


async def _open_draft(client):
    response = await client.post("/api/draft", json=document(id=99)["configuration"])
    assert response.status_code == 201, response.text
    return response.json()


async def test_hot_edit_requires_admin(api):
    client, engine, _ = api
    body = {"kind": "dhcp_reservation", "base_version_id": 1,
            "before": {"hw_address": MAC, "ip_address": IP1},
            "after": {"hw_address": MAC, "ip_address": IP2}, "subnet_id": 7}
    assert (await client.post("/api/config/hot-edit", json=body)).status_code == 401
    await sign_in(client)
    with Session(engine) as db:
        db.get(UserRow, 1).role = "operator"
        db.commit()
    assert (await client.post("/api/config/hot-edit", json=body)).status_code == 403


async def test_reservation_contract_sends_only_the_narrow_change(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine)
    calls = []
    monkeypatch.setattr(hot_module, "agent_call",
                        lambda method, params: calls.append((method, params)) or {
                            "version_id": 2, "status": "confirmed", "target": "kea"})

    before, after = before_reservation(), after_reservation()
    response = await client.post("/api/config/hot-edit", json={
        "kind": "dhcp_reservation", "base_version_id": 1,
        "before": before, "after": after, "subnet_id": 7})
    assert response.status_code == 200, response.text
    assert response.json()["target"] == "kea"
    assert len(calls) == 1
    method, params = calls[0]
    assert method == "hot_edit"
    assert set(params) == {"kind", "base_version_id", "before", "after", "subnet_id"}
    assert params["kind"] == "dhcp_reservation"
    assert params["base_version_id"] == 1 and params["subnet_id"] == 7
    assert params["before"] == before and params["after"] == after
    assert "target" not in params and "status" not in params
    assert "configuration" not in params and "id" not in params
    with engine.connect() as conn:
        rows = conn.execute(text("select id, status from configuration_versions order by id"))
        assert [tuple(r) for r in rows] == [(1, "confirmed")]


async def test_site_contract_sends_only_the_narrow_change(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine)
    calls = []
    monkeypatch.setattr(hot_module, "agent_call",
                        lambda method, params: calls.append((method, params)) or {
                            "version_id": 2, "status": "confirmed", "target": "caddy"})

    before = document()["configuration"]["sites"][0]
    after = {**before, "upstream": "http://127.0.0.1:9090"}
    response = await client.post("/api/config/hot-edit", json={
        "kind": "site", "base_version_id": 1, "before": before, "after": after})
    assert response.status_code == 200, response.text
    params = calls[0][1]
    assert set(params) == {"kind", "base_version_id", "before", "after", "subnet_id"}
    assert params["subnet_id"] is None
    assert params["before"] == before and params["after"] == after
    assert "target" not in params and "status" not in params


async def test_site_hot_edit_with_redacted_secrets_reaches_agent(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine, doc=secret_document())
    calls = []
    monkeypatch.setattr(hot_module, "agent_call",
                        lambda method, params: calls.append((method, params)) or {
                            "version_id": 2, "status": "confirmed", "target": "caddy"})
    before = {
        "name": "main", "hostname": "router.example",
        "upstream": "http://127.0.0.1:8080", "certificate_mode": "manual",
        "wan_address": "203.0.113.10",
        "certificate": REDACTED, "private_key": REDACTED,
    }
    after = {**before, "upstream": "http://127.0.0.1:9090"}
    response = await client.post("/api/config/hot-edit", json={
        "kind": "site", "base_version_id": 1, "before": before, "after": after})
    assert response.status_code == 200, response.text
    assert calls[0][1]["after"]["certificate"] == REDACTED
    assert SECRET["ciphertext"] not in str(calls)


async def test_site_hot_edit_refuses_resolved_secret(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine, doc=secret_document())
    monkeypatch.setattr(hot_module, "agent_call",
                        lambda *a, **k: pytest.fail("agent must not be called"))
    before = {
        "name": "main", "hostname": "router.example",
        "upstream": "http://127.0.0.1:8080", "certificate_mode": "manual",
        "wan_address": "203.0.113.10",
        "certificate": REDACTED, "private_key": REDACTED,
    }
    after = {**before, "certificate": {"plaintext": "x"},
             "upstream": "http://127.0.0.1:9090"}
    response = await client.post("/api/config/hot-edit", json={
        "kind": "site", "base_version_id": 1, "before": before, "after": after})
    assert response.status_code == 422
    assert response.json()["code"] == "hot_edit.secret_unsupported"


async def test_hot_edit_rejects_draft_and_drift(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine)
    monkeypatch.setattr(hot_module, "agent_call",
                        lambda *a, **k: pytest.fail("agent must not be called"))
    await _open_draft(client)
    body = {"kind": "dhcp_reservation", "base_version_id": 1,
            "before": before_reservation(), "after": after_reservation(), "subnet_id": 7}
    response = await client.post("/api/config/hot-edit", json=body)
    assert response.status_code == 409
    assert response.json()["code"] == "hot_edit.draft_exists"
    assert (await client.delete("/api/draft")).status_code == 204
    _store_confirmed(engine, 2)
    response = await client.post("/api/config/hot-edit", json=body)
    assert response.status_code == 409
    assert response.json()["code"] == "hot_edit.drift"


async def test_hot_edit_rejects_unsafe_edits(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine)
    monkeypatch.setattr(hot_module, "agent_call",
                        lambda *a, **k: pytest.fail("agent must not be called"))

    async def post(before, after, **extra):
        return await client.post("/api/config/hot-edit", json={
            "kind": "dhcp_reservation", "base_version_id": 1,
            "before": before, "after": after, "subnet_id": 7, **extra})

    valid, changed = before_reservation(), after_reservation()
    cases = [
        ((valid, changed, {"subnet_id": 8}), "hot_edit.subnet_not_found"),
        ((valid, changed, {"subnet_id": None}), "hot_edit.subnet_required"),
        ((valid, valid, {}), "hot_edit.no_change"),
        ((valid, {**changed, "hw_address": "aa:bb:cc:dd:ee:09"}, {}),
         "hot_edit.identity_change"),
        (({**valid, "ip_address": IP2}, changed, {}), "hot_edit.before_mismatch"),
    ]
    for (before, after, extra), code in cases:
        response = await post(before, after, **extra)
        assert response.status_code in (404, 409, 422), response.text
        assert response.json()["code"] == code


async def test_hot_edit_surfaces_agent_failure_without_writing(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    _store_confirmed(engine)

    def fail(method, params):
        raise APIError(409, "kea.reload_unsupported")

    monkeypatch.setattr(hot_module, "agent_call", fail)
    response = await client.post("/api/config/hot-edit", json={
        "kind": "dhcp_reservation", "base_version_id": 1,
        "before": before_reservation(), "after": after_reservation(), "subnet_id": 7})
    assert response.status_code == 409
    assert response.json()["code"] == "kea.reload_unsupported"
    with engine.connect() as conn:
        assert conn.execute(text("select count(*) from configuration_versions")).scalar_one() == 1


# --- Daemon RPC + persistence -----------------------------------------------


def _daemon_db():
    from sqlalchemy import create_engine
    from vs_router.db import Base
    database = create_engine("sqlite://")
    Base.metadata.create_all(database)
    return database


def _confirmed_row(database, configuration=None):
    from vs_router.db import ConfigurationRow
    with Session(database) as db:
        save_version(db, ConfigurationVersion(
            id=1, status="confirmed", profile="router",
            configuration=(configuration or document()["configuration"])))
        db.commit()
    with Session(database) as db:
        return db.get(ConfigurationRow, 1).snapshot().model_dump(mode="json")


def test_daemon_hot_edit_persists_and_rejects_replay():
    from sqlalchemy import select
    from vs_router.agent import daemon
    from vs_router.db import ConfigurationRow

    database = _daemon_db()
    base = _confirmed_row(database)
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, ConfigurationVersion.model_validate(base))
    events.clear()

    handlers = daemon.make_handlers(engine, database)
    result = handlers["hot_edit"]("dhcp_reservation", 1,
                                  before_reservation(), after_reservation(), 7)
    assert result["status"] == "confirmed" and result["target"] == "kea"
    assert events == ["kea"]
    assert engine.hot_journal() is None
    with Session(database) as db:
        row = db.get(ConfigurationRow, 2)
        assert row is not None and row.status == "confirmed"
        assert row.configuration.dhcp_subnets[0].reservations[0].ip_address == IP2
        assert db.scalar(select(ConfigurationRow.id).where(
            ConfigurationRow.status == "draft")) is None
    with pytest.raises(apply_mod.ApplyError, match="drift"):
        handlers["hot_edit"]("dhcp_reservation", 1,
                             before_reservation(), after_reservation(), 7)
    database.dispose()


def test_daemon_db_commit_failure_compensates_host(monkeypatch):
    from sqlalchemy import select
    from vs_router.agent import daemon
    from vs_router.db import ConfigurationRow
    import vs_router.db as db_mod

    database = _daemon_db()
    base = _confirmed_row(database)
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, ConfigurationVersion.model_validate(base))
    original = fs.read(APPLIED_DIR / "kea.json")
    events.clear()
    handlers = daemon.make_handlers(engine, database)

    def failing_save(_session, _version):
        raise RuntimeError("db commit failed")

    monkeypatch.setattr(db_mod, "save_version", failing_save)
    with pytest.raises(RuntimeError, match="db commit failed"):
        handlers["hot_edit"]("dhcp_reservation", 1,
                             before_reservation(), after_reservation(), 7)
    assert fs.read(APPLIED_DIR / "kea.json") == original
    assert engine.hot_journal() is None
    with Session(database) as db:
        assert db.scalar(select(func.count()).select_from(ConfigurationRow)) == 1
    assert events.count("kea") >= 2
    database.dispose()


def test_daemon_recovers_interrupted_hot_edit_on_startup():
    from vs_router.agent import daemon

    database = _daemon_db()
    base = _confirmed_row(database)
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, ConfigurationVersion.model_validate(base))
    original = fs.read(APPLIED_DIR / "kea.json")
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    engine.hot_edit(base, after, "kea")
    assert engine.hot_journal() is not None
    assert fs.read(APPLIED_DIR / "kea.json") != original
    daemon.make_handlers(engine, database)
    assert fs.read(APPLIED_DIR / "kea.json") == original
    assert engine.hot_journal() is None
    database.dispose()


def test_daemon_startup_fails_closed_on_unresolved_journal():
    from vs_router.agent import daemon

    database = _daemon_db()
    base = _confirmed_row(database)
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, ConfigurationVersion.model_validate(base))
    engine.hot_reload_commands["kea"] = lambda _path: (_ for _ in ()).throw(
        RuntimeError("control channel down"))
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    with pytest.raises(apply_mod.ApplyError, match="rollback_failed"):
        engine.hot_edit(base, after, "kea")
    assert engine.hot_journal() is not None
    # A restart must not silently start serving a host whose hot edit never
    # reached the DB and whose live service could not be restored.
    with pytest.raises(apply_mod.ApplyError, match="rollback_failed"):
        daemon.make_handlers(engine, database)
    database.dispose()


def test_daemon_recovery_keeps_host_when_db_commit_won():
    from vs_router.agent import daemon

    database = _daemon_db()
    base = _confirmed_row(database)
    engine, fs, executor, ssh, events, validators = hot_rig()
    apply(engine, validators, ConfigurationVersion.model_validate(base))
    original = fs.read(APPLIED_DIR / "kea.json")
    after = reservation_edit(2, IP2).model_dump(mode="json")
    after["status"] = "confirmed"
    engine.hot_edit(base, after, "kea")
    committed = fs.read(APPLIED_DIR / "kea.json")
    with Session(database) as db:
        save_version(db, ConfigurationVersion.model_validate(after))
        db.commit()
    daemon.make_handlers(engine, database)
    assert fs.read(APPLIED_DIR / "kea.json") == committed != original
    assert engine.hot_journal() is None
    database.dispose()


def test_hot_edit_rpc_method_is_typed_and_whitelisted():
    from vs_router.agent import daemon
    from vs_router.agent.rpc import HotEditParams
    from pydantic import ValidationError

    called = []
    params = {"kind": "site", "base_version_id": 1,
              "before": {"name": "main"}, "after": {"name": "main", "upstream": "x"},
              "subnet_id": None}
    request = build_request("hot_edit", params)
    response = daemon.dispatch(
        request.model_dump_json(),
        {"hot_edit": lambda **kwargs: called.append(kwargs) or {"ok": True}})
    assert response.error is None
    assert called[0]["kind"] == "site" and called[0]["base_version_id"] == 1
    assert set(HotEditParams.model_fields) == {
        "kind", "base_version_id", "before", "after", "subnet_id"}
    with pytest.raises(ValidationError):
        build_request("hot_edit", {**params, "target": "systemctl"})
    with pytest.raises(ValidationError):
        build_request("hot_edit", {**params, "after": {"id": 2, "status": "confirmed"},
                                   "target": "caddy"})
