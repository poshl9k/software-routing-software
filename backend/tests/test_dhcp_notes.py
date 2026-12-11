"""DHCP client notes are metadata: dedicated store, no version write, no agent RPC.

The audit (docs/router-hot-apply-audit.md) names this the first hot-path
candidate: a note changes no service file, so saving it must not go through the
version/apply cycle. These tests pin the separation, the optimistic-conflict
rule and the backup carry-over.
"""
import json

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

import vs_router.api.versions as versions
from vs_router.db import DHCPNoteRow, UserRow
from vs_router.schema import ConfigurationVersion

pytestmark = pytest.mark.anyio


def anyio_backend():
    return "asyncio"


# Disposable DB per test, created and migrated by the shared project fixture.
from test_api import api  # noqa: E402,F401  (fixture import)
from test_api import sign_in  # noqa: E402

MAC1 = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"


def _cfg_path():
    from pathlib import Path
    return str(Path(__file__).parents[1] / "alembic.ini")


def _versions_snapshot(engine):
    with engine.connect() as conn:
        return [
            dict(row._mapping)
            for row in conn.execute(text(
                "select id, status, profile, configuration from configuration_versions order by id"))
        ]


async def _draft(client):
    configuration = {
        "interfaces": [{"name": "eth1", "zone": "lan", "addresses": ["192.168.10.1/24"]}],
        "dhcp_subnets": [{
            "id": 1, "interface": "eth1", "subnet": "192.168.10.0/24",
            "pools": [{"start": "192.168.10.100", "end": "192.168.10.200"}],
            "routers": ["192.168.10.1"], "dns_servers": ["192.168.10.1"],
            "reservations": [],
        }],
    }
    response = await client.post("/api/draft", json=configuration)
    assert response.status_code == 201, response.text
    return response.json()


async def test_note_endpoints_require_admin(api):
    client, engine, _ = api
    assert (await client.get("/api/dhcp/notes")).status_code == 401
    assert (await client.put(f"/api/dhcp/notes/{MAC1}",
                             json={"note": "x", "expected_revision": 0})).status_code == 401
    await sign_in(client)
    with Session(engine) as db:
        db.get(UserRow, 1).role = "operator"
        db.commit()
    assert (await client.get("/api/dhcp/notes")).status_code == 403
    assert (await client.put(f"/api/dhcp/notes/{MAC1}",
                             json={"note": "x", "expected_revision": 0})).status_code == 403


async def test_saving_a_note_writes_metadata_only_and_keeps_pending_draft(api, monkeypatch):
    client, engine, _ = api
    await sign_in(client)
    draft = await _draft(client)
    before = _versions_snapshot(engine)

    def forbidden_agent_call(*args, **kwargs):
        raise AssertionError("agent RPC must not be called when saving a note")

    monkeypatch.setattr(versions, "agent_call", forbidden_agent_call)

    response = await client.put(f"/api/dhcp/notes/{MAC1}",
                                json={"note": "  Телефон Алины  ", "expected_revision": 0})
    assert response.status_code == 200, response.text
    assert response.json() == {
        "notes": [{"mac": MAC1, "note": "Телефон Алины"}], "revision": 1,
    }
    # Versions are immutable snapshots: not a single row or byte changed.
    assert _versions_snapshot(engine) == before
    # The unrelated pending subnet edit is neither applied nor erased.
    current = next(v for v in (await client.get("/api/versions")).json()
                   if v["status"] == "draft")
    assert current["configuration"]["dhcp_subnets"] == draft["configuration"]["dhcp_subnets"]
    assert current["configuration"].get("dhcp_client_notes", []) == []
    assert (await client.get("/api/dhcp/notes")).json() == response.json()

    with Session(engine) as db:
        row = db.execute(text("select notes, revision from dhcp_client_notes where key='labels'")).fetchone()
        assert row is not None
        assert json.loads(row[0]) == [{"mac": MAC1, "note": "Телефон Алины"}]
        assert row[1] == 1


async def test_note_conflict_does_not_clobber(api):
    client, _, _ = api
    await sign_in(client)
    first = await client.put(f"/api/dhcp/notes/{MAC1}",
                             json={"note": "Алина", "expected_revision": 0})
    assert first.status_code == 200
    stale = await client.put(f"/api/dhcp/notes/{MAC2}",
                             json={"note": "Борис", "expected_revision": 0})
    assert stale.status_code == 409
    assert stale.json()["code"] == "dhcp_notes.revision_conflict"
    assert (await client.get("/api/dhcp/notes")).json() == first.json()


async def test_note_payload_validation_and_clear(api):
    client, engine, _ = api
    await sign_in(client)
    assert (await client.put("/api/dhcp/notes/AA-BB",
                             json={"note": "x", "expected_revision": 0})).status_code == 422
    assert (await client.put(f"/api/dhcp/notes/{MAC1}",
                             json={"note": "x" * 121, "expected_revision": 0})).status_code == 422
    assert (await client.get("/api/dhcp/notes")).json() == {"notes": [], "revision": 0}

    saved = await client.put(f"/api/dhcp/notes/{MAC1}",
                             json={"note": "Принтер", "expected_revision": 0})
    assert saved.status_code == 200
    cleared = await client.put(f"/api/dhcp/notes/{MAC1}",
                               json={"note": "  ", "expected_revision": 1})
    assert cleared.status_code == 200
    assert cleared.json() == {"notes": [], "revision": 2}
    with Session(engine) as db:
        row = db.get(DHCPNoteRow, "labels")
        assert row.notes == []
        assert row.revision == 2


async def test_backup_exports_and_restores_notes(api):
    client, engine, _ = api
    await sign_in(client)
    from vs_router.db import save_version
    with Session(engine) as db:
        save_version(db, ConfigurationVersion(id=1, status="confirmed", configuration={
            "interfaces": [{"name": "eth1", "zone": "lan", "addresses": []}],
        }))
        db.commit()
    saved = await client.put(f"/api/dhcp/notes/{MAC1}",
                             json={"note": "Из бэкапа", "expected_revision": 0})
    assert saved.status_code == 200
    archive = (await client.get("/api/backup/export")).json()
    assert archive["dhcp_notes"] == {"notes": [{"mac": MAC1, "note": "Из бэкапа"}], "revision": 1}

    # A later note must be replaced by the restored archive state.
    await client.put(f"/api/dhcp/notes/{MAC2}", json={"note": "Лишняя", "expected_revision": 1})
    restored = await client.post("/api/backup/restore", json=archive)
    assert restored.status_code == 200, restored.text
    assert (await client.get("/api/dhcp/notes")).json() == archive["dhcp_notes"]


async def test_restore_from_legacy_archive_seeds_notes_from_configuration(api):
    client, engine, _ = api
    await sign_in(client)
    from vs_router.db import save_version
    with Session(engine) as db:
        save_version(db, ConfigurationVersion(id=1, status="confirmed", configuration={
            "interfaces": [{"name": "eth1", "zone": "lan", "addresses": []}],
            "dhcp_client_notes": [{"mac": MAC2, "note": "из старого архива"}],
        }))
        db.commit()
    archive = (await client.get("/api/backup/export")).json()
    assert archive["dhcp_notes"]["notes"] == []
    archive.pop("dhcp_notes")
    restored = await client.post("/api/backup/restore", json=archive)
    assert restored.status_code == 200, restored.text
    assert (await client.get("/api/dhcp/notes")).json()["notes"] == [
        {"mac": MAC2, "note": "из старого архива"},
    ]


def test_migration_seeds_notes_from_latest_snapshot(tmp_path):
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config(_cfg_path())
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0005")
    engine = create_engine(url)
    document = json.dumps({"dhcp_client_notes": [{"mac": MAC1, "note": "до миграции"}]})
    with engine.begin() as conn:
        conn.execute(text(
            "insert into configuration_versions (id, status, configuration, created_at) "
            "values (1, 'confirmed', :cfg, '2026-01-01 00:00:00')"), {"cfg": document})
    command.upgrade(config, "head")
    with engine.connect() as conn:
        raw = conn.execute(text("select notes from dhcp_client_notes where key='labels'")).scalar_one()
    assert json.loads(raw) == [{"mac": MAC1, "note": "до миграции"}]
    command.downgrade(config, "0005")
    with engine.connect() as conn:
        assert conn.execute(text(
            "select count(*) from sqlite_master where type='table' and name='dhcp_client_notes'"
        )).scalar_one() == 0
    engine.dispose()
