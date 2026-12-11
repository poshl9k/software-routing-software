"""DHCP client notes as standalone metadata (hot path, no apply)."""
import json

from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

KEY = "labels"


def _normalize(raw):
    """Keep the labels that were already visible in the newest snapshot."""
    seen = set()
    notes = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        mac = str(item.get("mac", "")).lower()
        text = str(item.get("note", "")).strip()[:120]
        if not text or mac in seen:
            continue
        seen.add(mac)
        notes.append({"mac": mac, "note": text})
    return notes


def upgrade():
    op.create_table(
        "dhcp_client_notes",
        sa.Column("key", sa.String(32), primary_key=True),
        sa.Column("notes", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("revision", sa.BigInteger(), nullable=False, server_default="0"),
    )
    bind = op.get_bind()
    # Existing installations keep the notes that were carried in the last
    # (newest, i.e. displayed) configuration document. Older snapshots stay
    # byte-for-byte untouched.
    row = bind.execute(sa.text(
        "select configuration from configuration_versions order by id desc limit 1")).fetchone()
    notes = []
    if row is not None and row[0]:
        document = json.loads(row[0]) if isinstance(row[0], str) else row[0]
        notes = _normalize(document.get("dhcp_client_notes") if isinstance(document, dict) else None)
    bind.execute(sa.text(
        "insert into dhcp_client_notes (key, notes, revision) values (:key, :notes, 0)"),
        {"key": KEY, "notes": json.dumps(notes)})


def downgrade():
    op.drop_table("dhcp_client_notes")
