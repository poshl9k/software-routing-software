"""Dedicated DHCP client-note API: metadata only, never a version write or RPC.

A note has no effect on Kea/networkd output, so it must not share the draft
apply cycle (docs/router-hot-apply-audit.md). Notes live on a single revisioned
metadata row; the revision is the conflict control returned to the UI as 409.
"""
import re
from typing import Annotated

from fastapi import APIRouter, Body, Depends, Path, Response
from pydantic import Field
from sqlalchemy import text, update

from ..db import DHCPNoteRow
from ..schema import Model
from .auth import admin, get_db
from .errors import APIError

router = APIRouter(dependencies=[Depends(admin)])
KEY = "labels"
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
MAX_NOTE = 120

ValidMAC = Annotated[str, Path(pattern=r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")]


class NoteUpdate(Model):
    note: str = Field(default="", max_length=MAX_NOTE)
    expected_revision: int = Field(ge=0)


def normalize_notes(value):
    """Validate a whole notes list; raise ValueError with a short reason.

    Used by both the API and backup restore so the two paths cannot disagree
    about what a valid label is. Empty notes clear a MAC rather than persist.
    """
    if not isinstance(value, list):
        raise ValueError("dhcp_notes.list_required")
    seen = set()
    notes = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("dhcp_notes.entry_required")
        mac = item.get("mac")
        note = item.get("note", "")
        if not isinstance(mac, str) or not MAC_RE.fullmatch(mac):
            raise ValueError("dhcp_notes.mac_invalid")
        if not isinstance(note, str) or len(note) > MAX_NOTE:
            raise ValueError("dhcp_notes.note_invalid")
        key = mac.lower()
        if key in seen:
            raise ValueError("dhcp_notes.duplicate_mac")
        seen.add(key)
        if note.strip():
            notes.append({"mac": key, "note": note.strip()})
    return notes


def notes_state(db):
    """Read-only view; never creates a row as a side effect of a GET."""
    row = db.get(DHCPNoteRow, KEY)
    return {"notes": row.notes if row else [], "revision": row.revision if row else 0}


def _ensure_row(db):
    db.execute(text(
        "insert or ignore into dhcp_client_notes (key, notes, revision) values (:key, '[]', 0)"),
        {"key": KEY})
    return db.get(DHCPNoteRow, KEY)


def replace_notes(db, value, revision=0):
    """Restore/seed the metadata row atomically inside the caller's transaction.

    No commit here: backup restore writes notes and its draft in one commit, so
    a failed restore cannot leave half of the operation behind.
    """
    notes = normalize_notes(value)
    try:
        number = int(revision)
    except (TypeError, ValueError):
        number = 0
    _ensure_row(db)
    db.execute(update(DHCPNoteRow).where(DHCPNoteRow.key == KEY)
               .values(notes=notes, revision=max(0, number)))
    return {"notes": notes, "revision": max(0, number)}


@router.get("/dhcp/notes")
def list_notes(response: Response, db=Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return notes_state(db)


@router.put("/dhcp/notes/{mac}")
def save_note(mac: ValidMAC, body: NoteUpdate = Body(), db=Depends(get_db)):
    key = mac.lower()
    row = _ensure_row(db)
    if row.revision != body.expected_revision:
        db.rollback()
        raise APIError(409, "dhcp_notes.revision_conflict",
                       [{"expected": body.expected_revision, "actual": row.revision}])
    notes = [item for item in row.notes if str(item.get("mac", "")).lower() != key]
    if body.note.strip():
        notes.append({"mac": key, "note": body.note.strip()})
    revision = body.expected_revision + 1
    # Conditional write closes the read/modify/write race: two stale clients
    # cannot both succeed, and the loser gets a conflict instead of clobbering.
    result = db.execute(
        update(DHCPNoteRow)
        .where(DHCPNoteRow.key == KEY, DHCPNoteRow.revision == body.expected_revision)
        .values(notes=notes, revision=revision))
    if result.rowcount != 1:
        db.rollback()
        raise APIError(409, "dhcp_notes.revision_conflict")
    db.commit()
    return {"notes": notes, "revision": revision}
