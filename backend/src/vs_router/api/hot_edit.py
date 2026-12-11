"""Narrow, persisted hot edit of one DHCP reservation or one Caddy site.

A whole-document apply reloads Unbound/networkd/Caddy and closes SSH even when
only one reservation or one site changed (docs/router-hot-apply-audit.md). This
endpoint accepts an *object* edit against a confirmed base, proves that no
other configuration field changed, and asks the agent to apply/reload only the
owning service. It never mutates the draft and never falls back to a full apply.
"""
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import ConfigurationRow
from ..hot_edit import HotEditRefused, ObjectEdit, build_bounded_edit
from ..schema import Model
from .auth import admin, get_db
from .errors import APIError
from .versions import agent_call

router = APIRouter(dependencies=[Depends(admin)])
SubnetID = Annotated[int, Field(strict=True, ge=1, le=4294967294)]


class HotEditRequest(Model):
    kind: Literal["dhcp_reservation", "site"]
    base_version_id: Annotated[int, Field(strict=True, ge=1)]
    before: dict[str, Any]
    after: dict[str, Any]
    #: Real schema id: DHCPSubnet.id. Ignored for `site`, whose identity is
    #: CaddySite.name inside before/after.
    subnet_id: SubnetID | None = None


@router.post("/config/hot-edit")
def hot_edit(body: HotEditRequest, db: Session = Depends(get_db)):
    base = db.get(ConfigurationRow, body.base_version_id)
    if base is None or base.status != "confirmed":
        raise APIError(409, "hot_edit.base_not_confirmed")
    latest = db.scalar(
        select(ConfigurationRow.id)
        .where(ConfigurationRow.status == "confirmed")
        .order_by(ConfigurationRow.id.desc()).limit(1))
    if latest != base.id:
        # An un-applied newer version exists: the base the client saw is stale.
        raise APIError(409, "hot_edit.drift")
    if db.scalar(select(ConfigurationRow.id).where(
            ConfigurationRow.status == "draft")) is not None:
        # Refuse rather than mutate or silently apply someone's pending draft.
        raise APIError(409, "hot_edit.draft_exists")

    try:
        # Early, typed refusal in the web process. The agent repeats this on
        # its own DB row — this call is only to give the client a precise
        # error before the RPC, never to build a document the agent will trust.
        build_bounded_edit(
            base.configuration,
            ObjectEdit(body.kind, body.before, body.after, body.subnet_id))
    except HotEditRefused as exc:
        raise APIError(exc.status, exc.code) from None

    # Only an object edit crosses the trust boundary. The privileged agent
    # loads the confirmed snapshot, reconstructs the bounded edit itself and
    # derives the new version id, status and target; none of those are taken
    # from this request.
    result = agent_call("hot_edit", {
        "kind": body.kind,
        "base_version_id": body.base_version_id,
        "before": body.before,
        "after": body.after,
        "subnet_id": body.subnet_id,
    })
    return {**result, "kind": body.kind}
