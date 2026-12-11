import logging
import os
from typing import Annotated, cast
from fastapi import APIRouter, Body, Depends, Path, Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..agent.rpc import ApplyParams, ConfirmParams, EmptyParams, build_request, AgentClient, AgentRPCError
from ..agent.daemon import UnixSocketTransport
from ..db import ConfigurationRow
from ..generators.singbox import generate_singbox
from ..generators.wireguard import materialize_addresses
from ..profile import read_profile
from ..schema import Configuration, Profile
from .auth import admin, current_user, get_db
from .configuration import check_roles, parse_configuration, redact, structural_diff, validate
from .errors import APIError
from .tunnel_peers import live_peers, scoped_outcome
from ..validators import ordered_routing_rules

router = APIRouter(dependencies=[Depends(current_user)])
logger = logging.getLogger(__name__)
PositiveID = Annotated[int, Path(ge=1)]

_DIFF_TITLES = {
    'interfaces': 'Сетевые интерфейсы', 'aliases': 'Псевдонимы',
    'dhcp_subnets': 'DHCP', 'firewall_rules': 'Правила firewall',
    'port_forwards': 'Проброс портов', 'outbound_nat_mode': 'NAT',
    'outbound_nat': 'NAT', 'dns': 'DNS', 'tunnels': 'Туннели',
    'sites': 'Входящие сайты', 'ddns': 'DDNS', 'ssh': 'Доступ по SSH',
    'tproxy': 'Выборочная маршрутизация (TProxy)', 'proxies': 'Прокси-выходы',
    'rule_sets': 'Источники списков', 'anti_lockout': 'Доступ к панели',
    'panel_port': 'Доступ к панели', 'subscribers': 'Абоненты',
    'routing_rules': 'Правила маршрутизации',
}
_DIFF_CONSEQUENCES = {
    **dict.fromkeys(('interfaces', 'panel_port', 'anti_lockout'),
                    'Изменяется сеть или доступ к панели — проверьте доступ к веб-панели после применения.'),
    'ssh': 'Изменяется доступ по SSH.',
    **dict.fromkeys(('firewall_rules', 'outbound_nat', 'outbound_nat_mode', 'port_forwards'),
                    'Изменяются правила firewall/NAT — проверьте порядок (первое совпадение решает) и доступ.'),
    **dict.fromkeys(('tunnels', 'ddns'),
                    'Изменяются туннели/DDNS — проверьте подключения.'),
    'sites': 'Изменяются входящие сайты — проверьте сертификаты и порты.',
    'dns': 'Изменяется DNS — проверьте разрешение имён.',
}


def diff_summary(changes):
    """Summarize redacted JSON Pointer changes without inspecting their values."""
    areas = {}
    for change in changes:
        path = change['path']
        if not path or not path.startswith('/'):
            continue
        area = path[1:].split('/', 1)[0].replace('~1', '/').replace('~0', '~')
        if area == 'schema_version':
            continue
        if area not in areas:
            areas[area] = {
                'area': area, 'title': _DIFF_TITLES.get(area, area),
                'added': 0, 'removed': 0, 'changed': 0,
                'consequences': ([_DIFF_CONSEQUENCES[area]]
                                 if area in _DIFF_CONSEQUENCES else []),
            }
        areas[area][{'add': 'added', 'remove': 'removed', 'replace': 'changed'}[change['op']]] += 1
    return [areas[area] for area in sorted(areas)]


def agent_call(method, body):
    transport = UnixSocketTransport(os.environ.get('VS_ROUTER_AGENT_SOCKET', '/run/vs-router/agent.sock'))
    try:
        return AgentClient(transport).call(method, body)
    except (OSError, EOFError):
        raise APIError(503, 'agent.unavailable') from None
    except AgentRPCError as exc:
        raise APIError(409, exc.error.message) from None
    finally:
        transport.close()


def version(db, version_id):
    row = db.get(ConfigurationRow, version_id)
    if row is None:
        raise APIError(404, "version.not_found")
    return row


def draft(db):
    row = db.scalar(select(ConfigurationRow).where(ConfigurationRow.status == "draft"))
    if row is None:
        raise APIError(404, "draft.not_found")
    return row


def view(row):
    return redact(row.snapshot().model_dump(mode="json"))


def peer_sync_scope(body):
    """Pop the out-of-band hot-sync scope from a draft document.

    `Configuration` forbids extra keys, so the hint must be removed before
    parsing. It is only a tunnel name — never a command, key or config field.
    """
    if not isinstance(body, dict):
        return None
    value = body.pop('peer_sync_tunnel', None)
    return value if isinstance(value, str) and value else None


def draft_view(row, scope=None, sync=None):
    """The stored configuration plus transient peer-sync feedback.

    `view()` is intentionally left untouched: GET /versions and version
    comparisons still see exactly the stored configuration. The outcome lives
    only in the save response, where the caller can tell saved from applied.
    """
    payload = view(row)
    if scope:
        payload['peer_sync'] = scoped_outcome(sync or {}, scope)
    return payload


def profile_default() -> Profile:
    """The product this host declares, for a version created with no predecessor.

    A hardcoded `router` here stamped the first draft of a freshly installed
    panel as the other product, and the apply gate then refused it with
    `configuration.profile_mismatch` — the panel could not be applied at all
    (ADR-0026). An unmarked or unreadable host keeps the schema default, which
    is the pre-marker behaviour.
    """
    return cast(Profile, read_profile() or 'router')


@router.get("/versions")
def versions(db: Session = Depends(get_db)):
    return [view(row) for row in db.scalars(select(ConfigurationRow).order_by(ConfigurationRow.id.desc()))]


@router.get("/versions/{id}")
def get_version(id: PositiveID, db: Session = Depends(get_db)):
    return view(version(db, id))


@router.get("/draft/tproxy/preview", dependencies=[Depends(admin)])
def preview_tproxy(response: Response, db: Session = Depends(get_db)):
    """Inspect the saved draft only; this is not live configuration or readiness."""
    row = draft(db)
    response.headers['Cache-Control'] = 'no-store'
    return {'version_id': row.id, 'singbox': generate_singbox(row.snapshot())}


@router.post("/draft", status_code=201, dependencies=[Depends(admin)])
def create_draft(body: dict | None = Body(default=None), peer_sync: str | None = None,
                 db: Session = Depends(get_db)):
    scope = peer_sync_scope(body) or peer_sync
    if db.scalar(select(ConfigurationRow.id).where(ConfigurationRow.status == "draft")) is not None:
        raise APIError(409, "draft.exists")
    previous = db.scalars(select(ConfigurationRow).order_by(ConfigurationRow.id.desc())).first()
    old = previous.configuration if previous else Configuration()
    # An empty body means "nothing given", not "clear everything". The merge layers
    # only look at the keys they receive, so `{}` used to produce a configuration
    # with no interfaces and no tunnels at all — one that validate() calls valid,
    # and that only the management guard refuses, much later and with a code that
    # does not name the real mistake. A caller that means to clear a section sends
    # it explicitly (`{"interfaces": []}`), which still clears it.
    configuration = (parse_configuration(body, old.model_dump(mode="json"))
                     if body else old)
    # Keep each routing group contiguous and in display order, so the segments
    # page and the evaluated list cannot disagree (see validators).
    configuration = configuration.model_copy(
        update={"routing_rules": ordered_routing_rules(configuration)})
    check_roles(configuration, old)
    # Store the deterministic tunnel/peer addresses so every client (any
    # browser build) sees them; explicit values are preserved.
    configuration = materialize_addresses(configuration)
    # Explicit monotonic allocation matches save_version's persisted snapshots.
    next_id = (db.scalar(select(func.max(ConfigurationRow.id))) or 0) + 1
    row = ConfigurationRow(id=next_id, status="draft", configuration=configuration,
                           profile=previous.profile if previous else profile_default())
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise APIError(409, "draft.exists") from None
    # Peers of a running server tunnel take effect now, but only for the tunnel
    # the caller just edited. Other tunnels pending in the draft are left alone;
    # the outcome is returned as transport feedback, not stored in the version.
    sync = live_peers(configuration, old, only={scope} if scope else set())
    return draft_view(row, scope, sync)


@router.put("/draft", dependencies=[Depends(admin)])
def update_draft(body: dict = Body(), peer_sync: str | None = None, db: Session = Depends(get_db)):
    scope = peer_sync_scope(body) or peer_sync
    row = draft(db)
    old = row.configuration
    # Same rule as creating a draft: an empty body changes nothing, rather than
    # writing a configuration with every collection empty.
    configuration = (parse_configuration(body, old.model_dump(mode="json"))
                     if body else old)
    # Keep each routing group contiguous and in display order, so the segments
    # page and the evaluated list cannot disagree (see validators).
    configuration = configuration.model_copy(
        update={"routing_rules": ordered_routing_rules(configuration)})
    check_roles(configuration, old)
    configuration = materialize_addresses(configuration)
    row.configuration = configuration
    db.commit()
    sync = live_peers(configuration, old, only={scope} if scope else set())
    return draft_view(row, scope, sync)


@router.post("/draft/validate", dependencies=[Depends(admin)])
def validate_draft(body: dict | None = Body(default=None), db: Session = Depends(get_db)):
    row = draft(db)
    old = row.configuration.model_dump(mode="json")
    return validate(old if body is None else body, old)


@router.delete("/draft", status_code=204, dependencies=[Depends(admin)])
def delete_draft(db: Session = Depends(get_db)):
    db.delete(draft(db))
    db.commit()
    return Response(status_code=204)


@router.get("/diff/{id1}/{id2}")
def diff(id1: PositiveID, id2: PositiveID, db: Session = Depends(get_db)):
    first, second = version(db, id1), version(db, id2)
    changes = structural_diff(first.configuration.model_dump(mode="json"),
                              second.configuration.model_dump(mode="json"))
    return {'changes': changes, 'summary': diff_summary(changes)}


@router.post("/apply", dependencies=[Depends(admin)])
def apply(body: ApplyParams, db: Session = Depends(get_db)):
    build_request("apply_version", body)
    row = version(db, body.version_id)
    if row.status != "draft":
        # Log the rejected id: a 409 here is invisible in the journal otherwise
        # (the SPA shows one generic error card), and the stale-id class of
        # failures (apply race after confirm) needs the concrete id to debug.
        logger.warning("apply rejected: version %s status=%s",
                       body.version_id, row.status)
        raise APIError(409, "version.not_draft")
    result = validate(row.configuration.model_dump(mode="json"))
    if not result["valid"]:
        raise APIError(422, "configuration.invalid", result["errors"])
    return agent_call("apply_version", body)


@router.get("/apply/status", dependencies=[Depends(admin)])
def apply_status(response: Response):
    """Host-owned marker, not a guess reconstructed from configuration rows."""
    response.headers['Cache-Control'] = 'no-store'
    return agent_call('status', EmptyParams())


@router.post("/confirm", dependencies=[Depends(admin)])
def confirm(body: ConfirmParams, db: Session = Depends(get_db)):
    build_request("confirm_version", body)
    version(db, body.version_id)
    return agent_call("confirm_version", body)


@router.post("/rollback", dependencies=[Depends(admin)])
def rollback(body: EmptyParams = Body(default=EmptyParams())):
    build_request("rollback", body)
    return agent_call("rollback", body)
