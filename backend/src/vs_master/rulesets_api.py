"""Public read-only publication of client rule-sets (no secrets, exact version)."""
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from vs_router.api.errors import APIError

from .models import RuleSet

router = APIRouter(prefix='/api/rulesets')


def get_db(request: Request):
    with Session(request.app.state.engine) as db:
        yield db


def _yaml(content):
    lines = ['payload:']
    lines.extend(f'  - {_quote(entry)}' for entry in content.splitlines())
    return '\n'.join(lines) + '\n'


def _quote(entry):
    # Entries are validated to a safe charset, so quoting stays trivial.
    return '"' + entry + '"'


@router.get('/{kind}/{version}.yaml')
def serve(kind: str, version: str, db: Session = Depends(get_db)):
    record = db.scalar(select(RuleSet).where(RuleSet.kind == kind, RuleSet.version == version))
    if record is None:
        raise APIError(404, 'master.ruleset_not_found')
    body = _yaml(record.content)
    return Response(body, media_type='application/yaml; charset=utf-8',
                    headers={'ETag': f'"{record.sha256}"', 'Cache-Control': 'public, max-age=300'})


def _plain(record):
    body = record.content if record.content.endswith('\n') else record.content + '\n'
    return Response(body, media_type='text/plain; charset=utf-8',
                    headers={'ETag': f'"{record.sha256}"', 'Cache-Control': 'public, max-age=300'})


@router.get('/{kind}/current.txt')
def serve_current_text(kind: str, db: Session = Depends(get_db)):
    """The newest published version of a kind, for node sources that follow the feed.

    Only the identity columns are ordered: sorting wide rows (the content is
    hundreds of kilobytes) makes SQLite spill to a temporary file, and that
    fails with ``disk I/O error`` on this host's service sandbox.
    """
    newest = db.execute(select(RuleSet.id).where(RuleSet.kind == kind)
                        .order_by(RuleSet.created_at.desc(), RuleSet.id.desc())
                        .limit(1)).scalar()
    if newest is None:
        raise APIError(404, 'master.ruleset_not_found')
    record = db.get(RuleSet, newest)
    return _plain(record)


@router.get('/{kind}/{version}.txt')
def serve_text(kind: str, version: str, db: Session = Depends(get_db)):
    """One entry per line — the grammar the node's ``text-cidr``/``text-domain`` reader accepts.

    The YAML form above is for the site's own consumption; a router node needs
    plain text, and pinning an exact version keeps a node from drifting.
    """
    record = db.scalar(select(RuleSet).where(RuleSet.kind == kind, RuleSet.version == version))
    if record is None:
        raise APIError(404, 'master.ruleset_not_found')
    return _plain(record)
