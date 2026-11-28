"""S3a: news/wiki content lifecycle on the master database.

Storage contract: a document has one identity and at most one atomic
``published_revision`` pointer; every save creates a new immutable numbered
revision, so editing history is never rewritten. The public router returns JSON
for published revisions only, and the admin router reuses the master admin
session dependency (no second CMS database or account system).

Markdown is validated conservatively on write: raw HTML/JSX characters and
dangerous link/image URL schemes are rejected. This module does NOT render
content or serve HTML. A future renderer MUST disable raw HTML/JSX and sanitize
link/image URLs again at render time; the database is defence in depth, not a
complete HTML sanitiser.
"""
import html
import re
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Request
from pydantic import Field, StrictStr, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vs_router.api.errors import APIError
from vs_router.schema import Model

from .auth import current_admin, get_db
from .models import Audit, ContentDocument, ContentRevision

RENDERER_GUIDANCE = (
    'Validated Markdown is stored as immutable revisions. A future renderer must '
    'disable raw HTML/JSX and sanitize link and image URL schemes; this endpoint '
    'returns JSON only and never renders HTML.'
)

KINDS = frozenset({'news', 'wiki'})
MAX_BODY = 100_000
MAX_TITLE = 200
MAX_SLUG = 96
SLUG_PATTERN = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
UNSAFE_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
# Every ``](`` is a destination candidate regardless of how the link label was
# spelled: CommonMark permits matched/nested brackets, backslash-escaped
# brackets and code spans in link text, which a label-shaped regex misses.
INLINE_DESTINATION = re.compile(r'\]\(\s*([^)]{0,2000})')
# CommonMark also permits one line ending between ``]:`` and the destination,
# so a same-line-only scan would miss reference definitions.
REFERENCE_DEFINITION = re.compile(r'^!?\[(.*?)\]:[ \t]*(.*)$')
HTTP_SCHEMES = frozenset({'http', 'https'})
LINK_SCHEMES = HTTP_SCHEMES | {'mailto'}
DECODE_ROUNDS = 6

public_router = APIRouter(prefix='/api/content')
admin_router = APIRouter(prefix='/api/master-admin/content',
                         dependencies=[Depends(current_admin)])


def _inline_is_image(value, close_index):
    """Walk back from ``]`` to its opening ``[`` and check for a leading ``!``."""
    depth = 1
    index = close_index - 1
    while index >= 0:
        char = value[index]
        if char == '\\':
            index -= 2
            continue
        if char == ']':
            depth += 1
        elif char == '[':
            depth -= 1
            if depth == 0:
                return index > 0 and value[index - 1] == '!'
        index -= 1
    return False


def _reference_is_image(value, label):
    """Conservatively mark a definition used by any reference-style image."""
    lowered = value.lower()
    name = label.lower()
    return f'![{name}]' in lowered or f'][{name}]' in lowered


def _destinations(value):
    """Yield ``(is_image, destination)`` for inline and reference-style links.

    The scan is deliberately shape-based rather than a Markdown parser: every
    ``](`` and every ``]:`` (including a destination on the following line) is
    checked, so unusual but valid link text cannot hide a destination. A real
    renderer must still sanitize URLs at render time; see RENDERER_GUIDANCE.
    """
    lines = value.splitlines()
    definitions = {}
    for index, line in enumerate(lines):
        match = REFERENCE_DEFINITION.match(line.strip())
        if match is None:
            continue
        label, destination = match.group(1), match.group(2).strip()
        if not destination and index + 1 < len(lines):
            destination = lines[index + 1].strip()
        if destination:
            definitions.setdefault(label, destination)
    for label, destination in definitions.items():
        yield _reference_is_image(value, label), destination
    for match in INLINE_DESTINATION.finditer(value):
        yield _inline_is_image(value, match.start()), match.group(1)


def _normalize_url(destination):
    # Collapse whitespace inside the destination too: browsers ignore control
    # characters in schemes, and a lenient renderer may keep a line ending.
    token = ''.join(character for character in destination
                    if not character.isspace())
    # Attackers layer HTML entities and percent escapes; peel a bounded number.
    for _ in range(DECODE_ROUNDS):
        previous = token
        token = unquote(html.unescape(token))
        if token == previous:
            break
    return ''.join(character for character in token
                   if ord(character) > 32 and character not in '\t\r\n')


def validate_markdown(value):
    """Reject constructs a safe renderer could turn into script execution."""
    if '<' in value:
        raise ValueError('content.markdown_raw_html')
    if UNSAFE_CONTROL.search(value):
        raise ValueError('content.markdown_unsafe_control')
    for is_image, destination in _destinations(value):
        url = _normalize_url(destination).lower()
        # Browsers normalise leading backslashes as slashes for special URLs,
        # so ``\host`` and ``\\host`` are protocol-relative just like ``//``.
        if url.startswith(('//', '\\')):
            unsafe = True
        elif ':' in url:
            scheme = url.split(':', 1)[0]
            unsafe = scheme not in (HTTP_SCHEMES if is_image else LINK_SCHEMES)
        else:
            unsafe = False  # relative Markdown link
        if unsafe:
            raise ValueError('content.markdown_dangerous_image' if is_image
                             else 'content.markdown_dangerous_link')


class MarkdownFields(Model):
    title: StrictStr = Field(min_length=1, max_length=MAX_TITLE)
    body: StrictStr = Field(min_length=1, max_length=MAX_BODY)

    @field_validator('body')
    @classmethod
    def body_is_safe_markdown(cls, value):
        validate_markdown(value)
        return value


class ContentBody(MarkdownFields):
    kind: StrictStr
    slug: StrictStr = Field(min_length=3, max_length=MAX_SLUG)

    @field_validator('kind')
    @classmethod
    def kind_known(cls, value):
        if value not in KINDS:
            raise ValueError('content.kind_invalid')
        return value

    @field_validator('slug')
    @classmethod
    def slug_valid(cls, value):
        if not SLUG_PATTERN.fullmatch(value):
            raise ValueError('content.slug_invalid')
        return value


class RevisionBody(MarkdownFields):
    """No slug/kind/published field is accepted when adding a revision."""


class PublishBody(Model):
    revision: int = Field(ge=1, le=1_000_000)


def begin_write(db):
    if db.bind.dialect.name == 'sqlite':
        db.execute(text('BEGIN IMMEDIATE'))


def timestamp(request):
    value = request.app.state.auth.now()
    if value.tzinfo is not None:
        return value
    return value.replace(tzinfo=None)


def audit(db, action, detail, at):
    db.add(Audit(actor='admin', action=action, detail=detail, at=at))


def check_kind(kind):
    if kind not in KINDS:
        raise APIError(404, 'content.kind_not_found')


def find_document(db, kind, slug):
    document = db.get(ContentDocument, slug)
    if document is None or document.kind != kind:
        raise APIError(404, 'content.document_not_found')
    return document


def view(revision, kind, stamp):
    return {
        'slug': revision.slug,
        'kind': kind,
        'revision': revision.revision,
        'title': revision.title,
        'body': revision.body,
        'published_at': stamp.isoformat() if stamp is not None else None,
    }


def published_rows(db, kind, slug=None):
    # ContentRevision deliberately has no kind column: the document owns it.
    statement = (select(ContentRevision, ContentDocument.updated_at)
                 .join(ContentDocument,
                       ContentDocument.slug == ContentRevision.slug)
                 .where(ContentDocument.kind == kind,
                        ContentDocument.published_revision == ContentRevision.revision,
                        ContentDocument.published_revision.is_not(None)))
    if slug is not None:
        statement = statement.where(ContentRevision.slug == slug)
    return statement.order_by(ContentDocument.updated_at.desc(), ContentRevision.slug)


@public_router.get('/{kind}', description=RENDERER_GUIDANCE)
def list_kind(kind: str, db: Session = Depends(get_db)):
    """List published documents of one kind; drafts are never readable here."""
    check_kind(kind)
    rows = db.execute(published_rows(db, kind)).all()
    return [view(revision, kind, stamp) for revision, stamp in rows]


@public_router.get('/{kind}/{slug}', description=RENDERER_GUIDANCE)
def read_published(kind: str, slug: str, db: Session = Depends(get_db)):
    check_kind(kind)
    row = db.execute(published_rows(db, kind, slug)).first()
    if row is None:
        raise APIError(404, 'content.not_found')
    return view(row[0], kind, row[1])


@admin_router.post('/documents', status_code=201)
def create_document(body: ContentBody, request: Request, db: Session = Depends(get_db)):
    begin_write(db)
    if db.get(ContentDocument, body.slug) is not None:
        raise APIError(409, 'content.slug_exists')
    at = timestamp(request)
    db.add(ContentDocument(slug=body.slug, kind=body.kind,
                           created_at=at, updated_at=at))
    db.add(ContentRevision(slug=body.slug, revision=1, title=body.title,
                           body=body.body, created_at=at, created_by='admin'))
    audit(db, 'content.document.create', f'{body.kind}/{body.slug}#1', at)
    db.commit()
    return {'slug': body.slug, 'kind': body.kind, 'revision': 1,
            'published_revision': None}


@admin_router.get('/{kind}')
def list_documents(kind: str, db: Session = Depends(get_db)):
    check_kind(kind)
    documents = db.scalars(select(ContentDocument).where(
        ContentDocument.kind == kind).order_by(ContentDocument.slug)).all()
    result = []
    for document in documents:
        count = db.scalar(select(func.max(ContentRevision.revision)).where(
            ContentRevision.slug == document.slug)) or 0
        published = None
        if document.published_revision is not None:
            published = db.scalar(select(ContentRevision).where(
                ContentRevision.slug == document.slug,
                ContentRevision.revision == document.published_revision))
        result.append({
            'slug': document.slug,
            'kind': document.kind,
            'revision_count': count,
            'published_revision': document.published_revision,
            'published_title': published.title if published else None,
            'updated_at': document.updated_at.isoformat(),
        })
    return result


@admin_router.post('/{kind}/{slug}/revisions', status_code=201)
def add_revision(kind: str, slug: str, body: RevisionBody, request: Request,
                 db: Session = Depends(get_db)):
    # SQLite serializes writers with BEGIN IMMEDIATE. On other backends two
    # workers can read the same MAX and race; retry on the unique-conflict,
    # never renumber an already committed revision.
    for attempt in range(3):
        begin_write(db)
        try:
            find_document(db, kind, slug)
            number = (db.scalar(select(func.max(ContentRevision.revision)).where(
                ContentRevision.slug == slug)) or 0) + 1
            at = timestamp(request)
            db.add(ContentRevision(slug=slug, revision=number, title=body.title,
                                   body=body.body, created_at=at, created_by='admin'))
            audit(db, 'content.revision.create', f'{kind}/{slug}#{number}', at)
            db.commit()
        except IntegrityError:
            db.rollback()
            if attempt == 2:
                raise APIError(409, 'content.revision_conflict')
            continue
        return {'slug': slug, 'kind': kind, 'revision': number}


@admin_router.get('/{kind}/{slug}/revisions')
def list_revisions(kind: str, slug: str, db: Session = Depends(get_db)):
    find_document(db, kind, slug)
    document = db.get(ContentDocument, slug)
    revisions = db.scalars(select(ContentRevision).where(
        ContentRevision.slug == slug).order_by(ContentRevision.revision)).all()
    return [{
        'revision': revision.revision,
        'title': revision.title,
        'created_at': revision.created_at.isoformat(),
        'created_by': revision.created_by,
        'published': revision.revision == document.published_revision,
    } for revision in revisions]


@admin_router.get('/{kind}/{slug}/revisions/{revision}')
def preview_revision(kind: str, slug: str, revision: int,
                     db: Session = Depends(get_db)):
    find_document(db, kind, slug)
    record = db.scalar(select(ContentRevision).where(
        ContentRevision.slug == slug, ContentRevision.revision == revision))
    if record is None:
        raise APIError(404, 'content.revision_not_found')
    return {'slug': slug, 'kind': kind, 'revision': record.revision,
            'title': record.title, 'body': record.body,
            'created_at': record.created_at.isoformat(), 'created_by': record.created_by}


@admin_router.post('/{kind}/{slug}/publish')
def publish(kind: str, slug: str, body: PublishBody, request: Request,
            db: Session = Depends(get_db)):
    begin_write(db)
    document = find_document(db, kind, slug)
    revision = db.scalar(select(ContentRevision).where(
        ContentRevision.slug == slug, ContentRevision.revision == body.revision))
    if revision is None:
        raise APIError(404, 'content.revision_not_found')
    at = timestamp(request)
    document.published_revision = body.revision
    document.updated_at = at
    audit(db, 'content.publish', f'{kind}/{slug}#{body.revision}', at)
    db.commit()
    return {'slug': slug, 'kind': kind, 'revision': body.revision,
            'title': revision.title, 'published_revision': body.revision}


@admin_router.post('/{kind}/{slug}/unpublish', status_code=204)
def unpublish(kind: str, slug: str, request: Request, db: Session = Depends(get_db)):
    begin_write(db)
    document = find_document(db, kind, slug)
    at = timestamp(request)
    document.published_revision = None
    document.updated_at = at
    audit(db, 'content.unpublish', f'{kind}/{slug}', at)
    db.commit()
