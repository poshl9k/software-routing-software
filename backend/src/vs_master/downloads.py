"""S3b: safe manual release and image uploads with atomic publication.

Storage contract (D11-D14 of docs/vell-serv-site-plan.md):

* one master database; metadata in ``master_download_*`` / ``master_media_images``;
* bytes live only under ``VS_MASTER_UPLOAD_DIR`` -- an absolute directory the
  operator configures OUTSIDE the application source, static and executable
  trees. The app refuses relative paths, code/static/venv roots (symlinks are
  resolved) and any directory that is not explicitly configured;
* the upload is a raw, bounded, streamed body. Metadata is supplied as query
  parameters; no multipart parser dependency is used. Oversize, disconnects and
  validation failures remove the partial staging file;
* format is decided by file CONTENT (magic/structure and Pillow decode), not by
  the submitted MIME or extension. Extensions are an allowlist derived from the
  actual Vell Client build targets (Tauri 2: Android APK, Windows msi/nsis exe,
  Linux deb/AppImage/tar.gz, macOS dmg). iOS is out of scope (ADR-0036);
* the server computes SHA-256 but explicitly does NOT verify signatures. An
  operator must separately confirm functional testing and the signature /
  provenance reference before a draft may be published;
* publication moves two platform pointers in one transaction, so the previous
  version stays reachable while the current one changes. Older releases become
  invisible in the public API, but their files are never deleted automatically.

No HTML rendering, no arbitrary shell execution, no network calls and no
secrets are involved. This module does not serve files from source/static paths.
"""
import gzip
import hashlib
import io
import os
import re
import stat
import struct
import sys
import uuid
import zlib
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from PIL import Image, UnidentifiedImageError
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_router.api.errors import APIError
from vs_router.schema import Model
from pydantic import StrictStr

from .auth import current_admin, get_db
from .models import (Audit, DownloadPlatform, DownloadRelease, MediaImage)

# Actual released formats of the client in this checkout: ADR-0036 names
# Windows/Linux/Android, Tauri 2 bundles "all" targets in apps/desktop, and
# D13 names an APK. macOS dmg is included because the same Tauri config emits
# it; iOS remains out of scope. Anything else is refused, including SVG.
PLATFORM_FORMATS = {
    'android': frozenset({'apk'}),
    'linux': frozenset({'deb', 'appimage', 'tar.gz'}),
    'windows': frozenset({'msi', 'exe'}),
    'darwin': frozenset({'dmg'}),
}
IMAGE_FORMATS = {
    '.png': ('PNG', 'image/png'),
    '.jpg': ('JPEG', 'image/jpeg'),
    '.jpeg': ('JPEG', 'image/jpeg'),
    '.webp': ('WEBP', 'image/webp'),
}
MAX_INSTALLER_BYTES = 1024 ** 3
MAX_IMAGE_BYTES = 10 * 1024 ** 2
CHUNK = 1024 * 1024
SAFE_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
SAFE_KEY = re.compile(r'^[0-9a-f]{32}\.[a-z0-9.]+$')
VERSION = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$')
NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
PUBLIC_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Cache-Control': 'no-store',
}

admin_router = APIRouter(prefix='/api/master-admin',
                         dependencies=[Depends(current_admin)])
public_router = APIRouter(prefix='/api/downloads')


class ConfirmBody(Model):
    kind: StrictStr
    provenance_url: StrictStr | None = None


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


def _application_roots():
    """Code, static and executable trees: never a destination for upload bytes."""
    package = Path(__file__).resolve().parent
    roots = {package, package.parent, package.parent.parent}
    static = os.environ.get('VS_MASTER_STATIC_DIR')
    if static and Path(static).is_absolute():
        roots.add(Path(static).resolve())
    else:
        # A missing (or relative) override must not silently open the shipped
        # UI next to the source or installed package.
        roots.update({package.parent / 'ui', package.parent.parent / 'ui'})
    prefix = getattr(sys, 'prefix', '')
    if prefix:
        executable = Path(prefix).resolve()
        if executable.name in ('.venv', 'venv') or 'vs-master' in executable.parts:
            roots.add(executable)
            if executable.name in ('.venv', 'venv'):
                roots.add(executable.parent)  # install root holding the venv
    # Never exclude the filesystem root itself.
    return {root for root in roots if root != root.parent}


def storage_root():
    """Return the explicitly configured private byte root, or fail closed."""
    configured = os.environ.get('VS_MASTER_UPLOAD_DIR')
    # Check the value BEFORE resolve(): resolve() always returns an absolute
    # path, so a relative setting would otherwise be anchored to the CWD.
    if not configured or not Path(configured).is_absolute():
        raise APIError(503, 'upload.storage_unconfigured')
    root = Path(configured).resolve()
    for candidate in _application_roots():
        if root == candidate or root.is_relative_to(candidate):
            raise APIError(503, 'upload.storage_unconfigured')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return root


def stored_path(root, kind, key):
    """Resolve an internally generated storage key without traversal/symlinks."""
    if kind not in ('releases', 'images') or not isinstance(key, str) \
            or not SAFE_KEY.fullmatch(key) or '..' in key:
        raise APIError(404, 'download.not_found')
    directory = (root / kind).resolve()
    candidate = directory / key
    if candidate.parent != directory:
        raise APIError(404, 'download.not_found')
    try:
        info = candidate.lstat()
    except OSError:
        raise APIError(404, 'download.not_found') from None
    if not stat.S_ISREG(info.st_mode):
        raise APIError(404, 'download.not_found')
    return candidate


def safe_filename(value, allowed_suffixes):
    if not isinstance(value, str) or not SAFE_NAME.fullmatch(value):
        raise APIError(400, 'release.filename_invalid')
    lowered = value.lower()
    suffix = 'tar.gz' if lowered.endswith('.tar.gz') else \
        ('.' + lowered.rsplit('.', 1)[1] if '.' in lowered else '')
    if suffix.lstrip('.') not in allowed_suffixes:
        raise APIError(400, 'release.filename_invalid')
    return value, suffix.lstrip('.')


def safe_version(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise APIError(400, 'release.version_invalid')
    return value


def safe_url(value, code):
    if value is None or value == '':
        return None
    # Public trust references must be HTTPS: an http provenance link could be
    # tampered with in transit and would defeat the operator's manual check.
    if not isinstance(value, str) or len(value) > 2048 \
            or not value.lower().startswith('https://'):
        raise APIError(400, code)
    # No credentials, whitespace or control characters in a public reference.
    if any(character.isspace() or ord(character) < 32 for character in value):
        raise APIError(400, code)
    if '@' in value.split('://', 1)[1].split('/', 1)[0]:
        raise APIError(400, code)
    return value


def _head(path, length):
    with path.open('rb') as handle:
        return handle.read(length)


def _tail(path, length):
    size = path.stat().st_size
    with path.open('rb') as handle:
        handle.seek(max(0, size - length))
        return handle.read()


def validate_installer_content(path, platform, suffix):
    """Check content, never the caller's MIME type or extension alone."""
    if suffix not in PLATFORM_FORMATS.get(platform, frozenset()):
        raise APIError(415, 'release.format_not_allowed')
    head = _head(path, 4096)
    if suffix == 'apk':
        if head[:4] not in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
            raise APIError(415, 'release.format_not_allowed')
        tail = _tail(path, 262144)
        if b'AndroidManifest.xml' not in tail or b'classes.dex' not in tail:
            raise APIError(415, 'release.format_not_allowed')
        # Heuristic only: reject obvious unsigned/debug APKs. A real signature
        # check and build provenance remain the operator's manual duty (D13).
        signed = (b'APK Sig Block 42' in tail or
                  (b'META-INF/' in tail and any(
                      marker in tail for marker in (b'.RSA', b'.EC', b'.DSA'))))
        if not signed:
            raise APIError(415, 'release.unsigned_apk')
        return
    if suffix == 'msi':
        if head[:8] != b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            raise APIError(415, 'release.format_not_allowed')
        return
    if suffix == 'exe':
        if head[:2] != b'MZ' or len(head) < 64:
            raise APIError(415, 'release.format_not_allowed')
        offset = struct.unpack_from('<I', head, 0x3c)[0]
        if offset + 4 > len(head) or head[offset:offset + 4] != b'PE\x00\x00':
            raise APIError(415, 'release.format_not_allowed')
        return
    if suffix == 'deb':
        if head[:8] != b'!<arch>\n' or b'debian-binary' not in head:
            raise APIError(415, 'release.format_not_allowed')
        return
    if suffix == 'appimage':
        if head[:4] != b'\x7fELF' or head[8:11] != b'AI\x02':
            raise APIError(415, 'release.format_not_allowed')
        return
    if suffix == 'tar.gz':
        if head[:3] != b'\x1f\x8b\x08':
            raise APIError(415, 'release.format_not_allowed')
        try:
            block = gzip.GzipFile(fileobj=io.BytesIO(head)).read(512)
        except (OSError, EOFError, zlib.error, struct.error):
            raise APIError(415, 'release.format_not_allowed') from None
        if b'ustar' not in block[257:263]:
            raise APIError(415, 'release.format_not_allowed')
        return
    if suffix == 'dmg':
        tail = _tail(path, 512)
        if not (tail[:4] == b'koly' or tail[508:512] == b'koly'):
            raise APIError(415, 'release.format_not_allowed')
        return
    raise APIError(415, 'release.format_not_allowed')


def validate_image_content(path, suffix):
    """Decode with Pillow: extension and MIME are never trusted."""
    expected = IMAGE_FORMATS.get('.' + suffix)
    if expected is None:
        raise APIError(415, 'image.format_not_allowed')
    try:
        with Image.open(path) as image:
            actual = image.format
            if actual != expected[0]:
                raise APIError(415, 'image.format_not_allowed')
            image.verify()
        with Image.open(path) as image:
            width, height = image.size
    except APIError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError,
            Image.DecompressionBombError):
        raise APIError(415, 'image.format_not_allowed') from None
    if width < 1 or height < 1:
        raise APIError(415, 'image.format_not_allowed')
    return expected[1], width, height


async def receive_limited(request, destination, limit):
    """Stream a raw body to disk, hashing as we go and removing partials."""
    declared = request.headers.get('content-length')
    if declared is not None:
        try:
            if int(declared) > limit:
                raise APIError(413, 'upload.too_large')
        except ValueError:
            raise APIError(400, 'upload.invalid_length') from None
    digest = hashlib.sha256()
    total = 0
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            async for chunk in request.stream():
                total += len(chunk)
                if total > limit:
                    raise APIError(413, 'upload.too_large')
                digest.update(chunk)
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(destination)
        except OSError:
            pass
        raise
    return total, digest.hexdigest()


def new_staging(root, suffix):
    directory = root / 'staging'
    directory.mkdir(mode=0o700, exist_ok=True)
    return directory / (uuid.uuid4().hex + '.' + suffix + '.part')


def finalize(root, kind, staging, *, suffix, db, build_row):
    """Move bytes atomically into the private tree, then persist metadata."""
    final = root / kind / (uuid.uuid4().hex + '.' + suffix)
    (root / kind).mkdir(mode=0o700, exist_ok=True)
    try:
        os.replace(staging, final)
        row = build_row(final.name)
        db.add(row)
        db.commit()
        return row, final
    except BaseException:
        db.rollback()
        try:
            final.unlink()
        except OSError:
            pass
        raise


def _download_headers(filename, sha256):
    return {
        **PUBLIC_HEADERS,
        'X-Release-SHA256': sha256,
        'Content-Disposition': f'attachment; filename="{filename}"',
    }


@admin_router.post('/releases', status_code=201)
async def upload_release(request: Request, platform: str, version: str, filename: str,
                         github_url: str | None = None,
                         db: Session = Depends(get_db)):
    if platform not in PLATFORM_FORMATS:
        raise APIError(400, 'release.platform_invalid')
    version = safe_version(version)
    filename, suffix = safe_filename(filename, PLATFORM_FORMATS[platform])
    github_url = safe_url(github_url, 'release.github_url_invalid')
    root = storage_root()
    staging = new_staging(root, suffix)
    try:
        size, digest = await receive_limited(request, staging,
                                             MAX_INSTALLER_BYTES)
        validate_installer_content(staging, platform, suffix)
        at = timestamp(request)

        def build_row(key):
            return DownloadRelease(
                platform=platform, version=version, filename=filename,
                storage_key=key, media_type='application/octet-stream',
                size_bytes=size, sha256=digest, github_url=github_url,
                created_at=at, created_by='admin')

        row, _ = finalize(root, 'releases', staging, suffix=suffix,
                          db=db, build_row=build_row)
        audit(db, 'release.upload', f'release#{row.id} {platform} {version}', at)
        db.commit()
    finally:
        try:
            staging.unlink()
        except OSError:
            pass
    return release_view(row, published=False)


def release_view(row, *, published):
    return {
        'id': row.id,
        'platform': row.platform,
        'version': row.version,
        'filename': row.filename,
        'size_bytes': row.size_bytes,
        'sha256': row.sha256,
        'github_url': row.github_url,
        'provenance_url': row.provenance_url,
        'status': 'published' if published else 'draft',
        'test_confirmed': row.tested_at is not None,
        'signature_confirmed': row.signature_at is not None,
        'created_at': row.created_at.isoformat(),
    }


@admin_router.get('/releases')
def list_releases(db: Session = Depends(get_db)):
    pointers = {row.platform: row for row in db.scalars(select(DownloadPlatform))}
    result = []
    for row in db.scalars(select(DownloadRelease).order_by(DownloadRelease.id)):
        pointer = pointers.get(row.platform)
        published = bool(pointer and row.id in (
            pointer.current_release_id, pointer.previous_release_id))
        result.append(release_view(row, published=published))
    return result


@admin_router.post('/releases/{release_id}/confirm')
def confirm_release(release_id: int, body: ConfirmBody, request: Request,
                    db: Session = Depends(get_db)):
    begin_write(db)
    row = db.get(DownloadRelease, release_id)
    if row is None:
        raise APIError(404, 'release.not_found')
    at = timestamp(request)
    if body.kind == 'testing':
        row.tested_by = 'admin'
        row.tested_at = at
        audit(db, 'release.test.confirm', f'release#{release_id}', at)
    elif body.kind == 'signature':
        provenance = safe_url(body.provenance_url or row.provenance_url,
                              'release.provenance_invalid')
        if provenance is None:
            raise APIError(422, 'release.provenance_required')
        row.provenance_url = provenance
        row.signature_by = 'admin'
        row.signature_at = at
        audit(db, 'release.signature.confirm', f'release#{release_id}', at)
    else:
        raise APIError(422, 'release.confirmation_kind_invalid')
    db.commit()
    return release_view(row, published=False)


@admin_router.post('/releases/{release_id}/publish')
def publish_release(release_id: int, request: Request,
                    db: Session = Depends(get_db)):
    begin_write(db)
    row = db.get(DownloadRelease, release_id)
    if row is None:
        raise APIError(404, 'release.not_found')
    if row.tested_at is None or row.signature_at is None or not row.provenance_url:
        raise APIError(409, 'release.confirmations_missing')
    pointer = db.get(DownloadPlatform, row.platform)
    if pointer is not None and pointer.current_release_id == release_id:
        raise APIError(409, 'release.already_current')
    if pointer is not None and pointer.previous_release_id == release_id:
        raise APIError(409, 'release.already_previous')
    at = timestamp(request)
    if pointer is None:
        pointer = DownloadPlatform(platform=row.platform,
                                   current_release_id=release_id,
                                   previous_release_id=None)
        db.add(pointer)
    else:
        pointer.previous_release_id = pointer.current_release_id
        pointer.current_release_id = release_id
    audit(db, 'release.publish', f'release#{release_id}', at)
    db.commit()
    count = 1 + int(pointer.previous_release_id is not None)
    return {'platform': row.platform, 'release_id': release_id,
            'published_count': count}


@public_router.get('')
def list_published(db: Session = Depends(get_db)):
    """Public listing: only the current and previous release of each platform."""
    rows = []
    for pointer in db.scalars(select(DownloadPlatform).order_by(
            DownloadPlatform.platform)):
        ids = [identifier for identifier in (
            pointer.current_release_id, pointer.previous_release_id)
            if identifier is not None]
        for release in db.scalars(select(DownloadRelease).where(
                DownloadRelease.id.in_(ids))):
            rows.append((pointer.platform, release))
    result = {}
    for platform, release in rows:
        result.setdefault(platform, []).append({
            'id': release.id,
            'platform': platform,
            'version': release.version,
            'filename': release.filename,
            'size_bytes': release.size_bytes,
            'sha256': release.sha256,
            'github_url': release.github_url,
            'provenance_url': release.provenance_url,
        })
    for values in result.values():
        values.sort(key=lambda item: item['id'], reverse=True)
    return result


@public_router.get('/releases/{release_id}')
def download_release(release_id: int, request: Request,
                     db: Session = Depends(get_db)):
    row = db.get(DownloadRelease, release_id)
    pointer = None if row is None else db.get(DownloadPlatform, row.platform)
    if pointer is None or release_id not in (
            pointer.current_release_id, pointer.previous_release_id):
        raise APIError(404, 'download.not_found')
    path = stored_path(storage_root(), 'releases', row.storage_key)
    return FileResponse(path, media_type='application/octet-stream',
                        filename=row.filename,
                        headers=_download_headers(row.filename, row.sha256))


@admin_router.post('/images', status_code=201)
async def upload_image(request: Request, filename: str,
                       db: Session = Depends(get_db)):
    filename, suffix = safe_filename(
        filename, {key.lstrip('.') for key in IMAGE_FORMATS})
    root = storage_root()
    staging = new_staging(root, suffix)
    try:
        size, digest = await receive_limited(request, staging, MAX_IMAGE_BYTES)
        media_type, width, height = validate_image_content(staging, suffix)
        at = timestamp(request)

        def build_row(key):
            return MediaImage(filename=filename, storage_key=key,
                              media_type=media_type, size_bytes=size,
                              sha256=digest, width=width, height=height,
                              created_at=at, created_by='admin')

        row, _ = finalize(root, 'images', staging, suffix=suffix,
                          db=db, build_row=build_row)
        audit(db, 'image.upload', f'image#{row.id}', at)
        db.commit()
    finally:
        try:
            staging.unlink()
        except OSError:
            pass
    return {'id': row.id, 'filename': row.filename, 'media_type': row.media_type,
            'size_bytes': row.size_bytes, 'sha256': row.sha256,
            'width': row.width, 'height': row.height,
            'published_at': row.published_at.isoformat() if row.published_at else None}


@admin_router.post('/images/{image_id}/publish')
def publish_image(image_id: int, request: Request,
                  db: Session = Depends(get_db)):
    begin_write(db)
    row = db.get(MediaImage, image_id)
    if row is None:
        raise APIError(404, 'image.not_found')
    at = timestamp(request)
    row.published_at = at
    audit(db, 'image.publish', f'image#{image_id}', at)
    db.commit()
    return {'id': image_id, 'published_at': at.isoformat()}


@admin_router.post('/images/{image_id}/unpublish', status_code=204)
def unpublish_image(image_id: int, request: Request,
                    db: Session = Depends(get_db)):
    begin_write(db)
    row = db.get(MediaImage, image_id)
    if row is None:
        raise APIError(404, 'image.not_found')
    at = timestamp(request)
    row.published_at = None
    audit(db, 'image.unpublish', f'image#{image_id}', at)
    db.commit()


@public_router.get('/images/{image_id}')
def download_image(image_id: int, db: Session = Depends(get_db)):
    row = db.get(MediaImage, image_id)
    if row is None or row.published_at is None:
        raise APIError(404, 'download.not_found')
    path = stored_path(storage_root(), 'images', row.storage_key)
    return FileResponse(path, media_type=row.media_type,
                        headers={**PUBLIC_HEADERS,
                                 'Content-Disposition':
                                     f'inline; filename="{row.filename}"',
                                 'X-Image-SHA256': row.sha256})
