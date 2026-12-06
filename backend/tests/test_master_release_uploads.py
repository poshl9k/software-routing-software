"""S3b: safe manual release/image uploads and atomic publication (backend only).

Every request goes through the real host-role gate, Origin middleware, admin
session and SQLite master database. Uploads consume a raw binary body streamed
in bounded chunks; no multipart dependency and no static/executable writes.
"""
import gzip
import hashlib
import io
import json
import os
import zipfile

import pytest
from httpx import ASGITransport, AsyncClient
from PIL import Image

from vs_master import downloads
from vs_master.app import create_master_app
from vs_master.models import Base, make_engine

pytestmark = pytest.mark.anyio

HOSTS = {
    'vell-serv.xyz': 'public',
    'my.vell-serv.xyz': 'portal',
    'admin.vell-serv.xyz': 'admin',
}
PASSWORD = 'release-upload-test-password'
ADMIN = 'admin.vell-serv.xyz'
PUBLIC = 'vell-serv.xyz'
PORTAL = 'my.vell-serv.xyz'
COOKIE = 'vs_master_session'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
async def upload_app(monkeypatch, tmp_path):
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    root = tmp_path / 'private-uploads'
    root.mkdir()
    monkeypatch.setenv('VS_MASTER_UPLOAD_DIR', str(root))
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine)
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://vell-serv.xyz') as client:
        yield client, app, root
    engine.dispose()


def headers(host, *, token=None, origin=None, extra=None):
    result = {'Host': host}
    if token:
        result['Cookie'] = f'{COOKIE}={token}'
    if origin:
        result['Origin'] = origin
    result.update(extra or {})
    return result


async def call(client, host, method, path, *, token=None, origin=None,
               extra=None, json_body=None, content=None):
    kwargs = {}
    if json_body is not None:
        kwargs['json'] = json_body
    if content is not None:
        kwargs['content'] = content
    return await client.request(method, path, headers=headers(
        host, token=token, origin=origin, extra=extra), **kwargs)


async def login(client):
    setup = await call(client, ADMIN, 'POST', '/api/admin/setup',
                       json_body={'password': PASSWORD})
    assert setup.status_code == 201, setup.text
    response = await call(client, ADMIN, 'POST', '/api/admin/login',
                          json_body={'username': 'admin', 'password': PASSWORD})
    assert response.status_code == 200, response.text
    token = response.cookies.get(COOKIE)
    client.cookies.clear()
    return token


def error_code(response):
    body = response.json()
    return body.get('code') or (body.get('error') or {}).get('code')


def files_in(path):
    return list(path.iterdir()) if path.exists() else []


def apk_bytes(signed=True):
    """Minimal APK-shaped ZIP: AndroidManifest.xml, dex, optional signature."""
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        archive.writestr('AndroidManifest.xml', b'\x03\x00\x08\x00binary-manifest')
        archive.writestr('classes.dex', b'dex\n035\x00')
        if signed:
            archive.writestr('META-INF/CERT.RSA', b'signature-material')
    return output.getvalue()


def png_bytes():
    output = io.BytesIO()
    Image.new('RGB', (4, 3), 'blue').save(output, format='PNG')
    return output.getvalue()


async def upload_release(client, token, payload, *, version, platform='android',
                         filename=None, content_type='text/plain', host=ADMIN):
    filename = filename or f'vell-client-{version}.apk'
    return await call(
        client, host, 'POST',
        f'/api/master-admin/releases?platform={platform}&version={version}&filename={filename}',
        token=token, origin=f'https://{ADMIN}',
        extra={'Content-Type': content_type}, content=payload)


async def confirm(client, token, release_id, kind, *, provenance_url=None):
    body = {'kind': kind}
    if provenance_url is not None:
        body['provenance_url'] = provenance_url
    return await call(client, ADMIN, 'POST',
                      f'/api/master-admin/releases/{release_id}/confirm',
                      token=token, origin=f'https://{ADMIN}', json_body=body)


async def publish_release(client, token, release_id):
    return await call(client, ADMIN, 'POST',
                      f'/api/master-admin/releases/{release_id}/publish',
                      token=token, origin=f'https://{ADMIN}')


async def prepare_release(client, token, payload, version, **kwargs):
    created = await upload_release(client, token, payload, version=version, **kwargs)
    assert created.status_code == 201, created.text
    release_id = created.json()['id']
    for kind, extra in (('testing', {}),
                        ('signature', {'provenance_url':
                                       f'https://github.example.test/vell-client/releases/{version}'})):
        result = await confirm(client, token, release_id, kind, **extra)
        assert result.status_code == 200, result.text
    return release_id


async def test_release_draft_confirmations_atomic_publish_and_two_visible_versions(upload_app):
    client, _, root = upload_app
    token = await login(client)
    first = apk_bytes()
    release_id = await prepare_release(client, token, first, '1.0.0')

    created = await call(client, ADMIN, 'GET', '/api/master-admin/releases', token=token)
    assert created.status_code == 200, created.text
    assert created.json()[0]['status'] == 'draft'
    assert created.json()[0]['sha256'] == hashlib.sha256(first).hexdigest()

    listing = await call(client, PUBLIC, 'GET', '/api/downloads')
    assert listing.status_code == 200, listing.text
    assert listing.json() == {}
    draft = await call(client, PUBLIC, 'GET', f'/api/downloads/releases/{release_id}')
    assert draft.status_code == 404, draft.text

    published = await publish_release(client, token, release_id)
    assert published.status_code == 200, published.text
    assert published.json() == {'platform': 'android', 'release_id': release_id,
                                'published_count': 1}

    listing = await call(client, PUBLIC, 'GET', '/api/downloads')
    assert listing.status_code == 200, listing.text
    assert [item['version'] for item in listing.json()['android']] == ['1.0.0']
    item = listing.json()['android'][0]
    assert item['sha256'] == hashlib.sha256(first).hexdigest()
    assert item['provenance_url'].startswith('https://github.example.test/')
    assert 'tested_at' not in item  # internal confirmation identity is not public

    downloaded = await call(client, PUBLIC, 'GET', f'/api/downloads/releases/{release_id}')
    assert downloaded.status_code == 200, downloaded.text
    assert downloaded.content == first
    assert downloaded.headers['content-type'].startswith('application/octet-stream')
    assert downloaded.headers['content-disposition'] == (
        'attachment; filename="vell-client-1.0.0.apk"')
    assert downloaded.headers['x-content-type-options'] == 'nosniff'
    assert downloaded.headers['x-release-sha256'] == hashlib.sha256(first).hexdigest()
    assert downloaded.headers['cache-control'] == 'no-store'

    second_id = await prepare_release(client, token, apk_bytes(), '1.1.0')
    second_publish = await publish_release(client, token, second_id)
    assert second_publish.status_code == 200, second_publish.text
    listing = await call(client, PUBLIC, 'GET', '/api/downloads')
    assert [item['version'] for item in listing.json()['android']] == ['1.1.0', '1.0.0']
    assert (await call(client, PUBLIC, 'GET',
                       f'/api/downloads/releases/{release_id}')).status_code == 200

    third_id = await prepare_release(client, token, apk_bytes(), '1.2.0')
    assert (await publish_release(client, token, third_id)).status_code == 200
    listing = await call(client, PUBLIC, 'GET', '/api/downloads')
    assert [item['version'] for item in listing.json()['android']] == ['1.2.0', '1.1.0']
    old = await call(client, PUBLIC, 'GET', f'/api/downloads/releases/{release_id}')
    assert old.status_code == 404, old.text
    # Older files remain on disk: visibility is a pointer change, not deletion.
    stored = [path.name for path in (root / 'releases').iterdir()]
    assert len(stored) == 3, stored


async def test_publish_requires_explicit_testing_and_signature_provenance(upload_app):
    client, _, _ = upload_app
    token = await login(client)
    payload = apk_bytes()
    created = await upload_release(client, token, payload, version='2.0.0')
    assert created.status_code == 201, created.text
    release_id = created.json()['id']

    blocked = await publish_release(client, token, release_id)
    assert blocked.status_code == 409, blocked.text
    assert error_code(blocked) == 'release.confirmations_missing'

    tested = await confirm(client, token, release_id, 'testing')
    assert tested.status_code == 200, tested.text
    still_blocked = await publish_release(client, token, release_id)
    assert error_code(still_blocked) == 'release.confirmations_missing'

    bad_signature = await confirm(client, token, release_id, 'signature')
    assert bad_signature.status_code == 422, bad_signature.text
    signed = await confirm(client, token, release_id, 'signature',
                           provenance_url='https://github.example.test/release')
    assert signed.status_code == 200, signed.text
    assert (await publish_release(client, token, release_id)).status_code == 200

    # A hash alone is not a signature: the server never claims provenance from
    # the digest, and a second publish of the same release is a conflict.
    duplicate = await publish_release(client, token, release_id)
    assert duplicate.status_code == 409, duplicate.text
    assert error_code(duplicate) == 'release.already_current'


async def test_stream_limit_format_and_content_validation_leave_no_partial_files(upload_app,
                                                                                 monkeypatch):
    client, _, root = upload_app
    token = await login(client)
    monkeypatch.setattr(downloads, 'MAX_INSTALLER_BYTES', 256)
    monkeypatch.setattr(downloads, 'MAX_IMAGE_BYTES', 256)

    too_large = await upload_release(client, token, apk_bytes(), version='9.9.9')
    assert too_large.status_code == 413, too_large.text
    assert error_code(too_large) == 'upload.too_large'
    assert files_in(root / 'releases') == []
    assert files_in(root / 'staging') == []

    # Declared MIME is ignored: a PNG with .apk and image/png cannot become an
    # Android release, and SVG/HTML cannot become an image.
    disguised = await upload_release(client, token, png_bytes(), version='3.0.0',
                                     content_type='image/png')
    assert disguised.status_code == 415, disguised.text
    assert error_code(disguised) == 'release.format_not_allowed'
    assert files_in(root / 'staging') == []
    assert files_in(root / 'releases') == []

    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    image = await call(client, ADMIN, 'POST',
                       '/api/master-admin/images?filename=bad.png',
                       token=token, content=svg,
                       extra={'Content-Type': 'image/png'})
    assert image.status_code == 415, image.text
    assert error_code(image) == 'image.format_not_allowed'
    assert files_in(root / 'staging') == []
    assert files_in(root / 'images') == []

    traversal = await upload_release(client, token, apk_bytes(), version='4.0.0',
                                     filename='../../evil.apk')
    assert traversal.status_code == 400, traversal.text
    assert error_code(traversal) == 'release.filename_invalid'

    good = await call(client, ADMIN, 'POST', '/api/master-admin/images?filename=photo.png',
                      token=token, content=png_bytes(),
                      extra={'Content-Type': 'image/png'})
    assert good.status_code == 201, good.text
    image_id = good.json()['id']
    assert good.json()['media_type'] == 'image/png'
    assert good.json()['sha256'] == hashlib.sha256(png_bytes()).hexdigest()

    draft_image = await call(client, PUBLIC, 'GET', f'/api/downloads/images/{image_id}')
    assert draft_image.status_code == 404, draft_image.text
    published_image = await call(client, ADMIN, 'POST',
                                 f'/api/master-admin/images/{image_id}/publish', token=token)
    assert published_image.status_code == 200, published_image.text
    public = await call(client, PUBLIC, 'GET', f'/api/downloads/images/{image_id}')
    assert public.status_code == 200, public.text
    assert public.content == png_bytes()
    assert public.headers['content-type'] == 'image/png'
    assert public.headers['x-content-type-options'] == 'nosniff'
    assert public.headers['content-security-policy'] == "default-src 'none'; sandbox"
    assert 'attachment' not in public.headers.get('content-disposition', '')

    revoked = await call(client, ADMIN, 'POST',
                         f'/api/master-admin/images/{image_id}/unpublish', token=token)
    assert revoked.status_code == 204, revoked.text
    assert (await call(client, PUBLIC, 'GET', f'/api/downloads/images/{image_id}')).status_code == 404


async def test_upload_is_admin_only_and_storage_root_is_explicit(upload_app, monkeypatch):
    client, _, root = upload_app
    payload = apk_bytes()
    from_public = await upload_release(client, None, payload, version='5.0.0',
                                       host=PUBLIC)
    assert from_public.status_code == 404, (from_public.status_code, from_public.text)
    assert error_code(from_public) == 'host.route_not_allowed'
    from_admin_no_session = await call(
        client, ADMIN, 'POST',
        '/api/master-admin/releases?platform=android&version=5.0.0&filename=vell.apk',
        content=payload)
    assert from_admin_no_session.status_code == 401, from_admin_no_session.text
    public_on_admin = await call(client, ADMIN, 'GET', '/api/downloads')
    assert public_on_admin.status_code == 404
    assert error_code(public_on_admin) == 'host.route_not_allowed'
    public_on_portal = await call(client, PORTAL, 'GET', '/api/downloads')
    assert public_on_portal.status_code == 404
    assert error_code(public_on_portal) == 'host.route_not_allowed'

    monkeypatch.delenv('VS_MASTER_UPLOAD_DIR')
    token = await login(client)
    unconfigured = await upload_release(client, token, payload, version='5.0.0')
    assert unconfigured.status_code == 503, unconfigured.text
    assert error_code(unconfigured) == 'upload.storage_unconfigured'
    assert list(root.iterdir()) == []


async def test_stored_path_rejects_traversal_and_symlinks(upload_app):
    client, _, root = upload_app
    outside = root.parent / 'outside.txt'
    outside.write_text('do not serve', encoding='utf-8')
    (root / 'releases').mkdir(exist_ok=True)
    os.symlink(outside, root / 'releases' / 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.apk')
    with pytest.raises(Exception):
        downloads.stored_path(root, 'releases',
                              'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.apk')
    with pytest.raises(Exception):
        downloads.stored_path(root, 'releases', '../../outside.txt')


def test_installer_content_allowlist_matches_actual_client_formats(tmp_path):
    """Each declared platform format is checked from bytes, not from MIME."""
    from vs_router.api.errors import APIError

    def put(name, data):
        path = tmp_path / name
        path.write_bytes(data)
        return path

    pe = bytearray(64)
    pe[:2] = b'MZ'
    pe[0x3c:0x40] = (0x40).to_bytes(4, 'little')
    pe[0x40:0x44] = b'PE\x00\x00'
    cases = [
        ('a.exe', 'windows', 'exe', bytes(pe)),
        ('a.msi', 'windows', 'msi',
         b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + bytes(64)),
        ('a.deb', 'linux', 'deb', b'!<arch>\n' + b'debian-binary' + bytes(100)),
        ('a.AppImage', 'linux', 'appimage', b'\x7fELF\x02\x01\x01\x01AI\x02' + bytes(64)),
        ('a.tar.gz', 'linux', 'tar.gz',
         gzip.compress(bytes(257) + b'ustar' + bytes(250))),
        ('a.dmg', 'darwin', 'dmg', bytes(508) + b'koly'),
    ]
    for name, platform, suffix, data in cases:
        downloads.validate_installer_content(put(name, data), platform, suffix)

    wrong = put('wrong.apk', b'MZ' + bytes(62))
    with pytest.raises(APIError) as error:
        downloads.validate_installer_content(wrong, 'android', 'apk')
    assert error.value.status == 415

    cross_platform = put('cross.exe', bytes(pe))
    with pytest.raises(APIError):
        downloads.validate_installer_content(cross_platform, 'android', 'exe')


async def test_malformed_gzip_archive_is_415_and_leaves_no_partials(upload_app):
    client, _, root = upload_app
    token = await login(client)
    # These bodies carry the expected gzip magic but no complete deflate
    # stream: gzip.GzipFile.read() raises EOFError/zlib.error instead of an
    # APIError unless the format validator catches decoder failures.
    for payload in (b'\x1f\x8b\x08',
                    b'\x1f\x8b\x08\x00' + b'\x00' * 12):
        response = await call(
            client, ADMIN, 'POST',
            '/api/master-admin/releases?platform=linux&version=9.0.1&filename=broken.tar.gz',
            token=token, origin=f'https://{ADMIN}', content=payload)
        assert response.status_code == 415, response.text
        assert error_code(response) == 'release.format_not_allowed'
        assert files_in(root / 'staging') == []
        assert files_in(root / 'releases') == []


async def test_receive_limited_enforces_stream_bound_without_content_length(tmp_path):
    class FakeRequest:
        headers = {}

        async def stream(self):
            yield b'a' * 200
            yield b'b' * 200

    destination = tmp_path / 'chunked.part'
    from vs_router.api.errors import APIError

    with pytest.raises(APIError) as error:
        await downloads.receive_limited(FakeRequest(), destination, 256)
    assert error.value.status == 413
    assert error.value.code == 'upload.too_large'
    assert not destination.exists()



def _fake_app_layout(tmp_path, monkeypatch):
    """Disposable source/static/executable layout in the deployed shape."""
    from types import SimpleNamespace

    install = tmp_path / 'srv' / 'vs-master-app'
    package = install / 'src' / 'vs_master'
    package.mkdir(parents=True)
    monkeypatch.setattr(downloads, '__file__', str(package / 'downloads.py'))
    # Dedicated venv, as in /opt/vs-master/venv on the installed master.
    monkeypatch.setattr(downloads, 'sys',
                        SimpleNamespace(prefix=str(install / 'venv')),
                        raising=False)
    monkeypatch.delenv('VS_MASTER_STATIC_DIR', raising=False)
    return install, package


def test_storage_root_requires_absolute_configured_path(tmp_path, monkeypatch):
    """A relative path must fail before resolve() anchors it to the CWD."""
    from vs_router.api.errors import APIError

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('VS_MASTER_UPLOAD_DIR', 'private/uploads')
    with pytest.raises(APIError) as error:
        downloads.storage_root()
    assert error.value.status == 503
    assert error.value.code == 'upload.storage_unconfigured'
    assert not (tmp_path / 'private').exists()


def test_storage_root_excludes_source_static_and_exec_without_static_env(
        tmp_path, monkeypatch):
    """Missing VS_MASTER_STATIC_DIR must not open the app tree for uploads."""
    from vs_router.api.errors import APIError

    install, package = _fake_app_layout(tmp_path, monkeypatch)
    for candidate in (package, package.parent, install / 'ui',
                      install / 'venv', install):
        target = candidate / 'uploads'
        monkeypatch.setenv('VS_MASTER_UPLOAD_DIR', str(target))
        with pytest.raises(APIError) as error:
            downloads.storage_root()
        assert error.value.status == 503
        assert error.value.code == 'upload.storage_unconfigured'
        assert not target.exists(), f'created uploads inside {candidate}'


def test_storage_root_excludes_configured_static_but_allows_private_vs_master(
        tmp_path, monkeypatch):
    """A /var/lib/vs-master style data dir is legitimate; static is not."""
    from vs_router.api.errors import APIError

    install, package = _fake_app_layout(tmp_path, monkeypatch)
    static = tmp_path / 'var' / 'lib' / 'vs-router' / 'master' / 'ui'
    monkeypatch.setenv('VS_MASTER_STATIC_DIR', str(static))
    inside = static / 'uploads'
    monkeypatch.setenv('VS_MASTER_UPLOAD_DIR', str(inside))
    with pytest.raises(APIError) as error:
        downloads.storage_root()
    assert error.value.code == 'upload.storage_unconfigured'
    assert not inside.exists()

    private = tmp_path / 'var' / 'lib' / 'vs-master' / 'uploads'
    monkeypatch.setenv('VS_MASTER_UPLOAD_DIR', str(private))
    assert downloads.storage_root() == private.resolve()
    assert private.is_dir()
