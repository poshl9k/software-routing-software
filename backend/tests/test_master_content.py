"""S3a: news/wiki content lifecycle over the real gated master ASGI app.

Every request goes through the host-role gate, Origin/CSRF middleware, the admin
session dependency and the real SQLite master database. No renderer, uploads or
UI are involved: this slice only proves the Markdown storage contract, immutable
numbered revisions, the atomic published pointer and public isolation.
"""
import json

import pytest
from httpx import ASGITransport, AsyncClient

from vs_master.app import create_master_app
from vs_master.models import Base, make_engine

pytestmark = pytest.mark.anyio

HOSTS = {
    'vell-serv.xyz': 'public',
    'my.vell-serv.xyz': 'portal',
    'admin.vell-serv.xyz': 'admin',
}
PASSWORD = 'content-test-password'
ADMIN = 'admin.vell-serv.xyz'
PUBLIC = 'vell-serv.xyz'
PORTAL = 'my.vell-serv.xyz'
COOKIE = 'vs_master_session'


@pytest.fixture
def anyio_backend():
    return 'asyncio'


@pytest.fixture
async def content_app(monkeypatch):
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine)
    async with AsyncClient(transport=ASGITransport(app=app), base_url='https://vell-serv.xyz') as client:
        yield client, app
    engine.dispose()


def headers(host, *, token=None, origin=None, extra=None):
    result = {'Host': host}
    if token:
        result['Cookie'] = f'{COOKIE}={token}'
    if origin:
        result['Origin'] = origin
    result.update(extra or {})
    return result


async def call(client, host, method, path, *, token=None, origin=None, extra=None, json_body=None):
    return await client.request(method, path, headers=headers(
        host, token=token, origin=origin, extra=extra), json=json_body)


async def login(client):
    setup = await call(client, ADMIN, 'POST', '/api/admin/setup',
                       json_body={'password': PASSWORD})
    assert setup.status_code == 201, setup.text
    response = await call(client, ADMIN, 'POST', '/api/admin/login',
                          json_body={'username': 'admin', 'password': PASSWORD})
    assert response.status_code == 200, response.text
    token = response.cookies.get(COOKIE)
    # Every request below carries an explicit Cookie header (or none); keep the
    # client jar empty so a "no session" request really is anonymous.
    client.cookies.clear()
    return token


def error_code(response):
    body = response.json()
    if 'error' in body:
        return body['error'].get('code')
    return body.get('code')


def detail_codes(response):
    body = response.json()
    details = (body.get('error') or body).get('details', [])
    return {item.get('message') for item in details}


NEW_DOC = {
    'kind': 'news', 'slug': 'launch-day', 'title': 'Launch day',
    'body': '# Launch\n\nSee [the site](https://vell-serv.xyz) for details.\n',
}


async def test_content_draft_revisions_publish_pointer_and_unpublish(content_app):
    """Draft -> two immutable revisions -> publish -> republish -> unpublish."""
    client, _ = content_app
    token = await login(client)
    admin = HOSTS and ADMIN

    created = await call(client, admin, 'POST', '/api/master-admin/content/documents',
                         token=token, json_body=NEW_DOC)
    assert created.status_code == 201, created.text
    assert created.json() == {'slug': 'launch-day', 'kind': 'news', 'revision': 1,
                              'published_revision': None}

    # A draft is completely invisible on the public host.
    listing = await call(client, PUBLIC, 'GET', '/api/content/news')
    assert listing.status_code == 200, listing.text
    assert listing.json() == []
    draft = await call(client, PUBLIC, 'GET', '/api/content/news/launch-day')
    assert draft.status_code == 404, draft.text

    second = await call(client, admin, 'POST',
                        '/api/master-admin/content/news/launch-day/revisions',
                        token=token, json_body={'title': 'Launch day v2',
                                                'body': '# Launch v2\n\nUpdated.\n'})
    assert second.status_code == 201, second.text
    assert second.json()['revision'] == 2

    revisions = await call(client, admin, 'GET',
                           '/api/master-admin/content/news/launch-day/revisions', token=token)
    assert revisions.status_code == 200, revisions.text
    assert [item['revision'] for item in revisions.json()] == [1, 2]
    assert all('body' not in item for item in revisions.json())

    preview = await call(client, admin, 'GET',
                         '/api/master-admin/content/news/launch-day/revisions/1', token=token)
    assert preview.status_code == 200, preview.text
    assert preview.json()['title'] == 'Launch day'
    assert preview.json()['body'] == NEW_DOC['body']

    published = await call(client, admin, 'POST',
                           '/api/master-admin/content/news/launch-day/publish',
                           token=token, json_body={'revision': 2})
    assert published.status_code == 200, published.text
    assert published.json()['published_revision'] == 2
    assert published.json()['title'] == 'Launch day v2'

    public_list = await call(client, PUBLIC, 'GET', '/api/content/news')
    assert public_list.status_code == 200, public_list.text
    items = public_list.json()
    assert len(items) == 1
    assert items[0]['slug'] == 'launch-day'
    assert items[0]['revision'] == 2
    assert items[0]['title'] == 'Launch day v2'
    assert items[0]['body'] == '# Launch v2\n\nUpdated.\n'
    assert 'published_revision' not in items[0]
    detail = await call(client, PUBLIC, 'GET', '/api/content/news/launch-day')
    assert detail.status_code == 200, detail.text
    assert detail.json() == items[0]

    # Republishing an older revision is a single pointer move, not a rewrite.
    moved = await call(client, admin, 'POST',
                       '/api/master-admin/content/news/launch-day/publish',
                       token=token, json_body={'revision': 1})
    assert moved.status_code == 200, moved.text
    after = await call(client, PUBLIC, 'GET', '/api/content/news/launch-day')
    assert after.json()['revision'] == 1
    assert after.json()['title'] == 'Launch day'
    preview_still = await call(client, admin, 'GET',
                               '/api/master-admin/content/news/launch-day/revisions/2',
                               token=token)
    assert preview_still.json()['body'] == '# Launch v2\n\nUpdated.\n'

    removed = await call(client, admin, 'POST',
                         '/api/master-admin/content/news/launch-day/unpublish', token=token)
    assert removed.status_code == 204, removed.text
    assert (await call(client, PUBLIC, 'GET', '/api/content/news')).json() == []
    assert (await call(client, PUBLIC, 'GET', '/api/content/news/launch-day')).status_code == 404
    kept = await call(client, admin, 'GET',
                      '/api/master-admin/content/news/launch-day/revisions', token=token)
    assert [item['revision'] for item in kept.json()] == [1, 2]

    republished = await call(client, admin, 'POST',
                             '/api/master-admin/content/news/launch-day/publish',
                             token=token, json_body={'revision': 2})
    assert republished.status_code == 200, republished.text
    assert (await call(client, PUBLIC, 'GET', '/api/content/news/launch-day')).json()['revision'] == 2

    # Publishing a revision from another document must never retarget the pointer.
    other = dict(NEW_DOC, slug='other', kind='wiki')
    assert (await call(client, admin, 'POST', '/api/master-admin/content/documents',
                       token=token, json_body=other)).status_code == 201
    wrong = await call(client, admin, 'POST',
                       '/api/master-admin/content/wiki/other/publish',
                       token=token, json_body={'revision': 99})
    assert wrong.status_code == 404, wrong.text
    assert error_code(wrong) == 'content.revision_not_found'


async def test_public_content_is_sessionless_and_draft_isolated_by_kind(content_app):
    client, _ = content_app
    token = await login(client)
    for body in (
        {'kind': 'news', 'slug': 'draft-news', 'title': 'Draft', 'body': 'hidden'},
        {'kind': 'wiki', 'slug': 'guide', 'title': 'Guide', 'body': 'public guide'},
    ):
        response = await call(client, ADMIN, 'POST', '/api/master-admin/content/documents',
                              token=token, json_body=body)
        assert response.status_code == 201, response.text
    published = await call(client, ADMIN, 'POST',
                           '/api/master-admin/content/wiki/guide/publish',
                           token=token, json_body={'revision': 1})
    assert published.status_code == 200, published.text

    # No session cookie anywhere on the public read path.
    guide = await call(client, PUBLIC, 'GET', '/api/content/wiki/guide')
    assert guide.status_code == 200, guide.text
    assert guide.json()['body'] == 'public guide'
    assert guide.headers['cache-control'] == 'no-store'
    assert (await call(client, PORTAL, 'GET', '/api/content/wiki')).status_code == 404
    assert error_code(await call(client, PORTAL, 'GET', '/api/content/wiki')) == 'host.route_not_allowed'
    assert (await call(client, PUBLIC, 'GET', '/api/content/news')).json() == []
    assert (await call(client, PUBLIC, 'GET', '/api/content/news/draft-news')).status_code == 404
    assert (await call(client, PUBLIC, 'GET', '/api/content/wiki/does-not-exist')).status_code == 404
    unknown_kind = await call(client, PUBLIC, 'GET', '/api/content/other')
    assert unknown_kind.status_code == 404
    assert error_code(unknown_kind) == 'content.kind_not_found'

    # No public mutation surface: the route is absent, not a gate fallback.
    forged = await call(client, PUBLIC, 'POST', '/api/content/news',
                        json_body={'kind': 'news', 'slug': 'x', 'title': 'x', 'body': 'x'})
    assert forged.status_code in (404, 405), forged.text
    assert error_code(forged) != 'host.route_not_allowed'

    # Admin API cannot be reached from site/cabinet, with or without a session.
    for host in (PUBLIC, PORTAL):
        denied = await call(client, host, 'GET', '/api/master-admin/content/news', token=token)
        assert denied.status_code == 404, (host, denied.text)
        assert error_code(denied) == 'host.route_not_allowed'


async def test_markdown_contract_rejects_html_jsx_dangerous_urls_and_overposting(content_app):
    client, _ = content_app
    token = await login(client)
    endpoint = '/api/master-admin/content/documents'

    unsafe = [
        ({'body': '<script>alert(1)</script>'}, 'content.markdown_raw_html'),
        ({'body': 'text <!-- comment --> more'}, 'content.markdown_raw_html'),
        ({'body': 'a <div>block</div>'}, 'content.markdown_raw_html'),
        ({'body': 'fragment <> JSX </>'}, 'content.markdown_raw_html'),
        ({'body': '[click](javascript:alert(1))'}, 'content.markdown_dangerous_link'),
        ({'body': '[click](java&#x73;cript:alert(1))'}, 'content.markdown_dangerous_link'),
        ({'body': '[click](data:text/html;base64,PHNjcmlwdD4=)'}, 'content.markdown_dangerous_link'),
        ({'body': '[click](//evil.example/phish)'}, 'content.markdown_dangerous_link'),
        ({'body': '![pic](javascript:alert(1))'}, 'content.markdown_dangerous_image'),
        ({'body': '![pic](data:image/svg+xml;base64,PHN2Zz4=)'}, 'content.markdown_dangerous_image'),
        ({'body': '[ref]: javascript:alert(1)\n\n[ref]'}, 'content.markdown_dangerous_link'),
        ({'body': 'line\x00nul'}, 'content.markdown_unsafe_control'),
    ]
    for index, (override, expected) in enumerate(unsafe):
        body = dict(NEW_DOC, slug=f'unsafe-{index}', **override)
        response = await call(client, ADMIN, 'POST', endpoint, token=token, json_body=body)
        assert response.status_code == 422, (index, response.text)
        assert expected in detail_codes(response), (index, expected, response.text)

    invalid = [
        dict(NEW_DOC, slug='Bad_Slug'),
        dict(NEW_DOC, slug='../etc/passwd'),
        dict(NEW_DOC, slug='-leading'),
        dict(NEW_DOC, title=''),
        dict(NEW_DOC, title='t' * 201),
        dict(NEW_DOC, body='x' * 100001),
        dict(NEW_DOC, kind='video'),
        dict(NEW_DOC, published_revision=1),   # no overposting
        dict(NEW_DOC, id=7),                   # no overposting
        dict(NEW_DOC, created_by='someone'),   # no overposting
    ]
    for index, body in enumerate(invalid):
        payload = dict(body)
        if index >= 3:  # the first cases are deliberately invalid slugs
            payload['slug'] = f'invalid-{index}'
        response = await call(client, ADMIN, 'POST', endpoint,
                              token=token, json_body=payload)
        assert response.status_code == 422, (index, response.text)

    safe = dict(NEW_DOC, body=(
        '# Safe\n\n[site](https://vell-serv.xyz) and [mail](mailto:hi@vell-serv.xyz)\n\n'
        '[relative](/guide/start) and ![diagram](https://vell-serv.xyz/img/diagram.png)\n\n'
        '```js\nconst a = 1; // code fences are plain text\n```\n'))
    accepted = await call(client, ADMIN, 'POST', endpoint, token=token, json_body=safe)
    assert accepted.status_code == 201, accepted.text

    assert (await call(client, ADMIN, 'POST', endpoint, token=token, json_body=safe)).status_code == 409


async def test_markdown_parser_shape_bypasses_are_rejected(content_app):
    """Valid CommonMark shapes that a label-shaped regex would miss."""
    client, _ = content_app
    token = await login(client)
    endpoint = '/api/master-admin/content/documents'
    bypasses = [
        ('nested-bracket-label', '[a [b] c](javascript:alert(1))',
         'content.markdown_dangerous_link'),
        ('escaped-bracket-label', r'[a\]b](javascript:alert(1))',
         'content.markdown_dangerous_link'),
        ('code-span-label', '[a `]` b](javascript:alert(1))',
         'content.markdown_dangerous_link'),
        ('reference-next-line', '[ref]:\n  javascript:alert(1)\n\n[ref]',
         'content.markdown_dangerous_link'),
        ('split-scheme', '[x](java\nscript:alert(1))',
         'content.markdown_dangerous_link'),
        ('backslash-protocol-relative', r'[x](\evil.example/phish)',
         'content.markdown_dangerous_link'),
        ('mailto-reference-image',
         '[ref]: mailto:a@b.test\n\n![alt][ref]',
         'content.markdown_dangerous_image'),
    ]
    for index, (name, body, expected) in enumerate(bypasses):
        response = await call(client, ADMIN, 'POST', endpoint, token=token,
                              json_body=dict(NEW_DOC, slug=f'bypass-{index}', body=body))
        assert response.status_code == 422, (name, response.text)
        assert expected in detail_codes(response), (name, response.text)

    # The same validator guards every new revision, not only new documents.
    created = await call(client, ADMIN, 'POST', endpoint, token=token,
                         json_body=dict(NEW_DOC, slug='bypass-revision'))
    assert created.status_code == 201, created.text
    response = await call(client, ADMIN, 'POST',
                          '/api/master-admin/content/news/bypass-revision/revisions',
                          token=token,
                          json_body={'title': 'v2', 'body': '[a [b] c](data:text/html,x)'})
    assert response.status_code == 422, response.text
    assert 'content.markdown_dangerous_link' in detail_codes(response)


async def test_revision_number_recomputed_after_unique_conflict(content_app, monkeypatch):
    """A racing insert must not overwrite a committed revision or reuse its number."""
    client, _ = content_app
    token = await login(client)
    created = await call(client, ADMIN, 'POST', '/api/master-admin/content/documents',
                         token=token, json_body=dict(NEW_DOC, slug='race'))
    assert created.status_code == 201, created.text

    from vs_master import content
    from vs_master.models import ContentRevision

    captured = {}
    original_find = content.find_document
    original_stamp = content.timestamp

    def capture_find(db, kind, slug):
        captured['db'] = db
        return original_find(db, kind, slug)

    def inject_competitor(request):
        stamp = original_stamp(request)
        if not captured.get('injected'):
            captured['injected'] = True
            # Simulates another worker committing revision 2 after this request
            # already computed its number: the unique constraint must reject
            # our insert and the endpoint must retry with a fresh MAX.
            captured['db'].add(ContentRevision(slug='race', revision=2,
                                               title='other worker', body='parallel',
                                               created_at=stamp))
            captured['db'].flush()
        return stamp

    attempts = {'n': 0}

    def fake_begin(db):
        attempts['n'] += 1

    monkeypatch.setattr(content, 'find_document', capture_find)
    monkeypatch.setattr(content, 'timestamp', inject_competitor)
    monkeypatch.setattr(content, 'begin_write', fake_begin)

    response = await call(client, ADMIN, 'POST',
                          '/api/master-admin/content/news/race/revisions',
                          token=token, json_body={'title': 'v2', 'body': 'v2'})
    assert response.status_code == 201, response.text
    assert response.json()['revision'] == 2
    assert captured['injected'] is True
    assert attempts['n'] == 2  # the conflict path retried, not a lucky insert
    revisions = await call(client, ADMIN, 'GET',
                           '/api/master-admin/content/news/race/revisions', token=token)
    assert [item['revision'] for item in revisions.json()] == [1, 2]


async def test_admin_mutations_need_admin_admin_host_and_matching_origin(content_app):
    client, _ = content_app
    token = await login(client)
    create = dict(NEW_DOC, slug='guarded')

    anonymous = await call(client, ADMIN, 'POST', '/api/master-admin/content/documents',
                           json_body=create)
    assert anonymous.status_code == 401, anonymous.text
    assert error_code(anonymous) == 'auth.required'

    for host in (PUBLIC, PORTAL):
        denied = await call(client, host, 'POST', '/api/master-admin/content/documents',
                            token=token, json_body=create)
        assert denied.status_code == 404, (host, denied.text)
        assert error_code(denied) == 'host.route_not_allowed'
        assert denied.headers['cache-control'] == 'no-store'
        spoofed = await call(client, host, 'POST', '/api/master-admin/content/documents',
                             token=token, json_body=create, extra={
                                 'X-Forwarded-Host': ADMIN, 'X-Original-URL': '/api/master-admin/content/documents'})
        assert spoofed.status_code == 404, (host, spoofed.text)
        assert error_code(spoofed) == 'host.route_not_allowed'

    created = await call(client, ADMIN, 'POST', '/api/master-admin/content/documents',
                         token=token, json_body=create)
    assert created.status_code == 201, created.text

    for path, body in (
        ('/api/master-admin/content/news/guarded/revisions', {'title': 'v2', 'body': 'v2'}),
        ('/api/master-admin/content/news/guarded/publish', {'revision': 1}),
        ('/api/master-admin/content/news/guarded/unpublish', None),
    ):
        wrong_origin = await call(client, ADMIN, 'POST', path, token=token,
                                  origin='https://vell-serv.xyz', json_body=body)
        assert wrong_origin.status_code == 403, (path, wrong_origin.text)
        assert error_code(wrong_origin) == 'request.cross_origin'
        cross_site = await call(client, ADMIN, 'POST', path, token=token,
                                extra={'Sec-Fetch-Site': 'cross-site'}, json_body=body)
        assert cross_site.status_code == 403, (path, cross_site.text)

    right_origin = await call(client, ADMIN, 'POST',
                              '/api/master-admin/content/news/guarded/publish',
                              token=token, origin=f'https://{ADMIN}', json_body={'revision': 1})
    assert right_origin.status_code == 200, right_origin.text
    assert (await call(client, PUBLIC, 'GET', '/api/content/news/guarded')).status_code == 200


async def test_content_openapi_warns_about_future_renderer(content_app):
    """The safe storage contract must state what the eventual renderer must do."""
    _, app = content_app
    schema = app.openapi()
    description = json.dumps(schema['paths']['/api/content/{kind}']['get']).lower()
    assert 'html' in description and 'sanitize' in description
