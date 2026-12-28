"""S0 host/API exposure gate for the three vell-serv master interfaces.

No DNS, TLS or deployment is involved: every assertion runs against the real
master ASGI app with a deliberately configured host-role map, plus the legacy
unconfigured path that existing tests and development rely on.
"""
import json

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from vs_master.accounts import COOKIE as PORTAL_COOKIE
from vs_master.app import create_master_app
from vs_master.auth import COOKIE as ADMIN_COOKIE
from vs_master.host_guard import path_roles
from vs_master.models import Base, make_engine

pytestmark = pytest.mark.anyio

HOSTS = {
    'vell-serv.xyz': 'public',
    'my.vell-serv.xyz': 'portal',
    'admin.vell-serv.xyz': 'admin',
    # The reserve name from the deployment plan shares the admin role.
    'reserve.vell-serv.xyz': 'admin',
}
ALL_ROLES = frozenset({'public', 'portal', 'admin'})


@pytest.fixture
def anyio_backend():
    return 'asyncio'


def configured_app(monkeypatch, *, enabled=True):
    if enabled:
        monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    else:
        monkeypatch.delenv('VS_MASTER_HOST_ROLES', raising=False)
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    return create_master_app(engine=engine), engine


def code(response):
    body = response.json()
    return body.get('error', body).get('code')


@pytest.fixture
async def gated(monkeypatch):
    app, engine = configured_app(monkeypatch)
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://vell-serv.xyz') as client:
        yield client
    engine.dispose()


async def request(client, host, method, path, **kwargs):
    cookies = kwargs.pop('cookies', None)
    headers = {'Host': host, **kwargs.pop('headers', {})}
    if cookies:
        headers['Cookie'] = '; '.join(f'{name}={value}' for name, value in cookies.items())
    return await client.request(method, path, headers=headers, **kwargs)


async def test_configured_hosts_are_role_scoped_and_unknown_host_denied(gated):
    client = gated
    for host in HOSTS:
        health = await request(client, host, 'GET', '/health')
        assert health.status_code == 200, (host, health.text)

    admin_path = '/api/master-admin/nodes'
    for host in ('vell-serv.xyz', 'my.vell-serv.xyz'):
        denied = await request(client, host, 'GET', admin_path)
        assert denied.status_code == 404, (host, denied.text)
        assert code(denied) == 'host.route_not_allowed'
        assert denied.headers['cache-control'] == 'no-store'

    allowed = await request(client, 'admin.vell-serv.xyz', 'GET', admin_path)
    assert allowed.status_code == 401, allowed.text  # route visible, admin auth still required

    # Liveness answers any Host (the installer probes loopback); data does not.
    health_any = await request(client, 'evil.example', 'GET', '/health')
    assert health_any.status_code == 200, health_any.text
    unknown = await request(client, 'evil.example', 'GET', '/api/content/news')
    assert unknown.status_code == 404
    assert code(unknown) == 'host.unknown'

    # A route added later but not classified must fail closed, not pass through.
    future = await request(client, 'vell-serv.xyz', 'GET', '/api/future/admin-thing')
    assert future.status_code == 404
    assert code(future) == 'host.route_not_allowed'

    # X-Forwarded-Host must not promote a public request into an admin one.
    spoofed = await request(client, 'vell-serv.xyz', 'GET', admin_path,
                            headers={'X-Forwarded-Host': 'admin.vell-serv.xyz'})
    assert spoofed.status_code == 404
    assert code(spoofed) == 'host.route_not_allowed'


async def test_login_recovery_export_subscription_and_client_routes_survive(gated):
    client = gated
    # /api/portal/auth and recovery are intentionally reachable from the site
    # (email/password sign-in and confirmed-email payment require it).
    login = {'username': 'nobody', 'password': 'wrong-password'}
    for host in ('vell-serv.xyz', 'my.vell-serv.xyz'):
        response = await request(client, host, 'POST', '/api/portal/login', json=login)
        assert response.status_code == 401, (host, response.text)
    for path in ('/api/portal/password/forgot', '/api/portal/email/confirm'):
        response = await request(client, 'vell-serv.xyz', 'POST', path,
                                 json={'email': 'nobody@example.test'})
        assert response.status_code in {202, 204, 422, 503}, (path, response.text)
        assert code(response) != 'host.route_not_allowed'

    # Device management stays in the cabinet; the cabinet is not a public API.
    denied = await request(client, 'vell-serv.xyz', 'GET', '/api/portal/devices')
    assert denied.status_code == 404
    assert code(denied) == 'host.route_not_allowed'
    allowed = await request(client, 'my.vell-serv.xyz', 'GET', '/api/portal/devices')
    assert allowed.status_code == 401, allowed.text

    export = await request(client, 'vell-serv.xyz', 'GET', '/api/portal/devices/1/export')
    assert export.status_code == 401, export.text  # endpoint reached, account required
    sub = await request(client, 'vell-serv.xyz', 'GET', '/api/portal/sub/not-a-token')
    assert code(sub) == 'portal.subscription_link_invalid', sub.text
    client_routes = await request(client, 'vell-serv.xyz', 'POST', '/api/client/join', json={})
    assert client_routes.status_code == 422, client_routes.text  # not a host-gate denial
    rules = await request(client, 'vell-serv.xyz', 'GET', '/api/rulesets/main/1.yaml')
    assert code(rules) != 'host.route_not_allowed', rules.text


async def test_cookies_are_host_only_and_cannot_cross_roles(gated):
    client = gated
    portal_cookie_on_admin = await request(
        client, 'admin.vell-serv.xyz', 'GET', '/api/master-admin/nodes',
        cookies={PORTAL_COOKIE: 'portal-session'})
    assert portal_cookie_on_admin.status_code == 401, portal_cookie_on_admin.text

    admin_cookie_on_portal = await request(
        client, 'my.vell-serv.xyz', 'GET', '/api/portal/me',
        cookies={ADMIN_COOKIE: 'admin-session'})
    assert admin_cookie_on_portal.status_code == 401, admin_cookie_on_portal.text

    admin_cookie_on_public = await request(
        client, 'vell-serv.xyz', 'GET', '/api/master-admin/subscribers',
        cookies={ADMIN_COOKIE: 'admin-session'})
    assert admin_cookie_on_public.status_code == 404
    assert code(admin_cookie_on_public) == 'host.route_not_allowed'

    setup = await request(client, 'admin.vell-serv.xyz', 'POST', '/api/admin/setup',
                          json={'password': 'a-long-test-password'})
    assert setup.status_code == 201, setup.text
    login = await request(client, 'admin.vell-serv.xyz', 'POST', '/api/admin/login',
                          json={'username': 'admin', 'password': 'a-long-test-password'})
    assert login.status_code == 200, login.text
    cookie_header = login.headers['set-cookie'].lower()
    assert 'httponly' in cookie_header and 'secure' in cookie_header
    assert 'samesite=lax' in cookie_header
    assert 'domain=' not in cookie_header  # host-only, never .vell-serv.xyz


async def test_origin_checks_use_canonical_host_role(gated):
    client = gated
    login = {'username': 'nobody', 'password': 'wrong-password'}
    for host, origin in (
        ('vell-serv.xyz', 'https://my.vell-serv.xyz'),
        ('my.vell-serv.xyz', 'https://vell-serv.xyz'),
        ('admin.vell-serv.xyz', 'https://my.vell-serv.xyz'),
        ('vell-serv.xyz', 'http://vell-serv.xyz'),
    ):
        path = '/api/portal/login' if host != 'admin.vell-serv.xyz' else '/api/admin/login'
        response = await request(client, host, 'POST', path, json=login,
                                 headers={'Origin': origin})
        assert response.status_code == 403, (host, origin, response.text)
        assert code(response) == 'request.cross_origin'

    # A sibling host with the same role is a legitimate same-site origin.
    same_role = await request(client, 'admin.vell-serv.xyz', 'POST', '/api/admin/login',
                              json=login, headers={'Origin': 'https://reserve.vell-serv.xyz'})
    assert same_role.status_code != 403, same_role.text

    # Forwarded host must neither change the role nor legitimise its origin.
    forwarded = await request(client, 'vell-serv.xyz', 'POST', '/api/portal/login',
                              json=login, headers={
                                  'X-Forwarded-Host': 'admin.vell-serv.xyz',
                                  'Origin': 'https://admin.vell-serv.xyz'})
    assert forwarded.status_code == 403, forwarded.text
    assert code(forwarded) == 'request.cross_origin'

    ordinary = await request(client, 'vell-serv.xyz', 'POST', '/api/portal/login',
                             json=login, headers={'Origin': 'https://vell-serv.xyz'})
    assert ordinary.status_code == 401, ordinary.text
    cross_site = await request(client, 'vell-serv.xyz', 'POST', '/api/portal/login',
                               json=login, headers={'Sec-Fetch-Site': 'cross-site'})
    assert cross_site.status_code == 403, cross_site.text


async def test_unconfigured_app_keeps_legacy_behavior(monkeypatch):
    app, engine = configured_app(monkeypatch, enabled=False)
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://master.test') as client:
        for host in ('anything.invalid', 'admin.vell-serv.xyz'):
            health = await request(client, host, 'GET', '/health')
            assert health.status_code == 200, (host, health.text)
        admin_route = await request(client, 'anything.invalid', 'GET', '/api/master-admin/nodes')
        assert admin_route.status_code == 401, admin_route.text  # previously exposed everywhere

        login = {'username': 'nobody', 'password': 'wrong-password'}
        ordinary = await request(client, 'anything.invalid', 'POST', '/api/portal/login',
                                 json=login, headers={'Origin': 'https://anything.invalid'})
        assert ordinary.status_code == 401, ordinary.text
        bad_origin = await request(client, 'anything.invalid', 'POST', '/api/portal/login',
                                   json=login, headers={'Origin': 'https://evil.example'})
        assert bad_origin.status_code == 403
        assert code(bad_origin) == 'request.cross_origin'
    engine.dispose()


def test_portal_prefixed_paths_and_assets_are_portal_scoped():
    """The cabinet lives under /portal; its bundle assets are not data."""
    cabinet = frozenset({'portal', 'admin'})
    assert path_roles('/portal') == cabinet
    assert path_roles('/portal/') == cabinet
    assert path_roles('/portal/devices/abc') == cabinet
    assert path_roles('/assets/index-abc.js') == {'public', 'portal', 'admin'}
    # /login is the subscriber sign-in screen the bot links to.
    assert path_roles('/login') == cabinet
    # The public site's own routes are the site host's; admin deep links and
    # anything unknown stay admin-only.
    assert path_roles('/') == {'public', 'admin'}
    for path in ('/news', '/news/some-post', '/wiki', '/wiki/install',
                 '/downloads', '/support'):
        assert path_roles(path) == {'public'}, path
    for path in ('/nodes', '/settings', '/portalish', '/assetsx/app.js', '/try-portal'):
        assert path_roles(path) == {'admin'}, path


def test_registered_route_map_is_explicitly_classified(monkeypatch):
    """Every route actually registered on the master app has an intended role."""
    app, engine = configured_app(monkeypatch, enabled=False)

    def expected(path):
        if path in {'/health', '/openapi.json', '/redoc'}:
            return ALL_ROLES if path == '/health' else {'admin'}
        if path.startswith(('/api/admin/', '/api/master-admin/')) or path == '/{spa_path:path}':
            return {'admin'}
        if path == '/api/content' or path.startswith('/api/content/'):
            return {'public'}  # S3a published content, site only
        if path == '/api/downloads' or path.startswith('/api/downloads/'):
            return {'public'}  # S3b published releases/images, site only
        if path.startswith('/api/support/'):
            return {'public'}  # S4a guest intake, site only
        if path.startswith('/api/public/'):
            return ALL_ROLES  # installation identity (bot name)
        if path.startswith(('/api/rulesets/', '/api/client/')):
            return ALL_ROLES if path.startswith('/api/rulesets/') else {'public', 'portal'}
        if path.startswith('/api/portal/'):
            if path in {'/api/portal/login', '/api/portal/login/magic', '/api/portal/login/link',
                        '/api/portal/login/telegram',
                        '/api/portal/link/rotate', '/api/portal/logout', '/api/portal/me'}:
                return {'public', 'portal'}
            if path.startswith(('/api/portal/email/', '/api/portal/password/')):
                return {'public', 'portal'}
            if path.startswith('/api/portal/sub/'):
                return {'public', 'portal'}
            if path.endswith('/export'):
                return {'public', 'portal'}
            return {'portal'}
        return None

    classified = {}
    for route in app.routes:
        path = getattr(route, 'path', None)
        if path is None:
            continue
        roles = expected(path)
        assert roles is not None, f'unclassified master route: {path}'
        assert path_roles(path) == roles, (
            f'gate disagrees with the route map for {path}: {path_roles(path)}')
        classified[path] = roles

    assert classified['/api/admin/login'] == {'admin'}
    assert classified['/api/master-admin/payments/reconciliation'] == {'admin'}
    assert classified['/api/content/{kind}'] == {'public'}
    assert classified['/api/content/{kind}/{slug}'] == {'public'}
    assert classified['/api/downloads'] == {'public'}
    assert classified['/api/downloads/releases/{release_id}'] == {'public'}
    assert classified['/api/downloads/images/{image_id}'] == {'public'}
    assert classified['/api/master-admin/releases'] == {'admin'}
    assert classified['/api/master-admin/images'] == {'admin'}
    assert classified['/api/master-admin/content/documents'] == {'admin'}
    assert classified['/api/portal/login'] == {'public', 'portal'}
    assert classified['/api/portal/devices/{identity}/export'] == {'public', 'portal'}
    assert classified['/api/portal/sub/{token}'] == {'public', 'portal'}
    assert classified['/api/support/guest'] == {'public'}
    assert classified['/api/portal/support/tickets'] == {'portal'}
    assert classified['/api/master-admin/support/tickets'] == {'admin'}
    assert classified['/api/portal/devices'] == {'portal'}
    assert classified['/api/portal/billing/preview'] == {'portal'}
    assert classified['/api/portal/billing/1plat/callback'] == {'portal'}
    assert classified['/api/portal/billing/orders'] == {'portal'}
    assert classified['/api/portal/billing/orders/latest'] == {'portal'}
    assert classified['/api/master-admin/payments/1plat'] == {'admin'}
    assert classified['/api/portal/devices/{identity}/subscription'] == {'portal'}
    assert classified['/api/client/subscriptions'] == {'public', 'portal'}
    # Internal bridge paths live on vs_router's separate app, not on this one.
    assert not any('/internal/' in path for path in classified)
    engine.dispose()


async def test_explicit_host_roles_argument_and_invalid_config(monkeypatch):
    monkeypatch.delenv('VS_MASTER_HOST_ROLES', raising=False)
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine, host_roles=dict(HOSTS))
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://vell-serv.xyz') as client:
        denied = await request(client, 'vell-serv.xyz', 'GET', '/api/master-admin/nodes')
        assert denied.status_code == 404
        assert code(denied) == 'host.route_not_allowed'
    with pytest.raises(ValueError):
        create_master_app(engine=engine, host_roles={'vell-serv.xyz': 'trusted'})
    engine.dispose()


@pytest.fixture
async def static_app(monkeypatch, tmp_path):
    """A gated app that really mounts an admin SPA shell and asset directory."""
    monkeypatch.setenv('VS_MASTER_HOST_ROLES', json.dumps(HOSTS))
    monkeypatch.setenv('VS_MASTER_STATIC_DIR', str(tmp_path))
    (tmp_path / 'index.html').write_text(
        '<!doctype html><title>admin shell</title>', encoding='utf-8')
    assets = tmp_path / 'assets'
    assets.mkdir()
    (assets / 'app.js').write_text('console.log("admin-shell-asset");', encoding='utf-8')
    engine = make_engine('sqlite://')
    Base.metadata.create_all(engine)
    app = create_master_app(engine=engine)
    async with AsyncClient(transport=ASGITransport(app=app),
                           base_url='https://vell-serv.xyz') as client:
        yield client
    engine.dispose()


SPA_PATHS = ('/', '/nodes', '/assets/app.js')


async def test_admin_spa_shell_deeplinks_and_assets_require_admin_role(static_app):
    """Real HTTP requests, not route templates: the gate sees the served path."""
    client = static_app
    for host in ('admin.vell-serv.xyz', 'reserve.vell-serv.xyz'):
        for path in SPA_PATHS:
            served = await request(client, host, 'GET', path)
            assert served.status_code == 200, (host, path, served.text)
            marker = 'admin-shell-asset' if path.endswith('.js') else 'admin shell'
            assert marker in served.text, (host, path, served.text)

    # The public site host serves the same shell and bundle for its own routes
    # (the bundle picks the public tree by hostname), but never an admin deep
    # link: only the site's paths are public.
    for path in ('/', '/assets/app.js'):
        served = await request(client, 'vell-serv.xyz', 'GET', path)
        assert served.status_code == 200, (path, served.text)
    for path in ('/nodes', '/settings'):
        denied = await request(client, 'vell-serv.xyz', 'GET', path)
        assert denied.status_code == 404, (path, denied.text)
        assert code(denied) == 'host.route_not_allowed', (path, denied.text)
        assert denied.headers['cache-control'] == 'no-store'

    # The cabinet host serves only the /portal routes and the bundle assets the
    # cabinet needs; the admin shell and admin deep links stay closed there.
    for path in ('/', '/nodes'):
        denied = await request(client, 'my.vell-serv.xyz', 'GET', path)
        assert denied.status_code == 404, (path, denied.text)
        assert code(denied) == 'host.route_not_allowed', (path, denied.text)
        assert 'admin shell' not in denied.text
    for path in ('/portal/', '/portal/devices', '/assets/app.js'):
        served = await request(client, 'my.vell-serv.xyz', 'GET', path)
        assert served.status_code == 200, (path, served.text)
        marker = 'admin-shell-asset' if path.endswith('.js') else 'admin shell'
        assert marker in served.text, (path, served.text)

    for path in SPA_PATHS:
        unknown = await request(client, 'evil.example', 'GET', path)
        assert unknown.status_code == 404, (path, unknown.text)
        assert code(unknown) == 'host.unknown', (path, unknown.text)


async def test_spoofed_host_and_path_cannot_reach_admin_spa(static_app):
    client = static_app
    spoof_headers = {
        'X-Forwarded-Host': 'admin.vell-serv.xyz',
        'X-Real-Host': 'admin.vell-serv.xyz',
        'X-Original-URL': '/assets/app.js',
        'X-Rewrite-URL': '/nodes',
    }
    for path in ('/nodes', '/settings'):
        spoofed = await request(client, 'vell-serv.xyz', 'GET', path,
                                headers=spoof_headers)
        assert spoofed.status_code == 404, (path, spoofed.text)
        assert code(spoofed) == 'host.route_not_allowed', (path, spoofed.text)
        assert 'admin shell' not in spoofed.text

    # Encoded admin API paths must not become a public SPA response or bypass
    # the role check; classification uses the decoded request path.
    encoded = ('/api%2Fmaster-admin%2Fnodes', '/%61pi/master-admin/nodes',
               '/api/master-admin%2fnodes', '/api%2Fadmin%2Flogin')
    for path in encoded:
        denied = await request(client, 'vell-serv.xyz', 'GET', path)
        assert denied.status_code == 404, (path, denied.text)
        assert code(denied) == 'host.route_not_allowed', (path, denied.text)
        assert 'admin shell' not in denied.text
    reached = await request(client, 'admin.vell-serv.xyz', 'GET', encoded[0])
    assert code(reached) != 'host.route_not_allowed', reached.text


async def test_unknown_api_never_falls_through_to_admin_spa(static_app):
    client = static_app
    for host in ('admin.vell-serv.xyz', 'vell-serv.xyz', 'my.vell-serv.xyz'):
        for path in ('/api/future/admin-thing', '/api', '/api/master-admin'):
            denied = await request(client, host, 'GET', path)
            assert denied.status_code == 404, (host, path, denied.text)
            assert code(denied) == 'host.route_not_allowed', (host, path, denied.text)
            assert 'admin shell' not in denied.text


def test_path_roles_classifies_concrete_request_paths():
    """The gate passes request.url.path, not the registered route template."""
    assert path_roles('/') == {'public', 'admin'}
    assert path_roles('/{spa_path:path}') == {'admin'}
    for path in ('/nodes', '/settings'):
        assert path_roles(path) == {'admin'}, path
    # The cabinet's own shell path and bundle assets are portal-scoped.
    assert path_roles('/portal/') == {'portal', 'admin'}
    assert path_roles('/assets/app.js') == {'public', 'portal', 'admin'}
    assert path_roles('/assets') == {'public', 'portal', 'admin'}
    assert path_roles('/health') == ALL_ROLES
    assert path_roles('/api/rulesets/main/1.yaml') == ALL_ROLES
    assert path_roles('/api/client/join') == {'public', 'portal'}
    assert path_roles('/api/content/news') == {'public'}
    assert path_roles('/api/content/news/some-slug') == {'public'}
    assert path_roles('/api/downloads') == {'public'}
    assert path_roles('/api/downloads/releases/7') == {'public'}
    assert path_roles('/api/downloads/images/7') == {'public'}
    assert path_roles('/api/master-admin/releases/7/publish') == {'admin'}
    assert path_roles('/api/support/guest') == {'public'}
    assert path_roles('/api/portal/support/tickets') == {'portal'}
    assert path_roles('/api/master-admin/support/tickets/1') == {'admin'}
    assert path_roles('/api/portal/login') == {'public', 'portal'}
    assert path_roles('/api/portal/devices/1/export') == {'public', 'portal'}
    assert path_roles('/account') == {'admin'}
    assert path_roles('/login') == {'portal', 'admin'}
    assert path_roles('/api/portal/devices') == {'portal'}
    for path in ('/api', '/api/admin', '/api/master-admin', '/api/future/thing'):
        assert path_roles(path) is None, path


async def test_portal_host_serves_bot_sign_in_screen(static_app):
    """The bot's cabinet link lands on /login; the portal host must serve it."""
    client = static_app
    served = await request(client, 'my.vell-serv.xyz', 'GET', '/login')
    assert served.status_code == 200, served.text
    assert 'admin shell' in served.text, served.text
    # The public site keeps none of the SPA, including the sign-in screen.
    denied = await request(client, 'vell-serv.xyz', 'GET', '/login')
    assert denied.status_code == 404, denied.text
    assert code(denied) == 'host.route_not_allowed'


def test_loopback_health_probe_is_not_denied_by_the_host_gate(monkeypatch):
    """The installer probes http://127.0.0.1:8440/health without a published Host."""
    roles = {'vell-serv.xyz': 'public', 'admin.vell-serv.xyz': 'admin'}

    class Request:
        def __init__(self, path):
            self.headers = {'host': '127.0.0.1:8440'}
            self.url = type('Url', (), {'path': path})()

    from vs_master.host_guard import gate
    assert gate(Request('/health'), roles) == ('public', None)
    # Everything else on an unknown host stays closed.
    assert gate(Request('/api/master-admin/nodes'), roles) == (None, 'host.unknown')
