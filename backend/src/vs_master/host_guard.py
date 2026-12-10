"""Explicit host-role exposure gate for the three vell-serv master interfaces.

The gate is opt-in: with no configured host-role map the master app keeps its
historical behaviour (all registered routers reachable on any Host, legacy
Origin check derived from the request Host). Once a map is configured, every
request must arrive on a listed Host, its route must be allowed for that Host's
role, and state-changing requests must carry an Origin whose host maps to the
*same role* as the request Host.

``X-Forwarded-Host`` is deliberately never read here. The reverse proxy sets
the real Host header; a caller-supplied forwarded host cannot select a role or
an allowed Origin.
"""
import json
import os
from urllib.parse import urlsplit

ROLES = frozenset({'public', 'portal', 'admin'})
ALL_ROLES = frozenset(ROLES)
ADMIN_ONLY = frozenset({'admin'})
PUBLIC_PORTAL = frozenset({'public', 'portal'})
PUBLIC_ONLY = frozenset({'public'})
ENV_VAR = 'VS_MASTER_HOST_ROLES'
NO_STORE = {'Cache-Control': 'no-store'}

# Authentication, recovery and token-bearing delivery endpoints are reachable
# from the public site; management and device subscription administration are
# not. Keep this list tied to the router prefixes registered in app.py.
_PUBLIC_PORTAL_PATHS = frozenset({
    '/api/portal/login',
    '/api/portal/login/magic',
    '/api/portal/login/link',
    '/api/portal/login/telegram',
    '/api/portal/link/rotate',
    '/api/portal/logout',
    '/api/portal/me',
})

#: Public site routes of the shared bundle: the site host renders these paths
#: from the same build the cabinet and the admin shell use, chosen by hostname
#: in the client. They must load without a session, and the hashed assets they
#: reference must load too — otherwise the site is an empty 404 page.
_PUBLIC_SITE_PATHS = frozenset({'/news', '/wiki', '/downloads', '/support'})
_PUBLIC_SITE_PREFIXES = ('/news/', '/wiki/')
#: The root path is the entry of both the public site and the admin dashboard;
#: the bundle decides which one to render. The cabinet redirects its root to
#: /portal, so the portal role does not need it.
_ROOT_ROLES = frozenset({'public', 'admin'})


def normalize_host(value):
    """Lowercase Host/Origin host, dropping a trailing dot and a numeric port."""
    if not isinstance(value, str):
        return ''
    host = value.strip().lower().rstrip('.')
    if not host:
        return ''
    head, separator, tail = host.rpartition(':')
    if separator and tail.isdigit() and head:
        return head
    return host


def host_port(value):
    """Return the explicit numeric port of a Host header, if any."""
    if not isinstance(value, str):
        return None
    head, separator, tail = value.strip().rpartition(':')
    if separator and tail.isdigit() and head:
        return int(tail)
    return None


def parse_host_roles(value):
    """Accept a JSON object or a mapping; normalize keys and validate roles."""
    if value is None:
        return {}
    if isinstance(value, str):
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f'{ENV_VAR} must be a JSON object') from exc
    if not isinstance(value, dict):
        raise ValueError(f'{ENV_VAR} must be a JSON object')
    result = {}
    for host, role in value.items():
        name = normalize_host(host)
        if not name or role not in ROLES or name in result:
            raise ValueError(f'{ENV_VAR} contains an invalid host or role')
        result[name] = role
    return result


def load_host_roles(environ=None, override=None):
    """Explicit argument wins; otherwise read the deployment opt-in env var."""
    if override is not None:
        return parse_host_roles(override)
    source = os.environ if environ is None else environ
    return parse_host_roles(source.get(ENV_VAR))


def path_roles(path):
    """Return allowed roles for a request path, or None for fail-closed.

    ``gate`` passes ``request.url.path``: concrete paths such as ``/``,
    ``/nodes`` and ``/assets/app.js`` are served by the admin SPA. The
    ``/{spa_path:path}`` template is also accepted so the route-map audit can
    classify registered routes. API paths are classified explicitly first, so
    an unrecognised API route can never fall through to the SPA's admin role.
    """
    if not isinstance(path, str):
        return None
    if path == '/health':
        return ALL_ROLES
    if path in {'/openapi.json', '/redoc'}:
        return ADMIN_ONLY
    if path == '/api' or path.startswith('/api/'):
        if path.startswith(('/api/admin/', '/api/master-admin/')):
            return ADMIN_ONLY
        if path == '/api/content' or path.startswith('/api/content/'):
            return PUBLIC_ONLY  # published content: site only, never admin CRUD
        if path == '/api/downloads' or path.startswith('/api/downloads/'):
            return PUBLIC_ONLY  # published releases/images; admin upload is /api/master-admin
        if path == '/api/support' or path.startswith('/api/support/'):
            return PUBLIC_ONLY  # S4a guest form: site only, never account/admin CRUD
        if path.startswith('/api/public/'):
            return ALL_ROLES  # installation identity (bot name), no secrets
        if path.startswith('/api/rulesets/'):
            return ALL_ROLES  # public client feed, also used by the cabinet/admin
        if path.startswith('/api/client/'):
            return PUBLIC_PORTAL  # native client, no session cookie
        if path.startswith('/api/portal/'):
            if path in _PUBLIC_PORTAL_PATHS or path.startswith((
                    '/api/portal/email/', '/api/portal/password/', '/api/portal/sub/')):
                return PUBLIC_PORTAL
            if path.endswith('/export'):
                return PUBLIC_PORTAL  # token/session-scoped profile delivery
            return frozenset({'portal'})
        return None  # unknown future API routes stay closed when the gate is configured
    # The cabinet SPA is the same bundle as the admin shell, but on the portal
    # host only its /portal routes are reachable: the shell and admin deep links
    # stay admin-only, while hashed JS/CSS assets carry no data and must load
    # for the cabinet to work at all.
    if path == '/assets' or path.startswith('/assets/'):
        return frozenset({'public', 'portal', 'admin'})
    if path == '/portal' or path.startswith('/portal/'):
        return frozenset({'portal', 'admin'})
    # The public site's own routes: shell, deep links. The same bundle decides
    # what to render by hostname, so serving the shell on the site host does not
    # expose the admin tree — its paths stay admin-only below.
    if path == '/':
        return _ROOT_ROLES
    if path in _PUBLIC_SITE_PATHS or path.startswith(_PUBLIC_SITE_PREFIXES):
        return PUBLIC_ONLY
    # The bot and the admin-issued cabinet link land on /login#link=... (older
    # links) or /portal/login#link=... (current). Both are subscriber sign-in
    # screens, so the portal host must serve them; the admin form that shares
    # /login needs credentials and its API paths stay admin-only.
    if path == '/login':
        return frozenset({'portal', 'admin'})
    # With VS_MASTER_STATIC_DIR configured, every other non-API path is the
    # admin SPA: shell, deep links and hashed assets. Without it these paths only
    # 404, so granting them to the admin role exposes nothing to other roles.
    return ADMIN_ONLY


def gate(request, roles):
    """Return ``(role, denial_code)``; exactly one of the two is None."""
    host_header = request.headers.get('host') or ''
    host = normalize_host(host_header)
    role = roles.get(host)
    if role is None:
        # Liveness is not data: the installer, the updater and systemd probes
        # call ``/health`` on the loopback address, whose Host is not one of the
        # published names. Denying it made a correct install exit non-zero at
        # its own readiness check.
        if request.url.path == '/health':
            return 'public', None
        return None, 'host.unknown'
    allowed = path_roles(request.url.path)
    if allowed is None or role not in allowed:
        return role, 'host.route_not_allowed'
    return role, None


def origin_allowed(origin, *, request_host, scheme, roles, role):
    """Accept only an Origin whose own host maps to the request's role."""
    if not origin:
        return True  # preserve the existing "no Origin header" behaviour
    try:
        parts = urlsplit(origin.strip())
    except ValueError:
        return False
    if parts.scheme != scheme or parts.username is not None or parts.password is not None:
        return False
    if parts.path not in ('', '/') or parts.query or parts.fragment:
        return False
    if roles.get(normalize_host(parts.hostname or '')) != role:
        return False
    try:
        return parts.port == host_port(request_host)
    except ValueError:
        return False
