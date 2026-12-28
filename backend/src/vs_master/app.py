"""Master portal administrator application."""
import asyncio
from contextlib import asynccontextmanager
import os
from threading import RLock

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from urllib.parse import urlsplit

from vs_portal.errors import install_errors, nested

from . import (accounts, admin_api, auth, client_api, content, downloads, exports, express,
               host_guard, meta, oneplat, payments_api, portal_api, rulesets_api,
               subscriptions_api, support, telegram_login)
from .models import make_engine
from . import email_recovery


def create_master_app(engine=None, database_url=None, clock=None, host_roles=None, *,
                      oneplat_secret=None, oneplat_client=None, express_client=None,
                      express_test_client=None, express_return_url=None):
    @asynccontextmanager
    async def lifespan(instance):
        if instance.state.express_clients:
            instance.state.express_task = asyncio.create_task(express.background(instance.state))
        try:
            yield
        finally:
            task = instance.state.express_task
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                instance.state.express_task = None

    app = FastAPI(title='vs-master', docs_url=None, lifespan=lifespan)
    configured_roles = host_guard.load_host_roles(override=host_roles)
    app.state.engine = engine if engine is not None else make_engine(database_url)
    app.state.auth = auth.AuthState(clock=clock)
    app.state.portal_auth = accounts.AuthState(clock=clock)
    app.state.device_lock = RLock()
    app.state.node_client_factory = None
    # No live credential source: only explicit injection on a role-scoped app.
    if oneplat_client is not None:
        if oneplat_secret is not None or not oneplat_client.secret:
            raise ValueError('billing.provider_config')
        oneplat_secret = oneplat_client.secret
    app.state.billing_scoped = bool(configured_roles)
    app.state.oneplat_client = oneplat_client if configured_roles else None
    app.state.oneplat_secret = oneplat_secret if configured_roles else None
    # Express is opt-in and independent: enabling it must never open 1Plat.
    if express_client is not None and oneplat_client is not None:
        raise ValueError('billing.provider_config')
    clients = {}
    for candidate in (express_client, express_test_client):
        if candidate is None:
            continue
        test_mode = getattr(candidate, 'test', None)
        if not configured_roles or type(test_mode) is not bool or test_mode in clients:
            raise ValueError('billing.provider_config')
        clients[test_mode] = candidate
    if express_client is not None and express_client.test:
        # A test-only adapter cannot also fill the live slot.
        if express_test_client is not None:
            raise ValueError('billing.provider_config')
    return_url = express_return_url or express.RETURN_URL
    parts = urlsplit(return_url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username or parts.password
            or parts.path != '/portal' or parts.query != 'payment=return' or parts.fragment):
        raise ValueError('billing.provider_config')
    app.state.express_clients = clients
    app.state.express_return_url = return_url
    app.state.express_task = None
    install_errors(app)

    @app.middleware('http')
    async def secure_api(request: Request, call_next):
        role = None
        if configured_roles:
            role, denial = host_guard.gate(request, configured_roles)
            if denial is not None:
                return JSONResponse(nested(denial), status_code=404,
                                    headers=host_guard.NO_STORE)
        if request.method not in {'GET', 'HEAD', 'OPTIONS'}:
            origin = request.headers.get('origin')
            if configured_roles:
                allowed_origin = host_guard.origin_allowed(
                    origin, request_host=request.headers.get('host') or '',
                    scheme=request.url.scheme, roles=configured_roles, role=role)
                if not allowed_origin:
                    return JSONResponse(nested('request.cross_origin'), status_code=403,
                                        headers=host_guard.NO_STORE)
            else:
                expected = f'{request.url.scheme}://{request.url.netloc}'
                if origin is not None and origin != expected:
                    return JSONResponse(nested('request.cross_origin'), status_code=403,
                                        headers={'Cache-Control': 'no-store'})
            if request.headers.get('sec-fetch-site') == 'cross-site':
                return JSONResponse(nested('request.cross_origin'), status_code=403,
                                    headers={'Cache-Control': 'no-store'})
        response = await call_next(request)
        if request.url.path.startswith('/api/'):
            response.headers['Cache-Control'] = 'no-store'
        return response

    app.include_router(auth.router, prefix='/api/admin')
    app.include_router(accounts.router, prefix='/api/portal')
    app.include_router(telegram_login.router, prefix='/api/portal')
    app.include_router(email_recovery.router, prefix='/api/portal')
    app.include_router(admin_api.router)
    app.include_router(meta.router)
    app.include_router(content.public_router)
    app.include_router(content.admin_router)
    app.include_router(downloads.public_router)
    app.include_router(downloads.admin_router)
    app.include_router(support.public_router)
    app.include_router(support.portal_router)
    app.include_router(support.admin_router)
    app.include_router(payments_api.router)
    app.include_router(oneplat.router)
    app.include_router(express.router)
    app.include_router(portal_api.router)
    app.include_router(exports.router)
    app.include_router(rulesets_api.router)
    app.include_router(subscriptions_api.router)
    app.include_router(client_api.router)

    @app.get('/health')
    async def health():
        return {'status': 'ok'}

    # The admin SPA: any non-API path (e.g. deep /nodes link) serves the shell.
    static_dir = os.environ.get('VS_MASTER_STATIC_DIR')
    if static_dir:
        from pathlib import Path
        from fastapi.staticfiles import StaticFiles
        from fastapi.responses import FileResponse
        assets = Path(static_dir) / 'assets'
        if assets.is_dir():
            app.mount('/assets', StaticFiles(directory=assets), name='assets')

            @app.get('/{spa_path:path}', include_in_schema=False)
            async def spa(spa_path: str) -> FileResponse:
                return FileResponse(Path(static_dir) / 'index.html')

    return app


app = create_master_app()
