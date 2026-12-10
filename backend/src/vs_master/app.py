"""Master portal administrator application."""
import os
from threading import RLock

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from vs_portal.errors import install_errors, nested

from . import (accounts, admin_api, auth, client_api, content, downloads, exports,
               host_guard, meta, payments_api, portal_api, rulesets_api,
               subscriptions_api, support, telegram_login)
from .models import make_engine
from . import email_recovery


def create_master_app(engine=None, database_url=None, clock=None, host_roles=None):
    app = FastAPI(title='vs-master', docs_url=None)
    configured_roles = host_guard.load_host_roles(override=host_roles)
    app.state.engine = engine if engine is not None else make_engine(database_url)
    app.state.auth = auth.AuthState(clock=clock)
    app.state.portal_auth = accounts.AuthState(clock=clock)
    app.state.device_lock = RLock()
    app.state.node_client_factory = None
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
