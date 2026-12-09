"""FastAPI application factory and middleware configuration."""

from __future__ import annotations

import base64
import secrets
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

import opentrace
from opentrace.api.error_handlers import register_error_handlers
from opentrace.api.routes.breach import router as breach_router
from opentrace.api.routes.exports import router as exports_router
from opentrace.api.routes.health import router as health_router
from opentrace.api.routes.investigations import router as investigations_router
from opentrace.api.routes.modules import router as modules_router
from opentrace.api.routes.profiles import router as profiles_router
from opentrace.api.routes.sources import router as sources_router
from opentrace.api.routes.stats import router as stats_router
from opentrace.api.routes.telegram import router as telegram_router
from opentrace.config import get_settings
from opentrace.logging_config import setup_logging


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup and shutdown events."""
    settings = get_settings()
    app.state.settings = settings
    from opentrace.config import validate_security_configuration

    validate_security_configuration(settings)
    setup_logging(settings.log_level)

    # Recover any orphaned 'running'/'queued' investigations left over from a prior server restart
    try:
        from opentrace.api.dependencies import get_storage

        storage = get_storage(settings)
        recent = await storage.list_investigations(limit=50)
        for inv in recent:
            if inv.get("status") in ("running", "queued"):
                inv["status"] = "partial"
                warns = list(inv.get("warnings") or [])
                if "Interrupted by server restart" not in warns:
                    warns.append("Interrupted by server restart")
                inv["warnings"] = warns
                await storage.save_investigation(inv, user_id=inv.get("user_id"))
    except Exception:
        pass

    yield


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = get_settings()
    docs_enabled = bool(settings.enable_docs and settings.docs_password)

    app = FastAPI(
        title="OpenTrace OSINT API",
        description="Evidence-first public digital-footprint investigation platform.",
        version=opentrace.__version__,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    app.state.settings = settings

    # CORS configuration
    has_wildcard = "*" in settings.cors_origins
    valid_origins = [o for o in settings.cors_origins if o != "*"]
    allow_origins = (
        ["*"]
        if (has_wildcard and not valid_origins)
        else (valid_origins or ["http://localhost:5173"])
    )
    allow_credentials = not has_wildcard

    cors_kwargs: dict[str, Any] = {
        "allow_origins": allow_origins,
        "allow_credentials": allow_credentials,
        "allow_methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        "allow_headers": ["Authorization", "Content-Type", "X-API-Key", "X-Request-ID", "Accept"],
    }
    if settings.cors_origin_regex:
        dangerous_patterns = [r".*\.vercel\.app", r".*\.netlify\.app", r".*\.pages\.dev"]
        if any(p in settings.cors_origin_regex for p in dangerous_patterns):
            import logging

            logging.getLogger("opentrace.api").warning(
                "Overly broad CORS regex detected: %s. Disabling allow_credentials for security.",
                settings.cors_origin_regex,
            )
            cors_kwargs["allow_credentials"] = False
        cors_kwargs["allow_origin_regex"] = settings.cors_origin_regex

    app.add_middleware(CORSMiddleware, **cors_kwargs)

    # API key and Bearer authentication middleware (SEC-03)
    @app.middleware("http")
    async def api_key_auth_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        if request.method == "OPTIONS":
            res_opt: Response = await call_next(request)
            return res_opt

        path = request.url.path
        is_docs_path = (
            path in {"/docs", "/redoc", "/openapi.json"}
            or path.startswith("/docs/")
            or path.startswith("/redoc/")
        )
        if is_docs_path:
            from fastapi.responses import JSONResponse

            current_settings = getattr(request.app.state, "settings", None) or get_settings()
            if not (current_settings.enable_docs and current_settings.docs_password):
                return JSONResponse(status_code=404, content={"detail": "Not Found"})

            docs_auth_header = request.headers.get("Authorization", "")
            authorized = False
            if docs_auth_header.startswith("Basic "):
                try:
                    decoded = base64.b64decode(docs_auth_header[6:].strip()).decode("utf-8")
                    if ":" in decoded:
                        user_part, pass_part = decoded.split(":", 1)
                        authorized = secrets.compare_digest(
                            user_part, current_settings.docs_username
                        ) and secrets.compare_digest(pass_part, current_settings.docs_password)
                except Exception:
                    authorized = False

            if not authorized:
                return JSONResponse(
                    status_code=401,
                    content={"error": "Unauthorized: owner credentials required for API docs"},
                    headers={"WWW-Authenticate": 'Basic realm="OpenTrace Owner Docs"'},
                )
            res_docs: Response = await call_next(request)
            return res_docs

        public_paths = {"/health", "/api/v1/health"}
        if path in public_paths or path.startswith("/api/v1/auth"):
            res_pub: Response = await call_next(request)
            return res_pub

        current_settings = getattr(request.app.state, "settings", None) or get_settings()
        if current_settings.api_key:
            auth_header = request.headers.get("Authorization")
            api_key_header = request.headers.get("X-API-Key")

            # 1. Dedicated X-API-Key header
            if api_key_header:
                if api_key_header == current_settings.api_key:
                    request.state.api_key_authenticated = True
                    res_api: Response = await call_next(request)
                    return res_api
                from fastapi.responses import JSONResponse

                return JSONResponse(
                    status_code=401,
                    content={"error": "Unauthorized: invalid API key"},
                )

            # 2. Authorization header: Disambiguate Bearer <JWT> vs legacy Bearer <API_KEY>
            if auth_header and auth_header.startswith("Bearer "):
                token_val = auth_header[7:].strip()
                # Check if it matches API key directly for legacy clients
                if token_val == current_settings.api_key:
                    request.state.api_key_authenticated = True
                    res_legacy: Response = await call_next(request)
                    return res_legacy

                # Check if it is a valid JWT token for web dashboard users
                from opentrace.core.auth import AuthenticationError, decode_access_token

                try:
                    payload = decode_access_token(token_val)
                    request.state.jwt_authenticated = True
                    request.state.jwt_payload = payload
                    res_jwt: Response = await call_next(request)
                    return res_jwt
                except AuthenticationError:
                    from fastapi.responses import JSONResponse

                    return JSONResponse(
                        status_code=401,
                        content={"error": "Unauthorized: invalid API key or invalid/expired token"},
                        headers={"WWW-Authenticate": "Bearer"},
                    )

            from fastapi.responses import JSONResponse

            return JSONResponse(
                status_code=401,
                content={"error": "Unauthorized: missing API key (X-API-Key) or Bearer token"},
                headers={"WWW-Authenticate": "Bearer"},
            )

        res_next: Response = await call_next(request)
        return res_next

    # Request ID middleware
    @app.middleware("http")
    async def request_id_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = req_id
        response: Response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        return response

    # Centralized error handlers
    register_error_handlers(app)

    # Health check at root and /api/v1
    app.include_router(health_router)

    # API v1 Router
    from fastapi import APIRouter

    from opentrace.api.routes.audit import router as audit_router
    from opentrace.api.routes.auth import router as auth_router
    from opentrace.api.routes.vault import router as vault_router
    from opentrace.core.vault import load_vault_into_env

    load_vault_into_env()
    from opentrace.api.routes.analytics import router as analytics_router
    from opentrace.api.routes.cases import router as cases_router
    from opentrace.api.routes.cti import router as cti_router
    from opentrace.api.routes.custom_sources import router as custom_sources_router
    from opentrace.api.routes.full_osint import router as full_osint_router
    from opentrace.api.routes.geoint import router as geoint_router
    from opentrace.api.routes.maigret import router as maigret_router
    from opentrace.api.routes.monitoring import router as monitoring_router
    from opentrace.api.routes.sherlock import router as sherlock_router
    from opentrace.api.routes.tokens import router as tokens_router
    from opentrace.api.routes.transforms import router as transforms_router

    v1_router = APIRouter(prefix="/api/v1")
    v1_router.include_router(health_router)
    v1_router.include_router(auth_router)
    v1_router.include_router(audit_router)
    v1_router.include_router(tokens_router)
    v1_router.include_router(analytics_router)
    v1_router.include_router(cases_router)
    v1_router.include_router(cti_router)
    v1_router.include_router(custom_sources_router)
    v1_router.include_router(transforms_router)
    v1_router.include_router(geoint_router)
    v1_router.include_router(maigret_router)
    v1_router.include_router(monitoring_router)
    v1_router.include_router(sherlock_router)
    v1_router.include_router(modules_router)
    v1_router.include_router(sources_router)
    v1_router.include_router(stats_router)
    v1_router.include_router(investigations_router)
    v1_router.include_router(profiles_router)
    v1_router.include_router(telegram_router)
    v1_router.include_router(breach_router)
    v1_router.include_router(exports_router)
    v1_router.include_router(vault_router)
    v1_router.include_router(full_osint_router)

    app.include_router(v1_router)

    return app


app = create_app()
