"""FastAPI dependency injection providers."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from opentrace.config import Settings, get_settings
from opentrace.core.auth import decode_access_token
from opentrace.core.events import EventBus
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.core.scheduler import BoundedScheduler
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.storage.interface import StorageBackend
from opentrace.storage.memory import MemoryStorage
from opentrace.storage.sqlite import SQLiteStorage

_storage_instance: StorageBackend | None = None
_event_bus_instance: EventBus | None = None
_scheduler_instance: BoundedScheduler | None = None
_orchestrator_instance: InvestigationOrchestrator | None = None

security = HTTPBearer(auto_error=False)


def get_app_settings() -> Settings:
    """Return the global settings instance."""
    return get_settings()


def get_storage(settings: Annotated[Settings, Depends(get_app_settings)]) -> StorageBackend:
    """Provide the storage backend singleton."""
    global _storage_instance
    if _storage_instance is None:
        if settings.database_url or settings.storage_mode in ("postgres", "postgresql"):
            from opentrace.storage.postgres import PostgreSQLStorage

            db_url = settings.database_url or "postgresql://localhost/opentrace"
            _storage_instance = PostgreSQLStorage(db_url)
        elif settings.storage_mode == "sqlite":
            _storage_instance = SQLiteStorage(settings.sqlite_path)
        else:
            _storage_instance = MemoryStorage()
    return _storage_instance


def get_event_bus() -> EventBus:
    """Provide the event bus singleton."""
    global _event_bus_instance
    if _event_bus_instance is None:
        _event_bus_instance = EventBus()
    return _event_bus_instance


def get_registry() -> ModuleRegistry:
    """Provide the module registry singleton."""
    return get_default_registry()


def get_scheduler(
    settings: Annotated[Settings, Depends(get_app_settings)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
) -> BoundedScheduler:
    """Provide the scheduler singleton."""
    global _scheduler_instance
    if _scheduler_instance is None:
        _scheduler_instance = BoundedScheduler(
            global_concurrency=settings.max_concurrency,
            per_host_concurrency=settings.per_host_concurrency,
            event_bus=event_bus,
        )
    return _scheduler_instance


def get_orchestrator(
    storage: Annotated[StorageBackend, Depends(get_storage)],
    registry: Annotated[ModuleRegistry, Depends(get_registry)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    scheduler: Annotated[BoundedScheduler, Depends(get_scheduler)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> InvestigationOrchestrator:
    """Provide the orchestrator singleton."""
    global _orchestrator_instance
    if _orchestrator_instance is None:
        _orchestrator_instance = InvestigationOrchestrator(
            storage=storage,
            registry=registry,
            event_bus=event_bus,
            scheduler=scheduler,
            settings=settings,
        )
    return _orchestrator_instance


def reset_dependencies() -> None:
    """Reset dependency singletons (useful in testing suites)."""
    global _storage_instance, _event_bus_instance, _scheduler_instance, _orchestrator_instance
    _storage_instance = None
    _event_bus_instance = None
    _scheduler_instance = None
    _orchestrator_instance = None


async def get_optional_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
) -> dict[str, Any] | None:
    """Extract and validate JWT or Personal Access Token from Bearer auth header if provided."""
    if not credentials or not credentials.credentials:
        return None

    raw_tok = credentials.credentials
    if raw_tok.startswith("ot_live_") and "." in raw_tok:
        try:
            import hashlib
            import hmac
            from datetime import UTC, datetime

            uid_part = raw_tok[len("ot_live_") :].split(".", 1)[0]
            user = await storage.get_user_by_id(uid_part)
            if not user or not user.get("is_active", True):
                return None
            tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
            tokens = (user.get("preferences") or {}).get("_api_tokens") or []
            for t in tokens:
                stored_hash = str(t.get("token_hash", ""))
                if stored_hash and hmac.compare_digest(tok_hash, stored_hash):
                    exp = t.get("expires_at")
                    if exp and datetime.now(UTC) > datetime.fromisoformat(str(exp)):
                        return None
                    return user
            return None
        except Exception:
            return None

    try:
        payload = decode_access_token(raw_tok)
        user_id = payload.get("sub")
        if not user_id:
            return None
        user = await storage.get_user_by_id(str(user_id))
        if not user or not user.get("is_active", True):
            return None
        return user
    except Exception:
        return None


async def get_investigation_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> dict[str, Any] | None:
    """Validate user credentials for investigation management, enforcing auth when OPENTRACE_REQUIRE_AUTH is set."""
    user = await get_optional_user(credentials, storage)
    if user:
        return user
    if getattr(request.state, "api_key_authenticated", False):
        return {
            "id": "service-account",
            "email": "api-key@opentrace.local",
            "role": "admin",
        }
    if settings.require_auth and not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to manage investigations",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def get_export_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
    storage: Annotated[StorageBackend, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> dict[str, Any] | None:
    """Validate user credentials for file downloads strictly via Authorization header or valid API key."""
    user = await get_optional_user(credentials, storage)
    if user:
        return user
    if getattr(request.state, "api_key_authenticated", False):
        return {
            "id": "service-account",
            "email": "api-key@opentrace.local",
            "role": "admin",
        }
    if settings.require_auth and not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to export investigation reports",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def get_current_user(
    user: Annotated[dict[str, Any] | None, Depends(get_optional_user)],
) -> dict[str, Any]:
    """Require valid authenticated user."""
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def require_admin(
    current_user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> dict[str, Any]:
    """Require user with admin role."""
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative privileges required",
        )
    return current_user
