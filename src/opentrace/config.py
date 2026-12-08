"""Application configuration loaded from environment variables with alias normalization."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from opentrace.core.errors import ConfigurationError

INSECURE_DEV_JWT_SECRET = "opentrace-insecure-dev-secret-change-in-production"


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment with canonical and alias names."""

    environment: str = "development"
    storage_mode: str = "sqlite"
    sqlite_path: str = "opentrace.db"
    max_concurrency: int = 5
    per_host_concurrency: int = 2
    default_timeout: float = 10.0
    max_runtime: float = 60.0
    max_findings_data_size: int = 10240
    log_level: str = "INFO"
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)"
        " Chrome/128.0.0.0 Safari/537.36 (compatible; OpenTraceOSINT/1.0)"
    )
    api_key: str | None = None
    cors_origins: list[str] = field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ]
    )
    cors_origin_regex: str | None = None
    hibp_api_key: str | None = None
    numverify_api_key: str | None = None
    twilio_account_sid: str | None = None
    twilio_auth_token: str | None = None

    # Auth & Database Settings
    require_auth: bool = False
    enable_docs: bool = False
    docs_username: str = "owner"
    docs_password: str | None = None
    database_url: str | None = None
    jwt_secret: str = "opentrace-insecure-dev-secret-change-in-production"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 10080
    admin_email: str | None = None
    allow_registration: bool = True
    rate_limit_per_minute: int = 60
    auth_rate_limit_per_minute: int = 10

    # GoSearch External Provider Settings (optional GPL-3.0 binary)
    gosearch_enabled: bool = True
    gosearch_executable_path: str | None = None
    gosearch_pinned_version: str = "f512612242844b81a3fa5dece63d58f52697444e"
    gosearch_timeout_seconds: float = 45.0
    gosearch_max_concurrency: int = 4
    gosearch_no_false_positives: bool = True
    gosearch_max_results: int = 306
    gosearch_enabled_categories: list[str] = field(default_factory=list)


def load_settings() -> Settings:
    """Load settings from OPENTRACE_* environment variables, supporting canonical and alias keys."""
    # Storage setting: supports canonical OPENTRACE_STORAGE_MODE and alias OPENTRACE_STORAGE
    storage_mode = (
        os.getenv("OPENTRACE_STORAGE_MODE") or os.getenv("OPENTRACE_STORAGE") or "sqlite"
    ).lower()

    # SQLite path
    sqlite_path = os.getenv("OPENTRACE_SQLITE_PATH", "opentrace.db")

    # Concurrency
    max_concurrency = int(os.getenv("OPENTRACE_MAX_CONCURRENCY", "5"))
    per_host_concurrency = int(os.getenv("OPENTRACE_PER_HOST_CONCURRENCY", "2"))

    # Request timeout: supports OPENTRACE_DEFAULT_TIMEOUT and OPENTRACE_REQUEST_TIMEOUT_SECONDS
    timeout_raw = (
        os.getenv("OPENTRACE_DEFAULT_TIMEOUT")
        or os.getenv("OPENTRACE_REQUEST_TIMEOUT_SECONDS")
        or "10.0"
    )
    default_timeout = float(timeout_raw)

    # Maximum investigation runtime: supports OPENTRACE_MAX_RUNTIME and OPENTRACE_MAX_RUNTIME_SECONDS
    runtime_raw = (
        os.getenv("OPENTRACE_MAX_RUNTIME") or os.getenv("OPENTRACE_MAX_RUNTIME_SECONDS") or "60.0"
    )
    max_runtime = float(runtime_raw)

    max_findings_data_size = int(os.getenv("OPENTRACE_MAX_FINDINGS_DATA_SIZE", "10240"))
    log_level = os.getenv("OPENTRACE_LOG_LEVEL", "INFO")
    user_agent = os.getenv(
        "OPENTRACE_USER_AGENT",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)"
        " Chrome/128.0.0.0 Safari/537.36 (compatible; OpenTraceOSINT/1.0)",
    )

    # API Security Key
    api_key = os.getenv("OPENTRACE_API_KEY")

    # CORS configuration
    cors_env = os.getenv("OPENTRACE_CORS_ORIGINS")
    if cors_env:
        cors_origins = [o.strip() for o in cors_env.split(",") if o.strip()]
    else:
        cors_origins = [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ]
    cors_origin_regex = os.getenv("OPENTRACE_CORS_ORIGIN_REGEX")

    # Authorized Provider Keys
    hibp_api_key = os.getenv("HIBP_API_KEY")
    numverify_api_key = os.getenv("NUMVERIFY_API_KEY")
    twilio_account_sid = os.getenv("TWILIO_ACCOUNT_SID")
    twilio_auth_token = os.getenv("TWILIO_AUTH_TOKEN")

    # Auth & Database Settings
    require_auth_raw = os.getenv("OPENTRACE_REQUIRE_AUTH", "false").lower()
    require_auth = require_auth_raw in ("1", "true", "yes", "on")
    enable_docs_raw = os.getenv("OPENTRACE_ENABLE_DOCS", "false").lower()
    enable_docs = enable_docs_raw in ("1", "true", "yes", "on")
    docs_username = os.getenv("OPENTRACE_DOCS_USERNAME", "owner").strip() or "owner"
    docs_password_raw = os.getenv("OPENTRACE_DOCS_PASSWORD", "").strip()
    docs_password = docs_password_raw or None
    database_url = os.getenv("DATABASE_URL") or os.getenv("OPENTRACE_DATABASE_URL")
    jwt_secret = (
        os.getenv("OPENTRACE_JWT_SECRET")
        or os.getenv("JWT_SECRET")
        or "opentrace-insecure-dev-secret-change-in-production"
    )
    jwt_algorithm = os.getenv("OPENTRACE_JWT_ALGORITHM", "HS256")
    expire_raw = os.getenv("OPENTRACE_ACCESS_TOKEN_EXPIRE_MINUTES", "10080")
    access_token_expire_minutes = int(expire_raw)
    admin_email = os.getenv("OPENTRACE_ADMIN_EMAIL")
    allow_reg_raw = os.getenv("OPENTRACE_ALLOW_REGISTRATION", "true").lower()
    allow_registration = allow_reg_raw in ("1", "true", "yes", "on")
    environment = (
        os.getenv("OPENTRACE_ENV")
        or os.getenv("ENVIRONMENT")
        or os.getenv("NODE_ENV")
        or "development"
    ).lower()

    rate_limit_per_minute = int(os.getenv("OPENTRACE_RATE_LIMIT_PER_MINUTE", "60"))
    auth_rate_limit_per_minute = int(os.getenv("OPENTRACE_AUTH_RATE_LIMIT_PER_MINUTE", "10"))

    gosearch_enabled = os.getenv("OPENTRACE_GOSEARCH_ENABLED", "true").lower() in (
        "1",
        "true",
        "yes",
    )
    gosearch_executable_path = os.getenv("OPENTRACE_GOSEARCH_EXECUTABLE_PATH") or None
    gosearch_pinned_version = os.getenv(
        "OPENTRACE_GOSEARCH_PINNED_VERSION",
        "f512612242844b81a3fa5dece63d58f52697444e",
    )
    gosearch_timeout_seconds = float(os.getenv("OPENTRACE_GOSEARCH_TIMEOUT_SECONDS", "45.0"))
    gosearch_max_concurrency = int(os.getenv("OPENTRACE_GOSEARCH_MAX_CONCURRENCY", "4"))
    gosearch_no_false_positives = os.getenv(
        "OPENTRACE_GOSEARCH_NO_FALSE_POSITIVES", "true"
    ).lower() in ("1", "true", "yes")
    gosearch_max_results = int(os.getenv("OPENTRACE_GOSEARCH_MAX_RESULTS", "306"))
    gosearch_cats_raw = os.getenv("OPENTRACE_GOSEARCH_CATEGORIES", "")
    gosearch_enabled_categories = [c.strip() for c in gosearch_cats_raw.split(",") if c.strip()]

    settings = Settings(
        environment=environment,
        storage_mode=storage_mode,
        sqlite_path=sqlite_path,
        max_concurrency=max_concurrency,
        per_host_concurrency=per_host_concurrency,
        default_timeout=default_timeout,
        max_runtime=max_runtime,
        max_findings_data_size=max_findings_data_size,
        log_level=log_level,
        user_agent=user_agent,
        api_key=api_key,
        cors_origins=cors_origins,
        cors_origin_regex=cors_origin_regex,
        hibp_api_key=hibp_api_key,
        numverify_api_key=numverify_api_key,
        twilio_account_sid=twilio_account_sid,
        twilio_auth_token=twilio_auth_token,
        require_auth=require_auth,
        enable_docs=enable_docs,
        docs_username=docs_username,
        docs_password=docs_password,
        database_url=database_url,
        jwt_secret=jwt_secret,
        jwt_algorithm=jwt_algorithm,
        access_token_expire_minutes=access_token_expire_minutes,
        admin_email=admin_email,
        allow_registration=allow_registration,
        rate_limit_per_minute=rate_limit_per_minute,
        auth_rate_limit_per_minute=auth_rate_limit_per_minute,
        gosearch_enabled=gosearch_enabled,
        gosearch_executable_path=gosearch_executable_path,
        gosearch_pinned_version=gosearch_pinned_version,
        gosearch_timeout_seconds=gosearch_timeout_seconds,
        gosearch_max_concurrency=gosearch_max_concurrency,
        gosearch_no_false_positives=gosearch_no_false_positives,
        gosearch_max_results=gosearch_max_results,
        gosearch_enabled_categories=gosearch_enabled_categories,
    )
    validate_security_configuration(settings)
    return settings


def validate_security_configuration(settings: Settings) -> None:
    """Validate critical security settings, failing closed in production or strict validation modes."""
    is_production = settings.environment in ("production", "prod")
    strict_validation = os.getenv("OPENTRACE_VALIDATE_SECRETS", "").lower() in (
        "1",
        "true",
        "yes",
    )

    if is_production or strict_validation:
        # In production environments, insecure default JWT secrets are strictly prohibited
        if settings.jwt_secret == INSECURE_DEV_JWT_SECRET:
            raise ConfigurationError(
                "Insecure default JWT secret detected in production environment. "
                "Set OPENTRACE_JWT_SECRET to a strong, high-entropy secret (at least 32 characters)."
            )
        if len(settings.jwt_secret) < 32:
            raise ConfigurationError(
                "OPENTRACE_JWT_SECRET must be at least 32 characters long in production."
            )
    elif settings.require_auth and settings.jwt_secret == INSECURE_DEV_JWT_SECRET:
        import logging

        logging.getLogger("opentrace.config").warning(
            "Using default insecure JWT secret with OPENTRACE_REQUIRE_AUTH enabled. "
            "Configure a strong OPENTRACE_JWT_SECRET for production environments."
        )


_settings: Settings | None = None


def get_settings() -> Settings:
    """Return cached settings singleton."""
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def reset_settings() -> None:
    """Reset cached settings (useful for testing)."""
    global _settings
    _settings = None
