"""Unit tests for SEC-02: Security configuration validation and production gates."""

from __future__ import annotations

import pytest

from opentrace.config import (
    INSECURE_DEV_JWT_SECRET,
    Settings,
    load_settings,
    reset_settings,
    validate_security_configuration,
)
from opentrace.core.errors import ConfigurationError


def test_sec_02_dev_mode_permits_default_secret() -> None:
    """In development mode, the default secret is permitted for convenience."""
    settings = Settings(
        environment="development",
        jwt_secret=INSECURE_DEV_JWT_SECRET,
        require_auth=False,
    )
    # Should not raise
    validate_security_configuration(settings)


def test_sec_02_production_rejects_default_secret() -> None:
    """In production mode, the default insecure secret must be rejected."""
    settings = Settings(
        environment="production",
        jwt_secret=INSECURE_DEV_JWT_SECRET,
        require_auth=True,
    )
    with pytest.raises(ConfigurationError) as exc_info:
        validate_security_configuration(settings)
    assert "Insecure default JWT secret detected" in str(exc_info.value)


def test_sec_02_production_rejects_short_secret() -> None:
    """In production mode, secrets under 32 characters must be rejected."""
    settings = Settings(
        environment="production",
        jwt_secret="short-secret-12345",
        require_auth=True,
    )
    with pytest.raises(ConfigurationError) as exc_info:
        validate_security_configuration(settings)
    assert "at least 32 characters long" in str(exc_info.value)


def test_sec_02_production_accepts_strong_secret() -> None:
    """In production mode, strong 32+ character secrets must be accepted."""
    strong_secret = "a_very_strong_and_secure_jwt_secret_that_is_long_enough_123456"
    settings = Settings(
        environment="production",
        jwt_secret=strong_secret,
        require_auth=True,
    )
    # Should not raise
    validate_security_configuration(settings)


def test_sec_02_load_settings_fails_closed_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """load_settings() fails closed when ENVIRONMENT=production and no strong secret is set."""
    reset_settings()
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("OPENTRACE_JWT_SECRET", raising=False)
    monkeypatch.delenv("JWT_SECRET", raising=False)

    with pytest.raises(ConfigurationError):
        load_settings()
    reset_settings()
