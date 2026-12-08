"""Unit tests for fail-closed owner-only API docs (/docs, /redoc, /openapi.json)."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import create_app
from opentrace.config import reset_settings


def _basic_header(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def test_docs_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENTRACE_ENABLE_DOCS", raising=False)
    monkeypatch.delenv("OPENTRACE_DOCS_PASSWORD", raising=False)
    reset_settings()
    try:
        client = TestClient(create_app())
        for path in ("/docs", "/redoc", "/openapi.json"):
            resp = client.get(path)
            assert resp.status_code == 404, f"{path} should return 404 by default"
    finally:
        reset_settings()


def test_docs_fail_closed_without_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENTRACE_ENABLE_DOCS", "true")
    monkeypatch.delenv("OPENTRACE_DOCS_PASSWORD", raising=False)
    reset_settings()
    try:
        client = TestClient(create_app())
        for path in ("/docs", "/redoc", "/openapi.json"):
            resp = client.get(path)
            assert resp.status_code == 404
    finally:
        reset_settings()


def test_docs_require_owner_basic_auth_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENTRACE_ENABLE_DOCS", "true")
    monkeypatch.setenv("OPENTRACE_DOCS_USERNAME", "repo-owner")
    monkeypatch.setenv("OPENTRACE_DOCS_PASSWORD", "super-secret-owner-pass-2026")
    reset_settings()
    try:
        client = TestClient(create_app())

        # Unauthenticated -> 401 with Basic challenge
        unauth = client.get("/docs")
        assert unauth.status_code == 401
        assert "Basic" in unauth.headers.get("www-authenticate", "")

        # Wrong password -> 401
        wrong = client.get("/docs", headers=_basic_header("repo-owner", "wrong-pass"))
        assert wrong.status_code == 401

        # Valid owner credentials -> 200
        ok_docs = client.get(
            "/docs",
            headers=_basic_header("repo-owner", "super-secret-owner-pass-2026"),
        )
        assert ok_docs.status_code == 200

        ok_schema = client.get(
            "/openapi.json",
            headers=_basic_header("repo-owner", "super-secret-owner-pass-2026"),
        )
        assert ok_schema.status_code == 200
        assert "paths" in ok_schema.json()
    finally:
        reset_settings()
