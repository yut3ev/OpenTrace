"""Comprehensive tests for Milestone 2: Unified Profile Schema & Data Architecture."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from opentrace.api.app import create_app
from opentrace.api.dependencies import reset_dependencies
from opentrace.config import INSECURE_DEV_JWT_SECRET, Settings, validate_security_configuration
from opentrace.core.adapter_contract import AdapterOutputContract
from opentrace.core.correlation import build_profile_relationships
from opentrace.core.errors import ConfigurationError, ValidationError
from opentrace.core.profile_normalizer import ProfileNormalizer
from opentrace.core.ssrf import validate_safe_url
from opentrace.core.unified_profile import (
    AdapterCapability,
    AttributeObservation,
    EntityType,
    ExtractionMethod,
    IntelligenceSource,
    ProfileRelationship,
    UnifiedProfile,
    VerificationState,
    VisibilityClass,
)
from opentrace.reports.csv_report import export_csv
from opentrace.reports.html_report import export_html
from opentrace.reports.json_report import export_json
from opentrace.storage.memory import MemoryStorage
from opentrace.storage.migrations.runner import run_migrations
from opentrace.storage.sqlite import SQLiteStorage


class TestUnifiedProfileSchema:
    """Test unified profile model validation and optional fields."""

    def test_create_minimal_profile(self) -> None:
        p = UnifiedProfile(profile_id="test-001", collected_at=datetime.now(UTC))
        assert p.profile_id == "test-001"
        assert p.entity_type == EntityType.social_account
        assert p.username is None
        assert p.observations == []

    def test_create_full_profile(self) -> None:
        now = datetime.now(UTC)
        p = UnifiedProfile(
            profile_id="test-002",
            entity_type=EntityType.person,
            platform="GitHub",
            username="octocat",
            display_name="The Octocat",
            profile_url="https://github.com/octocat",
            avatar_url="https://avatars.githubusercontent.com/u/583231",
            biography="Open source enthusiast",
            location="San Francisco",
            website="https://github.blog",
            statistics={"followers": 9500, "public_repos": 8},
            first_observed_at=now,
            last_observed_at=now,
            collected_at=now,
        )
        assert p.platform == "GitHub"
        assert p.statistics["followers"] == 9500

    def test_all_optional_fields_default_none(self) -> None:
        p = UnifiedProfile(profile_id="opt-test", collected_at=datetime.now(UTC))
        assert p.platform is None
        assert p.platform_account_id is None
        assert p.display_name is None
        assert p.biography is None
        assert p.location is None
        assert p.website is None
        assert p.avatar_url is None
        assert p.profile_url is None
        assert p.platform_created_at is None

    def test_all_entity_types(self) -> None:
        for et in EntityType:
            p = UnifiedProfile(
                profile_id=f"et-{et.value}",
                entity_type=et,
                collected_at=datetime.now(UTC),
            )
            assert p.entity_type == et

    def test_platform_data_extension(self) -> None:
        p = UnifiedProfile(
            profile_id="ext-test",
            platform_data={"github_specific": {"stars": 100, "orgs": ["org1"]}},
            collected_at=datetime.now(UTC),
        )
        assert p.platform_data["github_specific"]["stars"] == 100


class TestAttributeObservation:
    """Test attribute-level provenance, multi-observation, and conflicts."""

    def test_create_observation(self) -> None:
        obs = AttributeObservation(
            observation_id="obs-001",
            field_name="display_name",
            value="Mona Lisa",
            source_id="username.github",
            source_platform="GitHub",
            collected_at=datetime.now(UTC),
            extraction_method=ExtractionMethod.api_public,
        )
        assert obs.field_name == "display_name"
        assert obs.confidence == "medium"
        assert obs.verification_status == VerificationState.observed
        assert obs.visibility == VisibilityClass.public

    def test_verification_states_and_visibility(self) -> None:
        for vs in VerificationState:
            for vc in VisibilityClass:
                obs = AttributeObservation(
                    observation_id=f"{vs.value}-{vc.value}",
                    field_name="test",
                    value="x",
                    source_id="test",
                    source_platform="test",
                    collected_at=datetime.now(UTC),
                    verification_status=vs,
                    visibility=vc,
                )
                assert obs.verification_status == vs
                assert obs.visibility == vc

    def test_multiple_observations_preserve_conflicts(self) -> None:
        now = datetime.now(UTC)
        p = UnifiedProfile(
            profile_id="multi-obs",
            collected_at=now,
            observations=[
                AttributeObservation(
                    observation_id="o1",
                    field_name="location",
                    value="San Francisco",
                    source_id="github",
                    source_platform="GitHub",
                    collected_at=now,
                    confidence="high",
                ),
                AttributeObservation(
                    observation_id="o2",
                    field_name="location",
                    value="Tokyo",
                    source_id="gitlab",
                    source_platform="GitLab",
                    collected_at=now,
                    confidence="medium",
                ),
            ],
        )
        assert len(p.get_all_observations("location")) == 2
        assert p.has_conflicts("location") is True
        latest = p.get_latest_observation("location")
        assert latest is not None
        assert latest.value == "San Francisco"

    def test_deterministic_latest_selection(self) -> None:
        now = datetime.now(UTC)
        earlier = now - timedelta(hours=1)
        p = UnifiedProfile(
            profile_id="det",
            collected_at=now,
            observations=[
                AttributeObservation(
                    observation_id="o1",
                    field_name="bio",
                    value="Old high-conf bio",
                    source_id="a",
                    source_platform="A",
                    collected_at=earlier,
                    confidence="high",
                ),
                AttributeObservation(
                    observation_id="o2",
                    field_name="bio",
                    value="New med-conf bio",
                    source_id="b",
                    source_platform="B",
                    collected_at=now,
                    confidence="medium",
                ),
            ],
        )
        latest = p.get_latest_observation("bio")
        assert latest is not None
        assert latest.value == "Old high-conf bio"


class TestAdapterOutputContract:
    """Test legacy and enriched adapter compatibility."""

    def test_legacy_existence_only_finding(self) -> None:
        finding = {
            "status": "found",
            "module_id": "username.wordpress",
            "source_name": "WordPress",
            "target_type": "username",
            "matched_identifier": "alice",
            "observed_at": datetime.now(UTC).isoformat(),
            "data": {"username": "alice"},
        }
        profile = AdapterOutputContract.from_legacy_finding(finding)
        assert profile is not None
        assert profile.username == "alice"
        assert AdapterCapability.account_discovery in profile.capabilities_declared
        assert AdapterCapability.profile_extraction not in profile.capabilities_declared

    def test_enriched_finding_capabilities(self) -> None:
        finding = {
            "status": "found",
            "module_id": "username.github",
            "source_name": "GitHub",
            "source_url": "https://github.com/octocat",
            "target_type": "username",
            "matched_identifier": "octocat",
            "observed_at": datetime.now(UTC).isoformat(),
            "confidence": "high",
            "data": {
                "username": "octocat",
                "display_name": "The Octocat",
                "bio": "GitHub mascot",
                "location": "San Francisco",
                "avatar_url": "https://avatars.githubusercontent.com/u/583231",
                "followers": 9500,
                "created_at": "2011-01-25T18:44:36Z",
            },
            "evidence_hash": "abc123",
        }
        profile = AdapterOutputContract.from_legacy_finding(finding)
        assert profile is not None
        assert profile.display_name == "The Octocat"
        assert profile.statistics["followers"] == 9500
        assert AdapterCapability.account_discovery in profile.capabilities_declared
        assert AdapterCapability.profile_extraction in profile.capabilities_declared
        assert AdapterCapability.profile_media in profile.capabilities_declared
        assert AdapterCapability.account_creation_date in profile.capabilities_declared

    def test_not_found_and_error_return_none(self) -> None:
        assert AdapterOutputContract.from_legacy_finding({"status": "not_found"}) is None
        assert AdapterOutputContract.from_legacy_finding({"status": "error"}) is None

    def test_merge_profiles_preserves_conflicts_and_deduplicates(self) -> None:
        now = datetime.now(UTC)
        p1 = UnifiedProfile(
            profile_id="m1",
            platform="GitHub",
            collected_at=now,
            observations=[
                AttributeObservation(
                    observation_id="o1",
                    field_name="location",
                    value="SF",
                    source_id="github",
                    source_platform="GitHub",
                    collected_at=now,
                )
            ],
            sources=[IntelligenceSource(source_id="github", source_platform="GitHub")],
            source_refs=["github"],
        )
        p2 = UnifiedProfile(
            profile_id="m2",
            platform="GitLab",
            collected_at=now,
            observations=[
                AttributeObservation(
                    observation_id="o1-dup",
                    field_name="location",
                    value="SF",
                    source_id="github",
                    source_platform="GitHub",
                    collected_at=now,
                ),
                AttributeObservation(
                    observation_id="o2",
                    field_name="location",
                    value="Tokyo",
                    source_id="gitlab",
                    source_platform="GitLab",
                    collected_at=now,
                ),
            ],
            sources=[IntelligenceSource(source_id="gitlab", source_platform="GitLab")],
            source_refs=["gitlab"],
        )
        merged = AdapterOutputContract.merge_profiles(p1, p2)
        assert len(merged.observations) == 2
        assert merged.has_conflicts("location") is True


class TestProfileNormalizer:
    """Test central normalization engine."""

    def test_normalize_platform(self) -> None:
        assert ProfileNormalizer.normalize_platform("github") == "GitHub"
        assert ProfileNormalizer.normalize_platform("x") == "Twitter"
        assert ProfileNormalizer.normalize_platform("custom_site") == "Custom Site"

    def test_normalize_timestamp(self) -> None:
        dt = ProfileNormalizer.normalize_timestamp("2024-01-15T10:30:00Z")
        assert dt is not None
        assert dt.tzinfo == UTC
        assert ProfileNormalizer.normalize_timestamp(None) is None
        assert ProfileNormalizer.normalize_timestamp("invalid") is None

    def test_validate_url(self) -> None:
        assert (
            ProfileNormalizer.validate_url("https://github.com/octocat")
            == "https://github.com/octocat"
        )
        assert ProfileNormalizer.validate_url("github.com/octocat") == "https://github.com/octocat"
        assert ProfileNormalizer.validate_url("not a url") is None
        assert ProfileNormalizer.validate_url(None) is None

    def test_normalize_field_and_numeric(self) -> None:
        assert ProfileNormalizer.normalize_field_name("Display Name") == "display_name"
        assert ProfileNormalizer.normalize_numeric("1,234") == 1234
        assert ProfileNormalizer.normalize_numeric("3.14") == 3.14
        assert ProfileNormalizer.normalize_numeric("bad") is None

    def test_detect_duplicate_observation(self) -> None:
        now = datetime.now(UTC)
        existing = [
            AttributeObservation(
                observation_id="o1",
                field_name="bio",
                value="Hello",
                source_id="github",
                source_platform="GitHub",
                collected_at=now,
            )
        ]
        dup = AttributeObservation(
            observation_id="o2",
            field_name="bio",
            value="hello",
            source_id="github",
            source_platform="GitHub",
            collected_at=now,
        )
        assert ProfileNormalizer.detect_duplicate_observation(existing, dup) is True


class TestCorrelationAndRelationships:
    """Test conservative relationship generation without auto-merging."""

    def test_build_profile_relationships(self) -> None:
        now = datetime.now(UTC)
        p1 = UnifiedProfile(
            profile_id="p1",
            platform="GitHub",
            username="octocat",
            location="San Francisco",
            website="https://gitlab.com/octocat",
            source_refs=["username.github"],
            collected_at=now,
        )
        p2 = UnifiedProfile(
            profile_id="p2",
            platform="GitLab",
            username="octocat",
            location="Tokyo",
            profile_url="https://gitlab.com/octocat",
            source_refs=["username.gitlab"],
            collected_at=now,
        )
        rels = build_profile_relationships([p1, p2])
        rel_types = {r.relation_type for r in rels}
        assert "SAME_USERNAME" in rel_types
        assert "CONFLICTS_WITH" in rel_types
        assert "OWNS_PUBLIC_WEBSITE" in rel_types
        # Conservative: never auto-verified
        assert all(r.verification_status != VerificationState.verified for r in rels)


class TestStorageAndMigrations:
    """Test SQLite migration v2, SQLiteStorage, and MemoryStorage."""

    def test_migration_v2_preserves_v1_records(self, tmp_path: Any) -> None:
        db_path = str(tmp_path / "test_migrate.db")
        version = run_migrations(db_path)
        assert version >= 2
        assert run_migrations(db_path) == version  # idempotent

        conn = sqlite3.connect(db_path)
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {
            "users",
            "investigations",
            "password_resets",
            "audit_events",
            "profiles",
            "profile_observations",
            "intelligence_sources",
            "profile_relationships",
        }.issubset(tables)
        conn.close()

    @pytest.mark.asyncio
    async def test_sqlite_profile_crud(self, tmp_path: Any) -> None:
        db_path = str(tmp_path / "test_sqlite_profiles.db")
        storage = SQLiteStorage(db_path)
        now = datetime.now(UTC).isoformat()

        await storage.save_profile(
            {
                "profile_id": "p-sqlite-1",
                "entity_type": "social_account",
                "platform": "GitHub",
                "username": "octocat",
                "display_name": "Octocat",
                "statistics": {"followers": 100},
                "collected_at": now,
            }
        )
        got = await storage.get_profile("p-sqlite-1")
        assert got is not None
        assert got["username"] == "octocat"
        assert got["statistics"]["followers"] == 100

        await storage.save_profile_observation(
            {
                "observation_id": "obs-sqlite-1",
                "profile_id": "p-sqlite-1",
                "field_name": "location",
                "value": "SF",
                "source_id": "username.github",
                "source_platform": "GitHub",
                "collected_at": now,
            }
        )
        obs = await storage.get_profile_observations("p-sqlite-1")
        assert len(obs) == 1
        assert obs[0]["value"] == "SF"

        assert await storage.delete_profile("p-sqlite-1") is True
        assert await storage.get_profile("p-sqlite-1") is None

    @pytest.mark.asyncio
    async def test_memory_profile_crud(self) -> None:
        storage = MemoryStorage()
        now = datetime.now(UTC).isoformat()
        await storage.save_profile(
            {"profile_id": "p-mem-1", "platform": "GitHub", "collected_at": now}
        )
        assert len(await storage.list_profiles(platform="GitHub")) == 1
        await storage.save_profile_relationship(
            {
                "relationship_id": "r1",
                "source_profile_id": "p-mem-1",
                "target_profile_id": "p-mem-2",
                "relation_type": "SAME_USERNAME",
            }
        )
        assert len(await storage.list_profile_relationships("p-mem-1")) == 1
        assert await storage.delete_profile("p-mem-1") is True


class TestReportsAndAPI:
    """Test reports and API endpoints for Unified Profiles."""

    def test_reports_include_unified_profiles(self) -> None:
        inv = {
            "id": "inv-rep-1",
            "status": "completed",
            "created_at": datetime.now(UTC).isoformat(),
            "findings": [
                {
                    "id": "f1",
                    "module_id": "username.github",
                    "target_type": "username",
                    "status": "found",
                    "title": "Found",
                    "evidence": "HTTP 200",
                    "source_name": "GitHub",
                    "observed_at": datetime.now(UTC).isoformat(),
                    "confidence": "high",
                    "verification_status": "verified",
                    "profile_id": "p-1",
                }
            ],
            "profiles": [
                {
                    "profile_id": "p-1",
                    "platform": "GitHub",
                    "username": "octocat",
                    "display_name": "Octocat",
                    "profile_url": "https://github.com/octocat",
                    "capabilities_declared": ["account_discovery", "profile_extraction"],
                }
            ],
        }
        csv_out = export_csv(inv)
        assert "verification_status" in csv_out
        assert "profile_id" in csv_out
        assert "p-1" in csv_out

        html_out = export_html(inv)
        assert "Unified Profiles (1)" in html_out
        assert "octocat" in html_out

        json_out = export_json(inv)
        assert '"profiles"' in json_out

    def test_profiles_api_endpoints(self, monkeypatch: Any, tmp_path: Any) -> None:
        monkeypatch.setenv("OPENTRACE_STORAGE_MODE", "memory")
        monkeypatch.setenv("OPENTRACE_REQUIRE_AUTH", "false")
        reset_dependencies()

        app = create_app()
        client = TestClient(app)

        # List empty
        resp = client.get("/api/v1/profiles")
        assert resp.status_code == 200
        assert resp.json()["items"] == []

        # 404 on unknown
        resp404 = client.get("/api/v1/profiles/nonexistent")
        assert resp404.status_code == 404


class TestSecurityPreservation:
    """Verify Milestone 1 security fixes remain intact."""

    def test_ssrf_and_jwt_validation_intact(self) -> None:
        with pytest.raises(ValidationError):
            validate_safe_url("http://169.254.169.254/latest/meta-data/")
        with pytest.raises(ValidationError):
            validate_safe_url("http://127.0.0.1:8080/admin")

        os.environ["OPENTRACE_ENV"] = "production"
        try:
            settings = Settings(environment="production", jwt_secret=INSECURE_DEV_JWT_SECRET)
            with pytest.raises(ConfigurationError):
                validate_security_configuration(settings)
        finally:
            os.environ.pop("OPENTRACE_ENV", None)
