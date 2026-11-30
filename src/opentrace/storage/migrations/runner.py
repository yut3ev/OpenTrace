"""Database migration runner and schema versioning for OpenTrace."""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime

logger = logging.getLogger("opentrace.storage.migrations")


@dataclass(frozen=True)
class SchemaMigration:
    """Represents an atomic, versioned database schema migration."""

    version: int
    name: str
    up: list[str]


MIGRATIONS: list[SchemaMigration] = [
    # Version 1: Core tables (users, investigations with user_id, password_resets, audit_events)
    SchemaMigration(
        version=1,
        name="initial_schema_with_auth_and_isolation",
        up=[
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                hashed_password TEXT NOT NULL,
                name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                preferences TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
            """,
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id TEXT PRIMARY KEY,
                user_id TEXT,
                created_at TEXT NOT NULL,
                status TEXT,
                target_type TEXT,
                query TEXT,
                payload TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_inv_user_created ON investigations(user_id, created_at DESC);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_inv_created_at ON investigations(created_at DESC);
            """,
            """
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                user_id TEXT,
                action TEXT NOT NULL,
                ip_address TEXT,
                created_at TEXT NOT NULL,
                details TEXT
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_events(user_id, created_at DESC);
            """,
        ],
    ),
    # Version 2: Unified Profile Schema & Data Architecture (Milestone 2)
    SchemaMigration(
        version=2,
        name="unified_profile_schema_and_provenance",
        up=[
            """
            CREATE TABLE IF NOT EXISTS profiles (
                profile_id TEXT PRIMARY KEY,
                entity_type TEXT NOT NULL DEFAULT 'social_account',
                platform TEXT,
                platform_account_id TEXT,
                username TEXT,
                display_name TEXT,
                profile_url TEXT,
                avatar_url TEXT,
                biography TEXT,
                location TEXT,
                website TEXT,
                statistics TEXT NOT NULL DEFAULT '{}',
                metadata TEXT NOT NULL DEFAULT '{}',
                platform_data TEXT NOT NULL DEFAULT '{}',
                first_observed_at TEXT,
                last_observed_at TEXT,
                platform_created_at TEXT,
                collected_at TEXT NOT NULL,
                investigation_id TEXT,
                FOREIGN KEY(investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_profiles_platform ON profiles(platform);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_profiles_username ON profiles(username);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_profiles_investigation ON profiles(investigation_id);
            """,
            """
            CREATE TABLE IF NOT EXISTS profile_observations (
                observation_id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL,
                field_name TEXT NOT NULL,
                value TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_platform TEXT NOT NULL,
                source_url TEXT,
                collected_at TEXT NOT NULL,
                source_updated_at TEXT,
                extraction_method TEXT NOT NULL DEFAULT 'api_public',
                confidence TEXT NOT NULL DEFAULT 'medium',
                verification_status TEXT NOT NULL DEFAULT 'observed',
                visibility TEXT NOT NULL DEFAULT 'public',
                evidence_id TEXT,
                evidence_hash TEXT,
                FOREIGN KEY(profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_obs_profile ON profile_observations(profile_id);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_obs_field ON profile_observations(field_name);
            """,
            """
            CREATE TABLE IF NOT EXISTS intelligence_sources (
                source_id TEXT NOT NULL,
                profile_id TEXT NOT NULL,
                source_platform TEXT NOT NULL,
                source_url TEXT,
                collection_method TEXT NOT NULL DEFAULT 'automated',
                collected_at TEXT,
                http_status INTEGER,
                adapter_id TEXT,
                adapter_version TEXT NOT NULL DEFAULT '0.1.0',
                artifact_hash TEXT,
                PRIMARY KEY(source_id, profile_id),
                FOREIGN KEY(profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS profile_relationships (
                relationship_id TEXT PRIMARY KEY,
                source_profile_id TEXT NOT NULL,
                target_profile_id TEXT NOT NULL,
                relation_type TEXT NOT NULL,
                confidence TEXT NOT NULL DEFAULT 'medium',
                evidence_ids TEXT NOT NULL DEFAULT '[]',
                created_at TEXT,
                relationship_method TEXT NOT NULL DEFAULT 'automated_correlation',
                verification_status TEXT NOT NULL DEFAULT 'observed',
                basis TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(source_profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE,
                FOREIGN KEY(target_profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
            );
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_rel_source ON profile_relationships(source_profile_id);
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_rel_target ON profile_relationships(target_profile_id);
            """,
        ],
    ),
    SchemaMigration(
        version=3,
        name="breach_intelligence_schema",
        up=[
            """
            CREATE TABLE IF NOT EXISTS breach_searches (
                search_id TEXT PRIMARY KEY,
                user_id TEXT,
                masked_query TEXT NOT NULL,
                query_hmac TEXT NOT NULL,
                search_type TEXT NOT NULL,
                ip_version INTEGER,
                authorization_scope TEXT NOT NULL DEFAULT 'public_personal',
                authorization_purpose TEXT,
                status TEXT NOT NULL DEFAULT 'completed',
                providers_queried INTEGER NOT NULL DEFAULT 0,
                successful_providers INTEGER NOT NULL DEFAULT 0,
                failed_providers INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_breach_searches_user ON breach_searches(user_id);",
            "CREATE INDEX IF NOT EXISTS idx_breach_searches_hmac ON breach_searches(query_hmac);",
            """
            CREATE TABLE IF NOT EXISTS breach_incidents (
                incident_id TEXT PRIMARY KEY,
                search_id TEXT NOT NULL,
                breach_name TEXT NOT NULL,
                affected_domain TEXT,
                incident_date TEXT,
                verification_status TEXT NOT NULL,
                confidence TEXT NOT NULL,
                reported_record_count INTEGER,
                exposed_categories_json TEXT NOT NULL DEFAULT '[]',
                FOREIGN KEY(search_id) REFERENCES breach_searches(search_id) ON DELETE CASCADE
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_breach_incidents_search ON breach_incidents(search_id);",
            """
            CREATE TABLE IF NOT EXISTS breach_findings (
                finding_id TEXT PRIMARY KEY,
                search_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                breach_name TEXT NOT NULL,
                affected_domain TEXT,
                incident_date TEXT,
                verification_status TEXT NOT NULL,
                confidence TEXT NOT NULL,
                visibility TEXT NOT NULL DEFAULT 'public',
                ip_observation_kind TEXT,
                is_identity_confirmed INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(search_id) REFERENCES breach_searches(search_id) ON DELETE CASCADE
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_breach_findings_search ON breach_findings(search_id);",
            """
            CREATE TABLE IF NOT EXISTS breach_provider_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                search_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                provider_name TEXT NOT NULL,
                status TEXT NOT NULL,
                availability TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                findings_count INTEGER NOT NULL DEFAULT 0,
                duration_ms REAL NOT NULL DEFAULT 0.0,
                FOREIGN KEY(search_id) REFERENCES breach_searches(search_id) ON DELETE CASCADE
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_breach_runs_search ON breach_provider_runs(search_id);",
        ],
    ),
]


def run_migrations(db_path: str) -> int:
    """Apply any pending schema migrations to SQLite database. Returns highest version applied."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            """
        )
        conn.commit()

        cursor = conn.execute("SELECT version FROM schema_migrations")
        applied_versions = {row[0] for row in cursor.fetchall()}

        # Check existing investigations table for backwards compatibility schema upgrades
        cur = conn.execute("PRAGMA table_info(investigations);")
        columns = [row[1] for row in cur.fetchall()]
        if columns and "user_id" not in columns:
            logger.info(
                "Migrating legacy investigations table: adding user_id, status, target_type, query"
            )
            try:
                conn.execute("ALTER TABLE investigations ADD COLUMN user_id TEXT;")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE investigations ADD COLUMN status TEXT;")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE investigations ADD COLUMN target_type TEXT;")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE investigations ADD COLUMN query TEXT;")
            except sqlite3.OperationalError:
                pass
            conn.commit()

        highest = max(applied_versions) if applied_versions else 0
        for migration in MIGRATIONS:
            if migration.version not in applied_versions:
                logger.info("Applying migration v%s: %s", migration.version, migration.name)
                for stmt in migration.up:
                    conn.execute(stmt)
                now_str = datetime.now(UTC).isoformat()
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (migration.version, migration.name, now_str),
                )
                conn.commit()
                highest = migration.version

        return highest
    finally:
        conn.close()
