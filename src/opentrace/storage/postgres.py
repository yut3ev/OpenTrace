"""PostgreSQL storage backend for production persistent investigations and user accounts."""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.parse
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import psycopg2
from psycopg2 import pool

from opentrace.storage.interface import StorageBackend

logger = logging.getLogger("opentrace.storage.postgres")


def _json_serial(obj: Any) -> Any:
    """JSON serializer for objects not serializable by default json code."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Type {type(obj)} not serializable")


def normalize_postgres_url(url: str) -> str:
    """Normalize SQLAlchemy or cloud connection strings to standard psycopg2 DSN."""
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if "+asyncpg" in scheme or "+psycopg2" in scheme:
        scheme = "postgresql"
    elif scheme == "postgres":
        scheme = "postgresql"

    # Enforce sslmode=require for non-local hosts if not already specified
    query_params = urllib.parse.parse_qs(parsed.query)
    is_local = parsed.hostname in ("localhost", "127.0.0.1", None)
    if not is_local and "sslmode" not in query_params:
        query_params["sslmode"] = ["require"]

    new_query = urllib.parse.urlencode(query_params, doseq=True)
    return urllib.parse.urlunparse(
        (scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment)
    )


class PostgreSQLStorage(StorageBackend):
    """Production-grade PostgreSQL storage backend implementing the StorageBackend interface."""

    def __init__(self, database_url: str, min_conn: int = 1, max_conn: int = 10) -> None:
        self.raw_url = database_url
        self.dsn = normalize_postgres_url(database_url)
        self.min_conn = min_conn
        self.max_conn = max_conn
        self._pool: pool.ThreadedConnectionPool | None = None
        self._init_pool()
        self._init_db()

    def _init_pool(self) -> None:
        try:
            self._pool = pool.ThreadedConnectionPool(
                minconn=self.min_conn,
                maxconn=self.max_conn,
                dsn=self.dsn,
            )
            logger.info("Initialized PostgreSQL connection pool successfully.")
        except Exception as exc:
            logger.error("Failed to initialize PostgreSQL connection pool: %s", exc)
            raise

    @contextmanager
    def _get_conn(self) -> Generator[psycopg2.extensions.connection, None, None]:
        if not self._pool:
            self._init_pool()
        assert self._pool is not None
        conn = self._pool.getconn()
        try:
            yield conn
        except Exception:
            conn.rollback()
            raise
        finally:
            if self._pool and not conn.closed:
                self._pool.putconn(conn)

    def _init_db(self) -> None:
        """Run database migrations and ensure all tables and indexes exist."""
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        name VARCHAR(255) NOT NULL,
                        applied_at VARCHAR(100) NOT NULL
                    );
                    """
                )
                cur.execute("SELECT version FROM schema_migrations WHERE version = 1;")
                if not cur.fetchone():
                    logger.info("Applying PostgreSQL schema migration v1...")
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS users (
                            id VARCHAR(64) PRIMARY KEY,
                            email VARCHAR(255) UNIQUE NOT NULL,
                            hashed_password TEXT NOT NULL,
                            name VARCHAR(255) NOT NULL,
                            role VARCHAR(50) NOT NULL DEFAULT 'user',
                            is_active BOOLEAN NOT NULL DEFAULT TRUE,
                            preferences TEXT NOT NULL DEFAULT '{}',
                            created_at VARCHAR(100) NOT NULL,
                            updated_at VARCHAR(100) NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

                        CREATE TABLE IF NOT EXISTS investigations (
                            id VARCHAR(64) PRIMARY KEY,
                            user_id VARCHAR(64) REFERENCES users(id) ON DELETE CASCADE,
                            created_at VARCHAR(100) NOT NULL,
                            status VARCHAR(50),
                            target_type VARCHAR(50),
                            query TEXT,
                            payload TEXT NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_inv_user_created ON investigations(user_id, created_at DESC);
                        CREATE INDEX IF NOT EXISTS idx_inv_created_at ON investigations(created_at DESC);

                        CREATE TABLE IF NOT EXISTS password_resets (
                            token_hash VARCHAR(128) PRIMARY KEY,
                            user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                            expires_at VARCHAR(100) NOT NULL,
                            used BOOLEAN NOT NULL DEFAULT FALSE
                        );

                        CREATE TABLE IF NOT EXISTS audit_events (
                            id VARCHAR(64) PRIMARY KEY,
                            user_id VARCHAR(64),
                            action VARCHAR(100) NOT NULL,
                            ip_address VARCHAR(45),
                            created_at VARCHAR(100) NOT NULL,
                            details TEXT
                        );
                        CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_events(user_id, created_at DESC);

                        INSERT INTO schema_migrations (version, name, applied_at)
                        VALUES (1, 'initial_schema_with_auth_and_isolation', %s)
                        ON CONFLICT (version) DO NOTHING;
                        """,
                        (datetime.now(UTC).isoformat(),),
                    )
                cur.execute("SELECT version FROM schema_migrations WHERE version = 2;")
                if not cur.fetchone():
                    logger.info("Applying PostgreSQL schema migration v2...")
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS profiles (
                            profile_id VARCHAR(128) PRIMARY KEY,
                            entity_type VARCHAR(64) NOT NULL DEFAULT 'social_account',
                            platform VARCHAR(128),
                            platform_account_id VARCHAR(255),
                            username VARCHAR(255),
                            display_name VARCHAR(255),
                            profile_url TEXT,
                            avatar_url TEXT,
                            biography TEXT,
                            location TEXT,
                            website TEXT,
                            statistics TEXT NOT NULL DEFAULT '{}',
                            metadata TEXT NOT NULL DEFAULT '{}',
                            platform_data TEXT NOT NULL DEFAULT '{}',
                            first_observed_at VARCHAR(100),
                            last_observed_at VARCHAR(100),
                            platform_created_at VARCHAR(100),
                            collected_at VARCHAR(100) NOT NULL,
                            investigation_id VARCHAR(64) REFERENCES investigations(id) ON DELETE CASCADE
                        );
                        CREATE INDEX IF NOT EXISTS idx_profiles_platform ON profiles(platform);
                        CREATE INDEX IF NOT EXISTS idx_profiles_username ON profiles(username);
                        CREATE INDEX IF NOT EXISTS idx_profiles_investigation ON profiles(investigation_id);

                        CREATE TABLE IF NOT EXISTS profile_observations (
                            observation_id VARCHAR(128) PRIMARY KEY,
                            profile_id VARCHAR(128) NOT NULL REFERENCES profiles(profile_id) ON DELETE CASCADE,
                            field_name VARCHAR(128) NOT NULL,
                            value TEXT NOT NULL,
                            source_id VARCHAR(128) NOT NULL,
                            source_platform VARCHAR(128) NOT NULL,
                            source_url TEXT,
                            collected_at VARCHAR(100) NOT NULL,
                            source_updated_at VARCHAR(100),
                            extraction_method VARCHAR(64) NOT NULL DEFAULT 'api_public',
                            confidence VARCHAR(32) NOT NULL DEFAULT 'medium',
                            verification_status VARCHAR(32) NOT NULL DEFAULT 'observed',
                            visibility VARCHAR(32) NOT NULL DEFAULT 'public',
                            evidence_id VARCHAR(128),
                            evidence_hash VARCHAR(128)
                        );
                        CREATE INDEX IF NOT EXISTS idx_obs_profile ON profile_observations(profile_id);
                        CREATE INDEX IF NOT EXISTS idx_obs_field ON profile_observations(field_name);

                        CREATE TABLE IF NOT EXISTS intelligence_sources (
                            source_id VARCHAR(128) NOT NULL,
                            profile_id VARCHAR(128) NOT NULL REFERENCES profiles(profile_id) ON DELETE CASCADE,
                            source_platform VARCHAR(128) NOT NULL,
                            source_url TEXT,
                            collection_method VARCHAR(64) NOT NULL DEFAULT 'automated',
                            collected_at VARCHAR(100),
                            http_status INTEGER,
                            adapter_id VARCHAR(128),
                            adapter_version VARCHAR(64) NOT NULL DEFAULT '0.1.0',
                            artifact_hash VARCHAR(128),
                            PRIMARY KEY(source_id, profile_id)
                        );

                        CREATE TABLE IF NOT EXISTS profile_relationships (
                            relationship_id VARCHAR(128) PRIMARY KEY,
                            source_profile_id VARCHAR(128) NOT NULL REFERENCES profiles(profile_id) ON DELETE CASCADE,
                            target_profile_id VARCHAR(128) NOT NULL REFERENCES profiles(profile_id) ON DELETE CASCADE,
                            relation_type VARCHAR(64) NOT NULL,
                            confidence VARCHAR(32) NOT NULL DEFAULT 'medium',
                            evidence_ids TEXT NOT NULL DEFAULT '[]',
                            created_at VARCHAR(100),
                            relationship_method VARCHAR(64) NOT NULL DEFAULT 'automated_correlation',
                            verification_status VARCHAR(32) NOT NULL DEFAULT 'observed',
                            basis TEXT NOT NULL DEFAULT ''
                        );
                        CREATE INDEX IF NOT EXISTS idx_rel_source ON profile_relationships(source_profile_id);
                        CREATE INDEX IF NOT EXISTS idx_rel_target ON profile_relationships(target_profile_id);

                        INSERT INTO schema_migrations (version, name, applied_at)
                        VALUES (2, 'unified_profile_schema_and_provenance', %s)
                        ON CONFLICT (version) DO NOTHING;
                        """,
                        (datetime.now(UTC).isoformat(),),
                    )
                cur.execute("SELECT version FROM schema_migrations WHERE version = 3;")
                if not cur.fetchone():
                    logger.info("Applying PostgreSQL schema migration v3...")
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS breach_searches (
                            search_id VARCHAR(128) PRIMARY KEY,
                            user_id VARCHAR(128),
                            masked_query TEXT NOT NULL,
                            query_hmac VARCHAR(128) NOT NULL,
                            search_type VARCHAR(32) NOT NULL,
                            ip_version INTEGER,
                            authorization_scope VARCHAR(64) NOT NULL DEFAULT 'public_personal',
                            authorization_purpose TEXT,
                            status VARCHAR(32) NOT NULL DEFAULT 'completed',
                            providers_queried INTEGER NOT NULL DEFAULT 0,
                            successful_providers INTEGER NOT NULL DEFAULT 0,
                            failed_providers INTEGER NOT NULL DEFAULT 0,
                            payload_json TEXT NOT NULL,
                            created_at VARCHAR(100) NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_breach_searches_user ON breach_searches(user_id);
                        CREATE INDEX IF NOT EXISTS idx_breach_searches_hmac ON breach_searches(query_hmac);

                        CREATE TABLE IF NOT EXISTS breach_incidents (
                            incident_id VARCHAR(128) PRIMARY KEY,
                            search_id VARCHAR(128) NOT NULL REFERENCES breach_searches(search_id) ON DELETE CASCADE,
                            breach_name TEXT NOT NULL,
                            affected_domain TEXT,
                            incident_date VARCHAR(100),
                            verification_status VARCHAR(64) NOT NULL,
                            confidence VARCHAR(32) NOT NULL,
                            reported_record_count BIGINT,
                            exposed_categories_json TEXT NOT NULL DEFAULT '[]'
                        );
                        CREATE INDEX IF NOT EXISTS idx_breach_incidents_search ON breach_incidents(search_id);

                        CREATE TABLE IF NOT EXISTS breach_findings (
                            finding_id VARCHAR(128) PRIMARY KEY,
                            search_id VARCHAR(128) NOT NULL REFERENCES breach_searches(search_id) ON DELETE CASCADE,
                            provider_id VARCHAR(64) NOT NULL,
                            breach_name TEXT NOT NULL,
                            affected_domain TEXT,
                            incident_date VARCHAR(100),
                            verification_status VARCHAR(64) NOT NULL,
                            confidence VARCHAR(32) NOT NULL,
                            visibility VARCHAR(32) NOT NULL DEFAULT 'public',
                            ip_observation_kind VARCHAR(64),
                            is_identity_confirmed BOOLEAN NOT NULL DEFAULT FALSE
                        );
                        CREATE INDEX IF NOT EXISTS idx_breach_findings_search ON breach_findings(search_id);

                        CREATE TABLE IF NOT EXISTS breach_provider_runs (
                            id SERIAL PRIMARY KEY,
                            search_id VARCHAR(128) NOT NULL REFERENCES breach_searches(search_id) ON DELETE CASCADE,
                            provider_id VARCHAR(64) NOT NULL,
                            provider_name TEXT NOT NULL,
                            status VARCHAR(32) NOT NULL,
                            availability VARCHAR(64) NOT NULL,
                            reason TEXT NOT NULL DEFAULT '',
                            findings_count INTEGER NOT NULL DEFAULT 0,
                            duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0
                        );
                        CREATE INDEX IF NOT EXISTS idx_breach_runs_search ON breach_provider_runs(search_id);

                        INSERT INTO schema_migrations (version, name, applied_at)
                        VALUES (3, 'breach_intelligence_schema', %s)
                        ON CONFLICT (version) DO NOTHING;
                        """,
                        (datetime.now(UTC).isoformat(),),
                    )
            conn.commit()

    # -------------------------------------------------------------------------
    # Investigation Persistence
    # -------------------------------------------------------------------------
    def _sync_save(self, investigation: dict[str, Any], user_id: str | None = None) -> None:
        inv_id = str(investigation["id"])
        uid = user_id or investigation.get("user_id")
        created_at = str(investigation.get("created_at") or datetime.now(UTC).isoformat())
        status = str(investigation.get("status", "unknown"))

        req = investigation.get("request", {})
        target_type = None
        query = None
        if isinstance(req, dict):
            for k in ("username", "email", "phone", "name", "web", "query"):
                if req.get(k):
                    target_type = k
                    query = str(req[k])
                    break

        if uid and "user_id" not in investigation:
            investigation["user_id"] = uid

        payload = json.dumps(investigation, default=_json_serial)
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO investigations (id, user_id, created_at, status, target_type, query, payload)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(id) DO UPDATE SET
                        user_id = coalesce(excluded.user_id, investigations.user_id),
                        status = excluded.status,
                        target_type = excluded.target_type,
                        query = excluded.query,
                        payload = excluded.payload
                    """,
                    (inv_id, uid, created_at, status, target_type, query, payload),
                )
            conn.commit()

    def _sync_get(self, investigation_id: str, user_id: str | None = None) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                if user_id is not None:
                    cur.execute(
                        "SELECT payload FROM investigations WHERE id = %s AND user_id = %s",
                        (str(investigation_id), str(user_id)),
                    )
                else:
                    cur.execute(
                        "SELECT payload FROM investigations WHERE id = %s AND user_id IS NULL",
                        (str(investigation_id),),
                    )
                row = cur.fetchone()
                if row:
                    return json.loads(row[0])  # type: ignore[no-any-return]
                return None

    def _sync_list(self, limit: int, user_id: str | None = None) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                if user_id is not None:
                    cur.execute(
                        "SELECT payload FROM investigations WHERE user_id = %s ORDER BY created_at DESC LIMIT %s",
                        (str(user_id), limit),
                    )
                else:
                    cur.execute(
                        "SELECT payload FROM investigations WHERE user_id IS NULL ORDER BY created_at DESC LIMIT %s",
                        (limit,),
                    )
                rows = cur.fetchall()
                return [json.loads(r[0]) for r in rows]

    def _sync_delete(self, investigation_id: str, user_id: str | None = None) -> bool:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                if user_id is not None:
                    cur.execute(
                        "DELETE FROM investigations WHERE id = %s AND user_id = %s",
                        (str(investigation_id), str(user_id)),
                    )
                else:
                    cur.execute(
                        "DELETE FROM investigations WHERE id = %s AND user_id IS NULL",
                        (str(investigation_id),),
                    )
                deleted = cur.rowcount > 0
            conn.commit()
        return bool(deleted)

    def _sync_clear(self) -> None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM investigations")
            conn.commit()

    async def save_investigation(
        self, investigation: dict[str, Any], user_id: str | None = None
    ) -> None:
        await asyncio.to_thread(self._sync_save, investigation, user_id)

    async def get_investigation(
        self, investigation_id: str, user_id: str | None = None
    ) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_get, investigation_id, user_id)

    async def list_investigations(
        self, limit: int = 20, user_id: str | None = None
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_list, limit, user_id)

    async def delete_investigation(self, investigation_id: str, user_id: str | None = None) -> bool:
        return await asyncio.to_thread(self._sync_delete, investigation_id, user_id)

    async def clear(self) -> None:
        await asyncio.to_thread(self._sync_clear)

    # -------------------------------------------------------------------------
    # User Management Implementations
    # -------------------------------------------------------------------------
    def _row_to_user(self, row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "id": row[0],
            "email": row[1],
            "hashed_password": row[2],
            "name": row[3],
            "role": row[4],
            "is_active": bool(row[5]),
            "preferences": json.loads(row[6]) if isinstance(row[6], str) else (row[6] or {}),
            "created_at": row[7],
            "updated_at": row[8],
        }

    def _sync_create_user(self, user_dict: dict[str, Any]) -> dict[str, Any]:
        pref_str = json.dumps(user_dict.get("preferences", {}))
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (id, email, hashed_password, name, role, is_active, preferences, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        user_dict["id"],
                        user_dict["email"].strip().lower(),
                        user_dict["hashed_password"],
                        user_dict["name"].strip(),
                        user_dict.get("role", "user"),
                        bool(user_dict.get("is_active", True)),
                        pref_str,
                        user_dict["created_at"],
                        user_dict["updated_at"],
                    ),
                )
            conn.commit()
        return dict(user_dict)

    def _sync_get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, email, hashed_password, name, role, is_active, preferences, created_at, updated_at FROM users WHERE id = %s",
                    (str(user_id),),
                )
                row = cur.fetchone()
                return self._row_to_user(row) if row else None

    def _sync_get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, email, hashed_password, name, role, is_active, preferences, created_at, updated_at FROM users WHERE email = %s",
                    (email.strip().lower(),),
                )
                row = cur.fetchone()
                return self._row_to_user(row) if row else None

    def _sync_update_user(self, user_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        existing = self._sync_get_user_by_id(user_id)
        if not existing:
            return None

        fields: list[str] = []
        values: list[Any] = []
        for k, v in updates.items():
            if k in ("name", "hashed_password", "role"):
                fields.append(f"{k} = %s")
                values.append(v)
            elif k == "is_active":
                fields.append("is_active = %s")
                values.append(bool(v))
            elif k == "preferences":
                fields.append("preferences = %s")
                values.append(json.dumps(v))

        if not fields:
            return existing

        fields.append("updated_at = %s")
        now_str = datetime.now(UTC).isoformat()
        values.append(now_str)
        values.append(str(user_id))

        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE users SET {', '.join(fields)} WHERE id = %s",
                    values,
                )
            conn.commit()

        return self._sync_get_user_by_id(user_id)

    def _sync_delete_user(self, user_id: str) -> bool:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM investigations WHERE user_id = %s", (str(user_id),))
                cur.execute("DELETE FROM password_resets WHERE user_id = %s", (str(user_id),))
                cur.execute("DELETE FROM users WHERE id = %s", (str(user_id),))
                deleted = cur.rowcount > 0
            conn.commit()
        return bool(deleted)

    async def create_user(self, user_dict: dict[str, Any]) -> dict[str, Any]:
        return await asyncio.to_thread(self._sync_create_user, user_dict)

    async def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_get_user_by_id, user_id)

    async def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_get_user_by_email, email)

    async def update_user(self, user_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_update_user, user_id, updates)

    async def delete_user(self, user_id: str) -> bool:
        return await asyncio.to_thread(self._sync_delete_user, user_id)

    # -------------------------------------------------------------------------
    # Password Reset Implementations
    # -------------------------------------------------------------------------
    def _sync_create_password_reset(self, reset_dict: dict[str, Any]) -> None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO password_resets (token_hash, user_id, expires_at, used)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        reset_dict["token_hash"],
                        str(reset_dict["user_id"]),
                        reset_dict["expires_at"],
                        bool(reset_dict.get("used", False)),
                    ),
                )
            conn.commit()

    def _sync_get_password_reset(self, token_hash: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT token_hash, user_id, expires_at, used FROM password_resets WHERE token_hash = %s",
                    (token_hash,),
                )
                row = cur.fetchone()
                if row:
                    return {
                        "token_hash": row[0],
                        "user_id": row[1],
                        "expires_at": row[2],
                        "used": bool(row[3]),
                    }
                return None

    def _sync_mark_password_reset_used(self, token_hash: str) -> None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE password_resets SET used = TRUE WHERE token_hash = %s",
                    (token_hash,),
                )
            conn.commit()

    async def create_password_reset(self, reset_dict: dict[str, Any]) -> None:
        await asyncio.to_thread(self._sync_create_password_reset, reset_dict)

    async def get_password_reset(self, token_hash: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_get_password_reset, token_hash)

    async def mark_password_reset_used(self, token_hash: str) -> None:
        await asyncio.to_thread(self._sync_mark_password_reset_used, token_hash)

    # -------------------------------------------------------------------------
    # Audit Events Implementations
    # -------------------------------------------------------------------------
    def _sync_create_audit_event(self, event_dict: dict[str, Any]) -> None:
        details_str = (
            json.dumps(event_dict["details"], default=_json_serial)
            if "details" in event_dict and event_dict["details"] is not None
            else None
        )
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_events (id, user_id, action, ip_address, created_at, details)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        event_dict["id"],
                        str(event_dict["user_id"]) if event_dict.get("user_id") else None,
                        event_dict["action"],
                        event_dict.get("ip_address"),
                        event_dict["created_at"],
                        details_str,
                    ),
                )
            conn.commit()

    def _sync_list_audit_events(
        self, user_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                if user_id:
                    cur.execute(
                        "SELECT id, user_id, action, ip_address, created_at, details FROM audit_events WHERE user_id = %s ORDER BY created_at DESC LIMIT %s",
                        (str(user_id), limit),
                    )
                else:
                    cur.execute(
                        "SELECT id, user_id, action, ip_address, created_at, details FROM audit_events ORDER BY created_at DESC LIMIT %s",
                        (limit,),
                    )
                rows = cur.fetchall()
                results: list[dict[str, Any]] = []
                for row in rows:
                    details = json.loads(row[5]) if row[5] else None
                    results.append(
                        {
                            "id": row[0],
                            "user_id": row[1],
                            "action": row[2],
                            "ip_address": row[3],
                            "created_at": row[4],
                            "details": details,
                        }
                    )
                return results

    async def create_audit_event(self, event_dict: dict[str, Any]) -> None:
        await asyncio.to_thread(self._sync_create_audit_event, event_dict)

    async def list_audit_events(
        self, user_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_list_audit_events, user_id, limit)

    # -------------------------------------------------------------------------
    # Unified Profile Management (Milestone 2)
    # -------------------------------------------------------------------------
    def _row_to_profile(self, row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "profile_id": row[0],
            "entity_type": row[1],
            "platform": row[2],
            "platform_account_id": row[3],
            "username": row[4],
            "display_name": row[5],
            "profile_url": row[6],
            "avatar_url": row[7],
            "biography": row[8],
            "location": row[9],
            "website": row[10],
            "statistics": json.loads(row[11]) if row[11] else {},
            "metadata": json.loads(row[12]) if row[12] else {},
            "platform_data": json.loads(row[13]) if row[13] else {},
            "first_observed_at": row[14],
            "last_observed_at": row[15],
            "platform_created_at": row[16],
            "collected_at": row[17],
            "investigation_id": row[18],
        }

    def _sync_save_profile(
        self, profile_dict: dict[str, Any], investigation_id: str | None = None
    ) -> None:
        pid = str(profile_dict["profile_id"])
        inv_id = investigation_id or profile_dict.get("investigation_id")
        collected_at = str(profile_dict.get("collected_at") or datetime.now(UTC).isoformat())
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO profiles (
                        profile_id, entity_type, platform, platform_account_id,
                        username, display_name, profile_url, avatar_url,
                        biography, location, website, statistics, metadata,
                        platform_data, first_observed_at, last_observed_at,
                        platform_created_at, collected_at, investigation_id
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(profile_id) DO UPDATE SET
                        entity_type = excluded.entity_type,
                        platform = coalesce(excluded.platform, profiles.platform),
                        platform_account_id = coalesce(excluded.platform_account_id, profiles.platform_account_id),
                        username = coalesce(excluded.username, profiles.username),
                        display_name = coalesce(excluded.display_name, profiles.display_name),
                        profile_url = coalesce(excluded.profile_url, profiles.profile_url),
                        avatar_url = coalesce(excluded.avatar_url, profiles.avatar_url),
                        biography = coalesce(excluded.biography, profiles.biography),
                        location = coalesce(excluded.location, profiles.location),
                        website = coalesce(excluded.website, profiles.website),
                        statistics = excluded.statistics,
                        metadata = excluded.metadata,
                        platform_data = excluded.platform_data,
                        last_observed_at = coalesce(excluded.last_observed_at, profiles.last_observed_at),
                        collected_at = excluded.collected_at
                    """,
                    (
                        pid,
                        str(profile_dict.get("entity_type", "social_account")),
                        profile_dict.get("platform"),
                        profile_dict.get("platform_account_id"),
                        profile_dict.get("username"),
                        profile_dict.get("display_name"),
                        profile_dict.get("profile_url"),
                        profile_dict.get("avatar_url"),
                        profile_dict.get("biography"),
                        profile_dict.get("location"),
                        profile_dict.get("website"),
                        json.dumps(profile_dict.get("statistics", {}), default=_json_serial),
                        json.dumps(profile_dict.get("metadata", {}), default=_json_serial),
                        json.dumps(profile_dict.get("platform_data", {}), default=_json_serial),
                        profile_dict.get("first_observed_at"),
                        profile_dict.get("last_observed_at"),
                        profile_dict.get("platform_created_at"),
                        collected_at,
                        inv_id,
                    ),
                )
            conn.commit()

    def _sync_get_profile(self, profile_id: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT profile_id, entity_type, platform, platform_account_id,
                           username, display_name, profile_url, avatar_url,
                           biography, location, website, statistics, metadata,
                           platform_data, first_observed_at, last_observed_at,
                           platform_created_at, collected_at, investigation_id
                    FROM profiles WHERE profile_id = %s
                    """,
                    (str(profile_id),),
                )
                row = cur.fetchone()
                return self._row_to_profile(row) if row else None

    def _sync_list_profiles(
        self, investigation_id: str | None, platform: str | None, limit: int
    ) -> list[dict[str, Any]]:
        query = (
            "SELECT profile_id, entity_type, platform, platform_account_id, "
            "username, display_name, profile_url, avatar_url, biography, "
            "location, website, statistics, metadata, platform_data, "
            "first_observed_at, last_observed_at, platform_created_at, "
            "collected_at, investigation_id FROM profiles WHERE 1=1"
        )
        params: list[Any] = []
        if investigation_id is not None:
            query += " AND investigation_id = %s"
            params.append(investigation_id)
        if platform is not None:
            query += " AND LOWER(platform) = LOWER(%s)"
            params.append(platform)
        query += " ORDER BY collected_at DESC LIMIT %s"
        params.append(limit)
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(query, params)
                rows = cur.fetchall()
                return [self._row_to_profile(r) for r in rows]

    def _sync_save_profile_observation(self, obs: dict[str, Any]) -> None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO profile_observations (
                        observation_id, profile_id, field_name, value, source_id,
                        source_platform, source_url, collected_at, source_updated_at,
                        extraction_method, confidence, verification_status, visibility,
                        evidence_id, evidence_hash
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(observation_id) DO UPDATE SET
                        value = excluded.value,
                        confidence = excluded.confidence,
                        verification_status = excluded.verification_status
                    """,
                    (
                        str(obs["observation_id"]),
                        str(obs["profile_id"]),
                        str(obs["field_name"]),
                        str(obs["value"]),
                        str(obs["source_id"]),
                        str(obs["source_platform"]),
                        obs.get("source_url"),
                        str(obs.get("collected_at") or datetime.now(UTC).isoformat()),
                        obs.get("source_updated_at"),
                        str(obs.get("extraction_method", "api_public")),
                        str(obs.get("confidence", "medium")),
                        str(obs.get("verification_status", "observed")),
                        str(obs.get("visibility", "public")),
                        obs.get("evidence_id"),
                        obs.get("evidence_hash"),
                    ),
                )
            conn.commit()

    def _sync_get_profile_observations(
        self, profile_id: str, field_name: str | None
    ) -> list[dict[str, Any]]:
        query = (
            "SELECT observation_id, profile_id, field_name, value, source_id, "
            "source_platform, source_url, collected_at, source_updated_at, "
            "extraction_method, confidence, verification_status, visibility, "
            "evidence_id, evidence_hash FROM profile_observations WHERE profile_id = %s"
        )
        params: list[Any] = [str(profile_id)]
        if field_name is not None:
            query += " AND field_name = %s"
            params.append(field_name)
        query += " ORDER BY collected_at DESC"
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(query, params)
                rows = cur.fetchall()
                return [
                    {
                        "observation_id": r[0],
                        "profile_id": r[1],
                        "field_name": r[2],
                        "value": r[3],
                        "source_id": r[4],
                        "source_platform": r[5],
                        "source_url": r[6],
                        "collected_at": r[7],
                        "source_updated_at": r[8],
                        "extraction_method": r[9],
                        "confidence": r[10],
                        "verification_status": r[11],
                        "visibility": r[12],
                        "evidence_id": r[13],
                        "evidence_hash": r[14],
                    }
                    for r in rows
                ]

    def _sync_save_profile_relationship(self, rel: dict[str, Any]) -> None:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO profile_relationships (
                        relationship_id, source_profile_id, target_profile_id,
                        relation_type, confidence, evidence_ids, created_at,
                        relationship_method, verification_status, basis
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT(relationship_id) DO UPDATE SET
                        confidence = excluded.confidence,
                        verification_status = excluded.verification_status,
                        basis = excluded.basis
                    """,
                    (
                        str(rel["relationship_id"]),
                        str(rel["source_profile_id"]),
                        str(rel["target_profile_id"]),
                        str(rel["relation_type"]),
                        str(rel.get("confidence", "medium")),
                        json.dumps(rel.get("evidence_ids", [])),
                        rel.get("created_at") or datetime.now(UTC).isoformat(),
                        str(rel.get("relationship_method", "automated_correlation")),
                        str(rel.get("verification_status", "observed")),
                        str(rel.get("basis", "")),
                    ),
                )
            conn.commit()

    def _sync_list_profile_relationships(self, profile_id: str) -> list[dict[str, Any]]:
        pid = str(profile_id)
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT relationship_id, source_profile_id, target_profile_id,
                           relation_type, confidence, evidence_ids, created_at,
                           relationship_method, verification_status, basis
                    FROM profile_relationships
                    WHERE source_profile_id = %s OR target_profile_id = %s
                    """,
                    (pid, pid),
                )
                rows = cur.fetchall()
                return [
                    {
                        "relationship_id": r[0],
                        "source_profile_id": r[1],
                        "target_profile_id": r[2],
                        "relation_type": r[3],
                        "confidence": r[4],
                        "evidence_ids": json.loads(r[5]) if r[5] else [],
                        "created_at": r[6],
                        "relationship_method": r[7],
                        "verification_status": r[8],
                        "basis": r[9],
                    }
                    for r in rows
                ]

    def _sync_delete_profile(self, profile_id: str) -> bool:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM profiles WHERE profile_id = %s", (str(profile_id),))
                deleted = cur.rowcount > 0
            conn.commit()
        return bool(deleted)

    async def save_profile(
        self, profile_dict: dict[str, Any], investigation_id: str | None = None
    ) -> None:
        await asyncio.to_thread(self._sync_save_profile, profile_dict, investigation_id)

    async def get_profile(self, profile_id: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._sync_get_profile, profile_id)

    async def list_profiles(
        self,
        investigation_id: str | None = None,
        platform: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_list_profiles, investigation_id, platform, limit)

    async def save_profile_observation(self, observation_dict: dict[str, Any]) -> None:
        await asyncio.to_thread(self._sync_save_profile_observation, observation_dict)

    async def get_profile_observations(
        self, profile_id: str, field_name: str | None = None
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_get_profile_observations, profile_id, field_name)

    async def save_profile_relationship(self, relationship_dict: dict[str, Any]) -> None:
        await asyncio.to_thread(self._sync_save_profile_relationship, relationship_dict)

    async def list_profile_relationships(self, profile_id: str) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_list_profile_relationships, profile_id)

    async def delete_profile(self, profile_id: str) -> bool:
        return await asyncio.to_thread(self._sync_delete_profile, profile_id)

    def _sync_save_breach_search(self, search: Any) -> None:
        from opentrace.modules.breach.models import BreachSearch

        obj = search if isinstance(search, BreachSearch) else BreachSearch.model_validate(search)
        payload = obj.model_dump_json()
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO breach_searches
                    (search_id, user_id, masked_query, query_hmac, search_type, ip_version,
                     authorization_scope, authorization_purpose, status, providers_queried,
                     successful_providers, failed_providers, payload_json, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (search_id) DO UPDATE SET
                        status = EXCLUDED.status,
                        providers_queried = EXCLUDED.providers_queried,
                        successful_providers = EXCLUDED.successful_providers,
                        failed_providers = EXCLUDED.failed_providers,
                        payload_json = EXCLUDED.payload_json
                    """,
                    (
                        obj.search_id,
                        obj.user_id,
                        obj.masked_query,
                        obj.query_hmac,
                        obj.search_type.value,
                        obj.ip_version,
                        obj.authorization_scope,
                        obj.authorization_purpose,
                        obj.status,
                        obj.providers_queried,
                        obj.successful_providers,
                        obj.failed_providers,
                        payload,
                        obj.created_at.isoformat(),
                    ),
                )
                cur.execute("DELETE FROM breach_incidents WHERE search_id = %s", (obj.search_id,))
                cur.execute("DELETE FROM breach_findings WHERE search_id = %s", (obj.search_id,))
                cur.execute(
                    "DELETE FROM breach_provider_runs WHERE search_id = %s", (obj.search_id,)
                )
                for inc in obj.incidents:
                    cur.execute(
                        """
                        INSERT INTO breach_incidents
                        (incident_id, search_id, breach_name, affected_domain, incident_date,
                         verification_status, confidence, reported_record_count, exposed_categories_json)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            inc.incident_id,
                            obj.search_id,
                            inc.breach_name,
                            inc.affected_domain,
                            inc.incident_date,
                            inc.verification_status.value,
                            inc.confidence,
                            inc.reported_record_count,
                            json.dumps(inc.exposed_data_categories),
                        ),
                    )
                for f in obj.findings:
                    cur.execute(
                        """
                        INSERT INTO breach_findings
                        (finding_id, search_id, provider_id, breach_name, affected_domain,
                         incident_date, verification_status, confidence, visibility,
                         ip_observation_kind, is_identity_confirmed)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            f.finding_id,
                            obj.search_id,
                            f.provider_id,
                            f.breach_name,
                            f.affected_domain,
                            f.incident_date,
                            f.verification_status.value,
                            f.confidence,
                            f.visibility,
                            f.ip_observation_kind.value if f.ip_observation_kind else None,
                            bool(f.is_identity_confirmed),
                        ),
                    )
                for run in obj.provider_runs:
                    cur.execute(
                        """
                        INSERT INTO breach_provider_runs
                        (search_id, provider_id, provider_name, status, availability,
                         reason, findings_count, duration_ms)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            obj.search_id,
                            run.provider_id,
                            run.provider_name,
                            run.status,
                            run.availability.value,
                            run.reason,
                            run.findings_count,
                            run.duration_ms,
                        ),
                    )
            conn.commit()

    def _sync_get_breach_search(self, search_id: str) -> Any | None:
        from opentrace.modules.breach.models import BreachSearch

        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT payload_json FROM breach_searches WHERE search_id = %s",
                    (str(search_id),),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return BreachSearch.model_validate_json(row[0])

    def _sync_list_breach_searches(self, user_id: str | None = None, limit: int = 50) -> list[Any]:
        from opentrace.modules.breach.models import BreachSearch

        with self._get_conn() as conn:
            with conn.cursor() as cur:
                if user_id is not None:
                    cur.execute(
                        "SELECT payload_json FROM breach_searches WHERE user_id = %s ORDER BY created_at DESC LIMIT %s",
                        (user_id, limit),
                    )
                else:
                    cur.execute(
                        "SELECT payload_json FROM breach_searches ORDER BY created_at DESC LIMIT %s",
                        (limit,),
                    )
                return [BreachSearch.model_validate_json(r[0]) for r in cur.fetchall()]

    def _sync_delete_breach_search(self, search_id: str) -> bool:
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM breach_searches WHERE search_id = %s",
                    (str(search_id),),
                )
                deleted = bool(cur.rowcount > 0)
            conn.commit()
            return deleted

    async def save_breach_search(self, search: Any) -> None:
        await asyncio.to_thread(self._sync_save_breach_search, search)

    async def get_breach_search(self, search_id: str) -> Any | None:
        return await asyncio.to_thread(self._sync_get_breach_search, search_id)

    async def list_breach_searches(self, user_id: str | None = None, limit: int = 50) -> list[Any]:
        return await asyncio.to_thread(self._sync_list_breach_searches, user_id, limit)

    async def delete_breach_search(self, search_id: str) -> bool:
        return await asyncio.to_thread(self._sync_delete_breach_search, search_id)
