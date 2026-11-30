"""SQLite storage backend for persistent investigation records and user accounts."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from opentrace.storage.interface import StorageBackend
from opentrace.storage.migrations.runner import run_migrations


def _json_serial(obj: Any) -> Any:
    """JSON serializer for objects not serializable by default json code."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Type {type(obj)} not serializable")


class SQLiteStorage(StorageBackend):
    """Persistent SQLite-backed investigation and user storage with migrations."""

    def __init__(self, db_path: str = "opentrace.db") -> None:
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _get_conn(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        run_migrations(self.db_path)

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

        # Ensure user_id is in payload
        if uid and "user_id" not in investigation:
            investigation["user_id"] = uid

        payload = json.dumps(investigation, default=_json_serial)
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO investigations (id, user_id, created_at, status, target_type, query, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)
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
            if user_id is not None:
                cursor = conn.execute(
                    "SELECT payload FROM investigations WHERE id = ? AND user_id = ?",
                    (str(investigation_id), str(user_id)),
                )
            else:
                cursor = conn.execute(
                    "SELECT payload FROM investigations WHERE id = ? AND user_id IS NULL",
                    (str(investigation_id),),
                )
            row = cursor.fetchone()
            if row:
                return json.loads(row[0])  # type: ignore[no-any-return]
            return None

    def _sync_list(self, limit: int, user_id: str | None = None) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            if user_id is not None:
                cursor = conn.execute(
                    "SELECT payload FROM investigations WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                    (str(user_id), limit),
                )
            else:
                cursor = conn.execute(
                    "SELECT payload FROM investigations WHERE user_id IS NULL ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                )
            rows = cursor.fetchall()
            return [json.loads(r[0]) for r in rows]

    def _sync_delete(self, investigation_id: str, user_id: str | None = None) -> bool:
        with self._get_conn() as conn:
            if user_id is not None:
                cursor = conn.execute(
                    "DELETE FROM investigations WHERE id = ? AND user_id = ?",
                    (str(investigation_id), str(user_id)),
                )
            else:
                cursor = conn.execute(
                    "DELETE FROM investigations WHERE id = ? AND user_id IS NULL",
                    (str(investigation_id),),
                )
            conn.commit()
            return cursor.rowcount > 0

    def _sync_clear(self) -> None:
        with self._get_conn() as conn:
            conn.execute("DELETE FROM investigations")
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
            "preferences": json.loads(row[6]) if isinstance(row[6], str) else row[6],
            "created_at": row[7],
            "updated_at": row[8],
        }

    def _sync_create_user(self, user_dict: dict[str, Any]) -> dict[str, Any]:
        pref_str = json.dumps(user_dict.get("preferences", {}))
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO users (id, email, hashed_password, name, role, is_active, preferences, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_dict["id"],
                    user_dict["email"].strip().lower(),
                    user_dict["hashed_password"],
                    user_dict["name"].strip(),
                    user_dict.get("role", "user"),
                    1 if user_dict.get("is_active", True) else 0,
                    pref_str,
                    user_dict["created_at"],
                    user_dict["updated_at"],
                ),
            )
            conn.commit()
        return dict(user_dict)

    def _sync_get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            cursor = conn.execute(
                "SELECT id, email, hashed_password, name, role, is_active, preferences, created_at, updated_at FROM users WHERE id = ?",
                (str(user_id),),
            )
            row = cursor.fetchone()
            return self._row_to_user(row) if row else None

    def _sync_get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            cursor = conn.execute(
                "SELECT id, email, hashed_password, name, role, is_active, preferences, created_at, updated_at FROM users WHERE email = ?",
                (email.strip().lower(),),
            )
            row = cursor.fetchone()
            return self._row_to_user(row) if row else None

    def _sync_update_user(self, user_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        existing = self._sync_get_user_by_id(user_id)
        if not existing:
            return None

        fields: list[str] = []
        values: list[Any] = []
        for k, v in updates.items():
            if k in ("name", "hashed_password", "role"):
                fields.append(f"{k} = ?")
                values.append(v)
            elif k == "is_active":
                fields.append("is_active = ?")
                values.append(1 if v else 0)
            elif k == "preferences":
                fields.append("preferences = ?")
                values.append(json.dumps(v))

        if not fields:
            return existing

        fields.append("updated_at = ?")
        now_str = datetime.now(UTC).isoformat()
        values.append(now_str)
        values.append(str(user_id))

        with self._get_conn() as conn:
            conn.execute(
                f"UPDATE users SET {', '.join(fields)} WHERE id = ?",
                values,
            )
            conn.commit()

        return self._sync_get_user_by_id(user_id)

    def _sync_delete_user(self, user_id: str) -> bool:
        with self._get_conn() as conn:
            # Delete investigations owned by this user
            conn.execute("DELETE FROM investigations WHERE user_id = ?", (str(user_id),))
            conn.execute("DELETE FROM password_resets WHERE user_id = ?", (str(user_id),))
            cursor = conn.execute("DELETE FROM users WHERE id = ?", (str(user_id),))
            conn.commit()
            return cursor.rowcount > 0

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
            conn.execute(
                """
                INSERT INTO password_resets (token_hash, user_id, expires_at, used)
                VALUES (?, ?, ?, ?)
                """,
                (
                    reset_dict["token_hash"],
                    reset_dict["user_id"],
                    reset_dict["expires_at"],
                    1 if reset_dict.get("used", False) else 0,
                ),
            )
            conn.commit()

    def _sync_get_password_reset(self, token_hash: str) -> dict[str, Any] | None:
        with self._get_conn() as conn:
            cursor = conn.execute(
                "SELECT token_hash, user_id, expires_at, used FROM password_resets WHERE token_hash = ?",
                (token_hash,),
            )
            row = cursor.fetchone()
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
            conn.execute(
                "UPDATE password_resets SET used = 1 WHERE token_hash = ?",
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
    # Audit Event Implementations
    # -------------------------------------------------------------------------
    def _sync_create_audit(self, event_dict: dict[str, Any]) -> None:
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (id, user_id, action, ip_address, created_at, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event_dict["id"],
                    event_dict.get("user_id"),
                    event_dict["action"],
                    event_dict.get("ip_address"),
                    event_dict["created_at"],
                    json.dumps(event_dict.get("details", {}))
                    if isinstance(event_dict.get("details"), dict)
                    else event_dict.get("details"),
                ),
            )
            conn.commit()

    def _sync_list_audits(self, user_id: str | None, limit: int) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            if user_id:
                cursor = conn.execute(
                    "SELECT id, user_id, action, ip_address, created_at, details FROM audit_events WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                    (user_id, limit),
                )
            else:
                cursor = conn.execute(
                    "SELECT id, user_id, action, ip_address, created_at, details FROM audit_events ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                )
            rows = cursor.fetchall()
            results = []
            for r in rows:
                details = r[5]
                if (
                    details
                    and isinstance(details, str)
                    and (details.startswith("{") or details.startswith("["))
                ):
                    try:
                        details = json.loads(details)
                    except Exception:
                        pass
                results.append(
                    {
                        "id": r[0],
                        "user_id": r[1],
                        "action": r[2],
                        "ip_address": r[3],
                        "created_at": r[4],
                        "details": details,
                    }
                )
            return results

    async def create_audit_event(self, event_dict: dict[str, Any]) -> None:
        await asyncio.to_thread(self._sync_create_audit, event_dict)

    async def list_audit_events(
        self, user_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_list_audits, user_id, limit)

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
            conn.execute(
                """
                INSERT INTO profiles (
                    profile_id, entity_type, platform, platform_account_id,
                    username, display_name, profile_url, avatar_url,
                    biography, location, website, statistics, metadata,
                    platform_data, first_observed_at, last_observed_at,
                    platform_created_at, collected_at, investigation_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            cursor = conn.execute(
                """
                SELECT profile_id, entity_type, platform, platform_account_id,
                       username, display_name, profile_url, avatar_url,
                       biography, location, website, statistics, metadata,
                       platform_data, first_observed_at, last_observed_at,
                       platform_created_at, collected_at, investigation_id
                FROM profiles WHERE profile_id = ?
                """,
                (str(profile_id),),
            )
            row = cursor.fetchone()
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
            query += " AND investigation_id = ?"
            params.append(investigation_id)
        if platform is not None:
            query += " AND LOWER(platform) = LOWER(?)"
            params.append(platform)
        query += " ORDER BY collected_at DESC LIMIT ?"
        params.append(limit)
        with self._get_conn() as conn:
            rows = conn.execute(query, params).fetchall()
            return [self._row_to_profile(r) for r in rows]

    def _sync_save_profile_observation(self, obs: dict[str, Any]) -> None:
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO profile_observations (
                    observation_id, profile_id, field_name, value, source_id,
                    source_platform, source_url, collected_at, source_updated_at,
                    extraction_method, confidence, verification_status, visibility,
                    evidence_id, evidence_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            "evidence_id, evidence_hash FROM profile_observations WHERE profile_id = ?"
        )
        params: list[Any] = [str(profile_id)]
        if field_name is not None:
            query += " AND field_name = ?"
            params.append(field_name)
        query += " ORDER BY collected_at DESC"
        with self._get_conn() as conn:
            rows = conn.execute(query, params).fetchall()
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
            conn.execute(
                """
                INSERT INTO profile_relationships (
                    relationship_id, source_profile_id, target_profile_id,
                    relation_type, confidence, evidence_ids, created_at,
                    relationship_method, verification_status, basis
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            rows = conn.execute(
                """
                SELECT relationship_id, source_profile_id, target_profile_id,
                       relation_type, confidence, evidence_ids, created_at,
                       relationship_method, verification_status, basis
                FROM profile_relationships
                WHERE source_profile_id = ? OR target_profile_id = ?
                """,
                (pid, pid),
            ).fetchall()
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
            cursor = conn.execute("DELETE FROM profiles WHERE profile_id = ?", (str(profile_id),))
            conn.commit()
            return cursor.rowcount > 0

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
            conn.execute(
                """
                INSERT OR REPLACE INTO breach_searches
                (search_id, user_id, masked_query, query_hmac, search_type, ip_version,
                 authorization_scope, authorization_purpose, status, providers_queried,
                 successful_providers, failed_providers, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            conn.execute("DELETE FROM breach_incidents WHERE search_id = ?", (obj.search_id,))
            conn.execute("DELETE FROM breach_findings WHERE search_id = ?", (obj.search_id,))
            conn.execute("DELETE FROM breach_provider_runs WHERE search_id = ?", (obj.search_id,))
            for inc in obj.incidents:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO breach_incidents
                    (incident_id, search_id, breach_name, affected_domain, incident_date,
                     verification_status, confidence, reported_record_count, exposed_categories_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                conn.execute(
                    """
                    INSERT OR REPLACE INTO breach_findings
                    (finding_id, search_id, provider_id, breach_name, affected_domain,
                     incident_date, verification_status, confidence, visibility,
                     ip_observation_kind, is_identity_confirmed)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        1 if f.is_identity_confirmed else 0,
                    ),
                )
            for run in obj.provider_runs:
                conn.execute(
                    """
                    INSERT INTO breach_provider_runs
                    (search_id, provider_id, provider_name, status, availability,
                     reason, findings_count, duration_ms)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
            row = conn.execute(
                "SELECT payload_json FROM breach_searches WHERE search_id = ?",
                (str(search_id),),
            ).fetchone()
            if not row:
                return None
            return BreachSearch.model_validate_json(row[0])

    def _sync_list_breach_searches(self, user_id: str | None = None, limit: int = 50) -> list[Any]:
        from opentrace.modules.breach.models import BreachSearch

        with self._get_conn() as conn:
            if user_id is not None:
                rows = conn.execute(
                    "SELECT payload_json FROM breach_searches WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                    (user_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload_json FROM breach_searches ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [BreachSearch.model_validate_json(r[0]) for r in rows]

    def _sync_delete_breach_search(self, search_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                "DELETE FROM breach_searches WHERE search_id = ?",
                (str(search_id),),
            )
            conn.commit()
            return bool(cur.rowcount > 0)

    async def save_breach_search(self, search: Any) -> None:
        await asyncio.to_thread(self._sync_save_breach_search, search)

    async def get_breach_search(self, search_id: str) -> Any | None:
        return await asyncio.to_thread(self._sync_get_breach_search, search_id)

    async def list_breach_searches(self, user_id: str | None = None, limit: int = 50) -> list[Any]:
        return await asyncio.to_thread(self._sync_list_breach_searches, user_id, limit)

    async def delete_breach_search(self, search_id: str) -> bool:
        return await asyncio.to_thread(self._sync_delete_breach_search, search_id)
