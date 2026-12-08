"""Investigation orchestrator coordinating input normalization, execution, and correlation."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from opentrace.api.schemas.common import (
    Confidence,
    InvestigationStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.api.schemas.investigation import (
    EdgeSchema,
    EntitySchema,
    InvestigationRequest,
    InvestigationResponse,
    SourceExecutionRecord,
    SourceMetrics,
    SummarySchema,
)
from opentrace.config import Settings, get_settings
from opentrace.core.adapter_contract import AdapterOutputContract
from opentrace.core.correlation import build_edges, build_profile_relationships, extract_entities
from opentrace.core.deduplication import deduplicate_findings
from opentrace.core.errors import ValidationError
from opentrace.core.events import Event, EventBus, EventType
from opentrace.core.normalization import (
    normalize_email,
    normalize_ip,
    normalize_name,
    normalize_phone,
    normalize_username,
    normalize_web,
)
from opentrace.core.scheduler import BoundedScheduler
from opentrace.modules.base import OSINTModule
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.storage.interface import StorageBackend
from opentrace.storage.memory import MemoryStorage
from opentrace.storage.sqlite import SQLiteStorage

logger = logging.getLogger("opentrace.core.orchestrator")


class InvestigationOrchestrator:
    """Coordinates the lifecycle of an OSINT investigation."""

    def __init__(
        self,
        storage: StorageBackend | None = None,
        registry: ModuleRegistry | None = None,
        event_bus: EventBus | None = None,
        scheduler: BoundedScheduler | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.event_bus = event_bus or EventBus()
        self.registry = registry or get_default_registry()
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}
        self._live_progress: dict[str, dict[str, Any]] = {}

        if storage is not None:
            self.storage = storage
        elif self.settings.storage_mode == "sqlite":
            self.storage = SQLiteStorage(self.settings.sqlite_path)
        else:
            self.storage = MemoryStorage()

        self.scheduler = scheduler or BoundedScheduler(
            global_concurrency=self.settings.max_concurrency,
            per_host_concurrency=self.settings.per_host_concurrency,
            event_bus=self.event_bus,
        )

    def _normalize_targets(
        self, req: InvestigationRequest
    ) -> tuple[dict[TargetType, str], list[str]]:
        """Validate and normalize user-supplied targets. Returns (normalized_map, warnings)."""
        normalized: dict[TargetType, str] = {}
        warnings: list[str] = []

        if req.username:
            try:
                normalized[TargetType.username] = normalize_username(req.username)
            except ValidationError as e:
                warnings.append(f"Invalid username '{req.username}': {e}")

        if req.email:
            try:
                normalized[TargetType.email] = normalize_email(req.email)
            except ValidationError as e:
                warnings.append(f"Invalid email '{req.email}': {e}")

        if req.phone:
            try:
                normalized[TargetType.phone] = normalize_phone(req.phone)
            except ValidationError as e:
                warnings.append(f"Invalid phone '{req.phone}': {e}")

        if req.name:
            try:
                normalized[TargetType.name] = normalize_name(req.name)
            except ValidationError as e:
                warnings.append(f"Invalid name '{req.name}': {e}")

        if req.web:
            try:
                normalized[TargetType.web] = normalize_web(req.web)
            except ValidationError as e:
                warnings.append(f"Invalid web query '{req.web}': {e}")

        if getattr(req, "ip", None):
            try:
                normalized[TargetType.ip] = normalize_ip(req.ip)  # type: ignore[arg-type]
            except ValidationError as e:
                warnings.append(f"Invalid IP address '{req.ip}': {e}")

        return normalized, warnings

    def _select_modules(
        self,
        requested_modules: list[str] | None,
        active_target_types: list[TargetType],
        profile: str | None = None,
    ) -> tuple[list[tuple[OSINTModule, TargetType]], list[str]]:
        """Select modules compatible with active targets and profile. Returns (module_list, warnings)."""
        selected: list[tuple[OSINTModule, TargetType]] = []
        warnings: list[str] = []

        all_modules = self.registry.list_all()
        id_to_mod = {m.metadata.id: m for m in all_modules}

        # Prioritize high-signal native API / deep-profile modules ahead of bulk datasets
        # so fast, rich profile extractors always execute first in BOTH Quick and Standard modes.
        _priority_prefixes = (
            "username.github",
            "username.gitlab",
            "username.gitleak",
            "username.devto",
            "username.pypi",
            "username.npm",
            "username.dockerhub",
            "username.huggingface",
            "username.kaggle",
            "username.keybase",
            "username.reddit",
            "username.mastodon",
            "username.hackernews",
            "username.telegram",
            "username.gravatar",
            "username.bitbucket",
            "username.codeberg",
            "username.hashnode",
            "username.replit",
            "username.medium",
            "username.substack",
            "username.steam",
            "username.twitch",
            "username.chess_com",
            "username.lichess",
            "username.codewars_api",
            "username.scratch_api",
            "username.minecraft_mojang",
            "username.wikimedia_user",
            "username.modrinth_api",
            "username.anilist_api",
            "username.speedrun_api",
            "username.monkeytype_api",
            "username.crates_io",
            "username.nuget_org",
            "username.wordpress_org",
            "username.gitee_api",
            "username.x_twitter_indexed",
            "username.instagram_indexed",
            "username.linkedin_indexed",
            "username.discord_indexed",
            "username.tiktok_indexed",
            "people.github_fullname",
            "people.stackexchange_users",
            "people.arabic_wikipedia",
            "people.wikidata_social_resolver",
            "people.hackernews_mentions",
            "people.tvmaze_directory",
            "people.musicbrainz_artist",
            "people.internet_archive_creator",
            "people.bluesky_actors",
            "people.itunes_media",
            "people.wikimedia_commons_media",
            "people.npm_maintainers",
            "email.avatar_waterfall",
            "email.universal_provider_profile",
            "email.activity_timeline",
            "email.github_user_profile",
            "email.breach_directory_check",
            "email.openpgp_vks",
            "email.hudsonrock_cavalier",
            "email.internet_archive_mentions",
            "phone.menap_arab_carriers",
            "phone.global_carrier_mcc_mnc",
            "phone.mena_city_area_intel",
            "phone.wikidata_org_lookup",
            "phone.internet_archive_mentions",
            "phone.ddg_public_web_index",
            "phone.ddg_social_mentions",
            "phone.disposable_sms_live_check",
            "phone.enum_e164_dns",
            "phone.business_directory_osm",
            "phone.breach_exposure_meta",
            "phone.spam_reputation_db",
        )

        def _mod_priority_id(mid: str) -> tuple[int, str]:
            if mid in _priority_prefixes:
                return (0, mid)
            if not mid.startswith(
                ("username.wmn_", "username.maigret_", "username.sherlock_", "username.gosearch_")
            ):
                return (1, mid)
            return (2, mid)

        if requested_modules is not None:
            for mod_id in requested_modules:
                mod = id_to_mod.get(mod_id)
                if not mod:
                    warnings.append(f"Requested module '{mod_id}' was not found in registry.")
                    continue
                if not mod.metadata.enabled:
                    warnings.append(f"Module '{mod_id}' is currently disabled.")
                    continue

                # Match against supported active targets
                matched = False
                for target_type in active_target_types:
                    if mod.supports(target_type):
                        selected.append((mod, target_type))
                        matched = True
                if not matched:
                    warnings.append(
                        f"Module '{mod_id}' does not support any of the provided active targets."
                    )
        else:
            # Automatic selection based on active target types and investigation profile
            for target_type in active_target_types:
                # In quick profile, prioritize unique canonical sources sorted by native-API priority BEFORE capping!
                if profile == "quick" and target_type == TargetType.username:
                    mods_for_type = sorted(
                        self.registry.list_canonical_for_target(target_type),
                        key=lambda m: _mod_priority_id(m.metadata.id),
                    )
                else:
                    mods_for_type = self.registry.list_for_target(target_type)

                quick_user_count = 0
                for mod in mods_for_type:
                    # Quick profile: run top 100 fast/canonical native-first username platforms (skipping 400+ bulk engines)
                    # and all free/configured modules (<=12s) for email/phone/web/name/ip!
                    if profile == "quick":
                        if not mod.is_configured():
                            continue
                        if target_type == TargetType.username:
                            if mod.metadata.id in (
                                "username.sherlock_engine",
                                "username.maigret_engine",
                            ):
                                continue
                            if mod.metadata.timeout > 12.0:
                                continue
                            if quick_user_count >= 100:
                                continue
                            quick_user_count += 1
                        elif mod.metadata.timeout > 12.0:
                            continue
                    if profile == "standard" and not mod.is_configured():
                        warnings.append(
                            f"Source '{mod.metadata.id}' skipped in standard profile: requires API key."
                        )
                        continue
                    selected.append((mod, target_type))

        selected.sort(key=lambda pair: _mod_priority_id(pair[0].metadata.id))
        return selected, warnings

    def _apply_engine_toggles(
        self,
        req: InvestigationRequest,
        module_pairs: list[tuple[OSINTModule, TargetType]],
    ) -> list[tuple[OSINTModule, TargetType]]:
        """Filter bulk engines according to per-request toggle flags when automatic selection is used."""
        if req.modules is not None:
            return module_pairs
        excluded: set[str] = set()
        if not getattr(req, "sherlock_enabled", True):
            excluded.add("username.sherlock_engine")
        if not getattr(req, "maigret_enabled", True):
            excluded.add("username.maigret_engine")
        if not getattr(req, "email_registration_enabled", True):
            excluded.add("email.registration_engine")
        if not excluded:
            return module_pairs
        return [(m, t) for m, t in module_pairs if m.metadata.id not in excluded]

    def _build_source_executions(
        self,
        module_pairs: list[tuple[OSINTModule, TargetType]],
        normalized_targets: dict[TargetType, str],
        module_statuses: dict[str, str],
        all_findings: list[dict[str, Any]],
        bulk_reports: dict[str, dict[str, Any]] | None = None,
    ) -> list[SourceExecutionRecord]:
        """Build authoritative per-source execution records for every eligible module."""
        by_mod: dict[str, list[dict[str, Any]]] = {}
        for f in all_findings:
            mid = str(f.get("module_id") or f.get("source_id") or "")
            if mid:
                by_mod.setdefault(mid, []).append(f)

        records: list[SourceExecutionRecord] = []
        seen_ids: set[str] = set()

        for mod, target_type in module_pairs:
            mid = mod.metadata.id
            if mid in seen_ids:
                continue
            seen_ids.add(mid)
            target_val = normalized_targets.get(target_type, "")
            mod_findings = by_mod.get(mid, [])
            status_str = module_statuses.get(mid)

            started_at = None
            completed_at = None
            duration_ms = None
            http_status = None
            error_cat = None
            error_msg = None
            ev_refs: list[str] = []

            for f in mod_findings:
                meta = f.get("_execution_meta")
                if isinstance(meta, dict):
                    started_at = started_at or meta.get("started_at")
                    completed_at = completed_at or meta.get("completed_at")
                    if duration_ms is None:
                        duration_ms = meta.get("duration_ms")
                raw_data = f.get("data")
                if (
                    isinstance(raw_data, dict)
                    and http_status is None
                    and isinstance(raw_data.get("status_code"), int)
                ):
                    http_status = raw_data["status_code"]
                if f.get("evidence_hash"):
                    ev_refs.append(str(f["evidence_hash"]))
                if f.get("status") in ("error", "unknown") and not error_msg:
                    error_msg = str(f.get("title") or f.get("evidence") or "")[:200]

            bulk_report = bulk_reports.get(mid) if bulk_reports else None
            if isinstance(bulk_report, dict):
                sr_found = int(bulk_report.get("found") or bulk_report.get("registered") or 0)
                sr_not_found = int(
                    bulk_report.get("not_found") or bulk_report.get("unregistered") or 0
                )
                sr_attempted = int(bulk_report.get("attempted") or 0)
                if status_str is None:
                    lifecycle = "skipped"
                    error_cat = "runtime_budget_exhausted"
                elif sr_found > 0:
                    lifecycle = "succeeded_with_data"
                elif sr_not_found > 0 or sr_attempted > 0:
                    lifecycle = "succeeded_no_match"
                elif status_str == "timeout":
                    lifecycle = "timeout"
                    error_cat = "timeout"
                elif status_str in ("error", "failed"):
                    lifecycle = "error"
                    error_cat = "execution_error"
                else:
                    lifecycle = "skipped"
                report_key = (
                    "sherlock_execution"
                    if mid == "username.sherlock_engine"
                    else "email_registration_execution"
                    if mid == "email.registration_engine"
                    else "maigret_execution"
                )
                records.append(
                    SourceExecutionRecord(
                        source_id=mid,
                        source_name=mod.metadata.source_name,
                        target=target_val,
                        execution_id=str(uuid.uuid4())[:12],
                        lifecycle_status=lifecycle,
                        started_at=started_at,
                        completed_at=completed_at,
                        duration_ms=bulk_report.get("duration_ms") or duration_ms,
                        http_status=None,
                        retry_count=0,
                        result_count=sr_found,
                        error_category=error_cat,
                        error_message=error_msg,
                        response_metadata={
                            "raw_status": status_str or "skipped",
                            report_key: bulk_report,
                        },
                        evidence_references=ev_refs,
                    )
                )
                continue

            if status_str is None:
                lifecycle = "skipped"
                error_cat = "runtime_budget_exhausted"
            elif status_str == "timeout":
                lifecycle = "timeout"
                error_cat = "timeout"
            elif status_str in ("error", "failed"):
                lifecycle = "error"
                error_cat = "execution_error"
            elif any(f.get("source_status") == "rate_limited" for f in mod_findings):
                lifecycle = "rate_limited"
                error_cat = "rate_limit"
            elif any(f.get("source_status") == "blocked" for f in mod_findings):
                lifecycle = "blocked"
                error_cat = "access_blocked"
            elif any(f.get("source_status") == "unavailable" for f in mod_findings):
                lifecycle = "unavailable"
                error_cat = "unavailable"
            elif any(f.get("status") in ("found", "info") for f in mod_findings):
                lifecycle = "succeeded_with_data"
            elif any(f.get("status") == "error" for f in mod_findings):
                lifecycle = "error"
                error_cat = "upstream_error"
            elif any(f.get("status") == "unknown" for f in mod_findings):
                lifecycle = "partial"
            else:
                lifecycle = "succeeded_no_match"

            useful_count = sum(1 for f in mod_findings if f.get("status") in ("found", "info"))

            records.append(
                SourceExecutionRecord(
                    source_id=mid,
                    source_name=mod.metadata.source_name,
                    target=target_val,
                    execution_id=str(uuid.uuid4())[:12],
                    lifecycle_status=lifecycle,
                    started_at=started_at,
                    completed_at=completed_at,
                    duration_ms=duration_ms,
                    http_status=http_status,
                    retry_count=0,
                    result_count=useful_count,
                    error_category=error_cat,
                    error_message=error_msg,
                    response_metadata={"raw_status": status_str or "skipped"},
                    evidence_references=ev_refs,
                )
            )

        return records

    def _calculate_metrics(
        self,
        module_pairs: list[tuple[OSINTModule, TargetType]],
        module_statuses: dict[str, str],
        all_findings: list[dict[str, Any]],
        bulk_reports: dict[str, dict[str, Any]] | None = None,
    ) -> SourceMetrics:
        """Compute honest coverage metrics without misclassifying errors/timeouts as no_match."""
        metrics = SourceMetrics(
            registered=len(self.registry.list_all()),
            eligible=len(module_pairs),
            attempted=len(module_statuses),
        )
        for mod_id, status_str in module_statuses.items():
            mod_findings = [
                f
                for f in all_findings
                if f.get("module_id") == mod_id or f.get("source_id") == mod_id
            ]

            # 1. Check explicit multi-site single-engine summary first to avoid distorting
            # metrics when inconclusive candidates coexist with confirmed matches.
            bulk_report = bulk_reports.get(mod_id) if bulk_reports else None
            if isinstance(bulk_report, dict):
                sr_found = int(bulk_report.get("found") or bulk_report.get("registered") or 0)
                sr_not_found = int(
                    bulk_report.get("not_found") or bulk_report.get("unregistered") or 0
                )
                sr_attempted = int(bulk_report.get("attempted") or 0)
                if sr_found > 0:
                    st_val = "succeeded"
                elif sr_not_found > 0:
                    st_val = "no_match"
                elif sr_attempted == 0:
                    st_val = "skipped"
                elif int(bulk_report.get("rate_limited") or 0) > 0:
                    st_val = "rate_limited"
                elif int(bulk_report.get("blocked") or 0) > 0:
                    st_val = "blocked"
                else:
                    st_val = "no_match" if status_str == "completed" else "error"
                explicit_status = st_val
            else:
                # 1b. Check for explicit source_status in findings
                explicit_status = None
                for f in mod_findings:
                    if f.get("source_status"):
                        explicit_status = f.get("source_status")
                        break

            if explicit_status:
                st_val = (
                    explicit_status.value
                    if hasattr(explicit_status, "value")
                    else str(explicit_status).lower()
                )
            else:
                # 2. Derive status conservatively
                if status_str == "timeout":
                    st_val = "unavailable"
                elif status_str in ("error", "failed"):
                    st_val = "error"
                elif status_str == "skipped":
                    st_val = "skipped"
                elif any(f.get("status") in ["found", "info"] for f in mod_findings):
                    st_val = "succeeded"
                elif any(f.get("status") == "error" for f in mod_findings):
                    st_val = "error"
                elif any(f.get("status") == "unknown" for f in mod_findings):
                    st_val = "unavailable"
                elif any(f.get("status") == "skipped" for f in mod_findings):
                    st_val = "skipped"
                elif any(f.get("status") == "no_match" for f in mod_findings):
                    st_val = "no_match"
                elif status_str == "completed":
                    st_val = "no_match"
                else:
                    st_val = "error"

            if st_val in ("succeeded", SourceStatus.succeeded.value):
                metrics.succeeded += 1
            elif st_val in ("no_match", SourceStatus.no_match.value):
                metrics.no_match += 1
            elif st_val in ("rate_limited", SourceStatus.rate_limited.value):
                metrics.rate_limited += 1
            elif st_val in ("blocked", SourceStatus.blocked.value):
                metrics.blocked += 1
            elif st_val in ("unavailable", SourceStatus.unavailable.value):
                metrics.unavailable += 1
            elif st_val in ("skipped", SourceStatus.skipped.value):
                metrics.skipped += 1
            else:
                metrics.error += 1

        # Accurately count eligible modules that were never attempted (e.g. timeout / skipped)
        unattempted = max(0, metrics.eligible - metrics.attempted)
        metrics.skipped += unattempted

        return metrics

    def dry_run(self, request: InvestigationRequest | dict[str, Any]) -> dict[str, Any]:
        """Compute eligible modules and estimated runtime without executing network probes."""
        req = InvestigationRequest(**request) if isinstance(request, dict) else request
        normalized_targets, target_warnings = self._normalize_targets(req)
        warnings: list[str] = list(target_warnings)
        if not normalized_targets:
            return {
                "eligible_sources": 0,
                "module_ids": [],
                "estimated_seconds": 0.0,
                "warnings": warnings or ["No valid targets provided."],
            }
        module_pairs, sel_warnings = self._select_modules(
            req.modules, list(normalized_targets.keys()), profile=req.profile
        )
        module_pairs = self._apply_engine_toggles(req, module_pairs)
        warnings.extend(sel_warnings)
        concurrency = req.concurrency or self.settings.max_concurrency or 5
        max_timeout = max((m.metadata.timeout or 10.0 for m, _ in module_pairs), default=0.0)
        est = round(
            min(
                req.max_runtime_seconds or self.settings.max_runtime,
                max(2.0, (len(module_pairs) / max(1, concurrency)) * 1.4 + (max_timeout * 0.25)),
            ),
            1,
        )
        return {
            "eligible_sources": len(module_pairs),
            "module_ids": [m.metadata.id for m, _ in module_pairs],
            "estimated_seconds": est if module_pairs else 0.0,
            "warnings": warnings,
        }

    async def start_investigation_async(
        self,
        request: InvestigationRequest | dict[str, Any],
        user_id: str | None = None,
    ) -> InvestigationResponse:
        """Initialize an investigation and launch execution asynchronously for SSE streaming."""
        req = InvestigationRequest(**request) if isinstance(request, dict) else request
        inv_id = str(uuid.uuid4())
        created_at = datetime.now(UTC)
        start_time = time.perf_counter()

        normalized_targets, target_warnings = self._normalize_targets(req)
        warnings: list[str] = list(target_warnings)

        if not normalized_targets:
            failed_resp = InvestigationResponse(
                id=inv_id,
                user_id=user_id,
                status=InvestigationStatus.failed,
                created_at=created_at,
                completed_at=datetime.now(UTC),
                request=req.model_dump(exclude_none=True),
                findings=[],
                entities=[],
                edges=[],
                summary=SummarySchema(total=0, by_status={}, duration_seconds=0.0),
                warnings=warnings or ["No valid targets provided."],
            )
            await self.storage.save_investigation(failed_resp.model_dump(), user_id=user_id)
            return failed_resp

        module_pairs, selection_warnings = self._select_modules(
            req.modules, list(normalized_targets.keys()), profile=req.profile
        )
        module_pairs = self._apply_engine_toggles(req, module_pairs)
        warnings.extend(selection_warnings)

        initial_summary = SummarySchema(
            total=0,
            by_status={},
            metrics=SourceMetrics(
                registered=len(self.registry.list_all()),
                eligible=len(module_pairs),
                attempted=0,
            ),
        )
        initial_resp = InvestigationResponse(
            id=inv_id,
            user_id=user_id,
            status=InvestigationStatus.running,
            created_at=created_at,
            request=req.model_dump(exclude_none=True),
            findings=[],
            entities=[],
            edges=[],
            summary=initial_summary,
            warnings=warnings,
        )
        await self.storage.save_investigation(initial_resp.model_dump(), user_id=user_id)

        async def _runner() -> None:
            # Yield one tick so SSE subscriber can attach to event_bus
            await asyncio.sleep(0.05)
            await self._execute_investigation_body(
                inv_id=inv_id,
                req=req,
                created_at=created_at,
                start_time=start_time,
                normalized_targets=normalized_targets,
                module_pairs=module_pairs,
                warnings=warnings,
                user_id=user_id,
            )

        task = asyncio.create_task(_runner())
        self._active_tasks[inv_id] = task
        return initial_resp

    async def run_investigation(
        self,
        request: InvestigationRequest | dict[str, Any],
        user_id: str | None = None,
    ) -> InvestigationResponse:
        """Run a complete investigation end-to-end."""
        if isinstance(request, dict):
            req = InvestigationRequest(**request)
        else:
            req = request

        inv_id = str(uuid.uuid4())
        created_at = datetime.now(UTC)
        start_time = time.perf_counter()

        normalized_targets, target_warnings = self._normalize_targets(req)
        warnings: list[str] = list(target_warnings)

        if not normalized_targets:
            # None of the targets were valid
            failed_resp = InvestigationResponse(
                id=inv_id,
                user_id=user_id,
                status=InvestigationStatus.failed,
                created_at=created_at,
                completed_at=datetime.now(UTC),
                request=req.model_dump(exclude_none=True),
                findings=[],
                entities=[],
                edges=[],
                summary=SummarySchema(total=0, by_status={}, duration_seconds=0.0),
                warnings=warnings or ["No valid targets provided."],
            )
            await self.storage.save_investigation(failed_resp.model_dump(), user_id=user_id)
            return failed_resp

        # Select modules
        module_pairs, selection_warnings = self._select_modules(
            req.modules, list(normalized_targets.keys()), profile=req.profile
        )
        module_pairs = self._apply_engine_toggles(req, module_pairs)
        warnings.extend(selection_warnings)

        # Build initial investigation record
        initial_record = {
            "id": inv_id,
            "user_id": user_id,
            "status": InvestigationStatus.running.value,
            "created_at": created_at.isoformat(),
            "request": req.model_dump(exclude_none=True),
            "findings": [],
            "entities": [],
            "edges": [],
            "summary": {"total": 0, "by_status": {}},
            "warnings": warnings,
        }
        await self.storage.save_investigation(initial_record, user_id=user_id)

        return await self._execute_investigation_body(
            inv_id=inv_id,
            req=req,
            created_at=created_at,
            start_time=start_time,
            normalized_targets=normalized_targets,
            module_pairs=module_pairs,
            warnings=warnings,
            user_id=user_id,
        )

    async def _execute_investigation_body(
        self,
        *,
        inv_id: str,
        req: InvestigationRequest,
        created_at: datetime,
        start_time: float,
        normalized_targets: dict[TargetType, str],
        module_pairs: list[tuple[OSINTModule, TargetType]],
        warnings: list[str],
        user_id: str | None = None,
    ) -> InvestigationResponse:
        """Execute prepared investigation tasks, pivoting, correlation, and persistence."""
        await self.event_bus.publish(
            Event(
                type=EventType.investigation_started,
                data={"investigation_id": inv_id, "targets": [t.value for t in normalized_targets]},
            )
        )

        if not module_pairs:
            warnings.append("No active modules matched the provided targets.")
            duration = round(time.perf_counter() - start_time, 3)
            resp = InvestigationResponse(
                id=inv_id,
                user_id=user_id,
                status=InvestigationStatus.completed,
                created_at=created_at,
                completed_at=datetime.now(UTC),
                request=req.model_dump(exclude_none=True),
                findings=[],
                entities=[],
                edges=[],
                summary=SummarySchema(total=0, by_status={}, duration_seconds=duration),
                warnings=warnings,
            )
            await self.storage.save_investigation(resp.model_dump(), user_id=user_id)
            await self.event_bus.publish(
                Event(
                    type=EventType.investigation_completed,
                    data={"investigation_id": inv_id, "status": resp.status.value},
                )
            )
            return resp

        current_task = asyncio.current_task()
        if current_task:
            self._active_tasks[inv_id] = current_task

        effective_concurrency = req.concurrency or (
            max(self.settings.max_concurrency, 24)
            if len(module_pairs) > 50
            else max(self.settings.max_concurrency, 12)
        )
        scheduler = BoundedScheduler(
            global_concurrency=effective_concurrency,
            per_host_concurrency=self.settings.per_host_concurrency,
            event_bus=self.event_bus,
        )

        all_findings: list[dict[str, Any]] = []
        module_statuses: dict[str, str] = {}

        try:
            # Build scheduler tasks
            tasks = []
            sherlock_contexts: list[dict[str, Any]] = []
            maigret_contexts: list[dict[str, Any]] = []
            email_reg_contexts: list[dict[str, Any]] = []
            for mod, target_type in module_pairs:
                target_val = normalized_targets[target_type]
                ctx: dict[str, Any] = {
                    "investigation_id": inv_id,
                    "target_type": target_type.value,
                    "observed_at": created_at.isoformat(),
                    "profile": req.profile,
                    "country": req.country,
                    "city": req.city,
                    "organization": req.organization,
                    "profession": req.profession,
                    "sherlock_enabled": getattr(req, "sherlock_enabled", True),
                    "sherlock_categories": getattr(req, "sherlock_categories", None),
                    "sherlock_excluded_sites": getattr(req, "sherlock_excluded_sites", []),
                    "sherlock_include_nsfw": getattr(req, "sherlock_include_nsfw", False),
                    "maigret_enabled": getattr(req, "maigret_enabled", True),
                    "maigret_categories": getattr(req, "maigret_categories", None),
                    "maigret_excluded_sites": getattr(req, "maigret_excluded_sites", []),
                    "maigret_include_nsfw": getattr(req, "maigret_include_nsfw", False),
                    "maigret_include_engines": getattr(req, "maigret_include_engines", False),
                    "maigret_dedup_overlaps": getattr(req, "maigret_dedup_overlaps", True),
                    "maigret_max_sites": getattr(req, "maigret_max_sites", None),
                    "email_registration_enabled": getattr(req, "email_registration_enabled", True),
                    "enable_username_permutations": getattr(
                        req, "enable_username_permutations", False
                    ),
                }
                if mod.metadata.id == "username.sherlock_engine":
                    sherlock_contexts.append(ctx)
                elif mod.metadata.id == "username.maigret_engine":
                    maigret_contexts.append(ctx)
                elif mod.metadata.id == "email.registration_engine":
                    email_reg_contexts.append(ctx)
                tasks.append((mod, target_val, ctx))

            # Determine runtime limit (allow full sweeps up to 1800s so all eligible sources complete)
            default_runtime = 900.0 if len(tasks) > 100 else max(self.settings.max_runtime, 120.0)
            max_runtime = min(req.max_runtime_seconds or default_runtime, 1800.0)

            def _sanitize_finding(m_id: str, f: dict[str, Any], parent_id: str) -> dict[str, Any]:
                res = dict(f)
                if not res.get("id"):
                    res["id"] = str(uuid.uuid4())
                if not res.get("investigation_id"):
                    res["investigation_id"] = parent_id
                if not res.get("module_id"):
                    res["module_id"] = m_id
                if not res.get("source_id"):
                    res["source_id"] = m_id
                if not res.get("source_name"):
                    res["source_name"] = m_id
                if not res.get("title"):
                    st = res.get("status", "finding")
                    res["title"] = f"{m_id}: {st}"
                if not res.get("evidence"):
                    res["evidence"] = str(res.get("data") or "No evidence details provided.")
                if not res.get("observed_at"):
                    res["observed_at"] = datetime.now(UTC)
                if not res.get("target_type"):
                    res["target_type"] = TargetType.username.value
                if not res.get("confidence"):
                    res["confidence"] = (
                        Confidence.none.value
                        if res.get("status") in ("error", "not_found", "unknown")
                        else Confidence.high.value
                    )
                if not res.get("verification_status"):
                    res["verification_status"] = VerificationStatus.unverified.value
                return res

            self._live_progress[inv_id] = {
                "completed": 0,
                "total": len(tasks),
                "latest_source": "",
                "findings": all_findings,
            }

            def _on_module_result(
                mod_id: str, findings: list[dict[str, Any]], status_str: str
            ) -> None:
                module_statuses[mod_id] = status_str
                for f in findings:
                    all_findings.append(_sanitize_finding(mod_id, f, inv_id))
                live = self._live_progress.get(inv_id)
                if live is not None:
                    live["completed"] = len(module_statuses)
                    live["latest_source"] = mod_id

            try:
                await asyncio.wait_for(
                    scheduler.execute_tasks(tasks, on_result=_on_module_result),
                    timeout=max_runtime,
                )
            except TimeoutError:
                unattempted_mods = [
                    m.metadata.id for m, _ in module_pairs if m.metadata.id not in module_statuses
                ]
                msg = f"Investigation hit global runtime limit of {max_runtime}s."
                if unattempted_mods:
                    sample_unexecuted = ", ".join(unattempted_mods[:8])
                    more_count = len(unattempted_mods) - 8
                    suffix = f" and {more_count} more" if more_count > 0 else ""
                    msg += f" {len(unattempted_mods)} eligible provider(s) not executed: {sample_unexecuted}{suffix}."
                warnings.append(msg)

            # Optional recursive pivoting across discovered entities
            searched_targets: set[tuple[str, str]] = {
                (t.value, val.lower() if t != TargetType.phone else val)
                for t, val in normalized_targets.items()
            }

            elapsed_after_primary = time.perf_counter() - start_time
            primary_timed_out = warnings and any("runtime limit" in w for w in warnings)

            pivot_hops_trace: list[dict[str, Any]] = []
            if req.enable_pivot and req.max_pivot_depth > 0:
                if primary_timed_out or elapsed_after_primary >= max_runtime:
                    warnings.append(
                        "Recursive pivoting skipped: global execution budget exhausted by primary targets."
                    )
                else:
                    from opentrace.core.pivot_engine import (
                        extract_pivot_candidates,
                        select_high_signal_pivot_modules,
                    )

                    current_depth = 0
                    while current_depth < req.max_pivot_depth:
                        current_depth += 1
                        candidates = extract_pivot_candidates(
                            all_findings,
                            searched_targets,
                            source_hop=current_depth - 1,
                            max_candidates=req.max_pivot_budget,
                        )
                        if not candidates:
                            break

                        pivot_tasks: list[tuple[Any, str, dict[str, Any]]] = []
                        hop_candidate_meta: list[tuple[Any, int]] = []
                        for cand in candidates:
                            key = (
                                cand.target_type.value,
                                cand.value
                                if cand.target_type == TargetType.phone
                                else cand.value.lower(),
                            )
                            searched_targets.add(key)

                            mods_for_type = select_high_signal_pivot_modules(
                                self.registry,
                                cand.target_type,
                                allowed_module_ids=req.modules,
                            )
                            if not mods_for_type:
                                continue

                            hop_candidate_meta.append((cand, len(mods_for_type)))
                            for mod in mods_for_type:
                                pivot_ctx: dict[str, Any] = {
                                    "investigation_id": inv_id,
                                    "target_type": cand.target_type.value,
                                    "observed_at": datetime.now(UTC).isoformat(),
                                    "pivot_depth": current_depth,
                                    "pivot_from": cand.parent_value,
                                    "pivot_reason": cand.reason,
                                    "pivoted_from_entity": cand.discovered_via_finding_id,
                                }
                                pivot_tasks.append((mod, cand.value, pivot_ctx))
                                module_pairs.append((mod, cand.target_type))

                        if not pivot_tasks:
                            break

                        before_count = len(all_findings)
                        try:
                            elapsed = time.perf_counter() - start_time
                            remaining_runtime = max(5.0, max_runtime - elapsed)
                            await asyncio.wait_for(
                                scheduler.execute_tasks(pivot_tasks, on_result=_on_module_result),
                                timeout=remaining_runtime,
                            )
                        except TimeoutError:
                            warnings.append(
                                f"Investigation hit global runtime limit during pivot layer {current_depth}."
                            )
                            break

                        # Annotate newly added findings from this hop with pivot provenance
                        hop_new_findings = all_findings[before_count:]
                        cand_by_val = {c.value.lower(): c for c, _ in hop_candidate_meta}
                        findings_per_cand: dict[str, int] = {}
                        for nf in hop_new_findings:
                            mid_val = str(nf.get("matched_identifier") or "").lower()
                            matched_cand = cand_by_val.get(mid_val)
                            if isinstance(nf.get("data"), dict):
                                nf["data"]["pivot_depth"] = current_depth
                                if matched_cand is not None:
                                    nf["data"]["pivot_from"] = matched_cand.parent_value
                                    nf["data"]["pivot_reason"] = matched_cand.reason
                            if matched_cand is not None:
                                findings_per_cand[matched_cand.value.lower()] = (
                                    findings_per_cand.get(matched_cand.value.lower(), 0) + 1
                                )

                        for cand, mod_cnt in hop_candidate_meta:
                            pivot_hops_trace.append(
                                {
                                    "hop": current_depth,
                                    "target_type": cand.target_type.value,
                                    "target_value": cand.value,
                                    "from_value": cand.parent_value,
                                    "via_module": cand.discovered_via_module,
                                    "reason": cand.reason,
                                    "modules_executed": mod_cnt,
                                    "findings_discovered": findings_per_cand.get(
                                        cand.value.lower(), 0
                                    ),
                                }
                            )

            # Auto-Pivoting Engine: run bounded fast sub-lookups on newly discovered emails, personal domains, and phones
            try:
                from urllib.parse import urlparse

                _GENERIC_HOSTS = {
                    "github.com",
                    "gitlab.com",
                    "t.me",
                    "telegram.me",
                    "twitter.com",
                    "x.com",
                    "linkedin.com",
                    "instagram.com",
                    "facebook.com",
                    "reddit.com",
                    "youtube.com",
                    "bsky.app",
                    "keybase.io",
                    "gravatar.com",
                    "users.noreply.github.com",
                }
                existing_vals = {str(v).lower() for v in normalized_targets.values()}
                discovered_emails: list[str] = []
                discovered_domains: list[str] = []
                discovered_phones: list[str] = []

                for f in all_findings:
                    if f.get("status") not in ("found", "info"):
                        continue
                    fd = f.get("data")
                    if not isinstance(fd, dict):
                        continue
                    for em_raw in [fd.get("email"), fd.get("proton_email")] + (
                        fd.get("commit_emails") or []
                    ):
                        em = em_raw.get("email") if isinstance(em_raw, dict) else em_raw
                        if (
                            isinstance(em, str)
                            and "@" in em
                            and "noreply" not in em.lower()
                            and em.lower() not in existing_vals
                            and em.lower() not in [x.lower() for x in discovered_emails]
                        ):
                            discovered_emails.append(em.strip())
                    for web_raw in (fd.get("website"), fd.get("blog")):
                        if isinstance(web_raw, str) and "." in web_raw:
                            host = urlparse(
                                web_raw if "://" in web_raw else f"https://{web_raw}"
                            ).hostname
                            if host:
                                host = host.lower().removeprefix("www.")
                                if (
                                    host not in _GENERIC_HOSTS
                                    and host not in existing_vals
                                    and host not in discovered_domains
                                ):
                                    discovered_domains.append(host)
                    for ph_raw in (fd.get("phone"), fd.get("e164")):
                        if (
                            isinstance(ph_raw, str)
                            and len(ph_raw) >= 7
                            and ph_raw not in existing_vals
                            and ph_raw not in discovered_phones
                        ):
                            discovered_phones.append(ph_raw)

                auto_tasks: list[tuple[Any, str]] = []
                for em in discovered_emails[:2]:
                    for mid in ("email.gravatar", "email.xposedornot", "email.protonmail_pks"):
                        m = self.registry.get(mid)
                        if m:
                            auto_tasks.append((m, em))
                for dom in discovered_domains[:1]:
                    for mid in ("web.crt_sh_certificates", "web.dns_records"):
                        m = self.registry.get(mid)
                        if m:
                            auto_tasks.append((m, dom))
                for ph in discovered_phones[:1]:
                    for mid in ("phone.carrier_prefix", "phone.infoga_dorks"):
                        m = self.registry.get(mid)
                        if m:
                            auto_tasks.append((m, ph))

                if auto_tasks:

                    async def _run_auto_pivot(mod_obj: Any, piv_val: str) -> list[dict[str, Any]]:
                        try:
                            res_list = await asyncio.wait_for(
                                mod_obj.run(
                                    piv_val,
                                    {
                                        "investigation_id": inv_id,
                                        "pivot_from": str(
                                            next(iter(normalized_targets.values()), "")
                                        ),
                                    },
                                ),
                                timeout=6.0,
                            )
                            out: list[dict[str, Any]] = []
                            for item in res_list or []:
                                if isinstance(item, dict):
                                    item.setdefault("module_id", mod_obj.metadata.id)
                                    item.setdefault("source_name", mod_obj.metadata.source_name)
                                    item.setdefault("matched_identifier", piv_val)
                                    if isinstance(item.get("data"), dict):
                                        item["data"]["pivot_from"] = piv_val
                                    out.append(_sanitize_finding(mod_obj.metadata.id, item, inv_id))
                            return out
                        except Exception:
                            return []

                    pivot_batches = await asyncio.wait_for(
                        asyncio.gather(*(_run_auto_pivot(m, v) for m, v in auto_tasks)),
                        timeout=8.0,
                    )
                    for batch in pivot_batches:
                        all_findings.extend(batch)

                # Crypto & Blockchain Auto-Detection (BTC / ETH / TON addresses in bios & findings)
                from opentrace.modules.crypto.wallet_intel import (
                    extract_wallet_addresses,
                    lookup_wallet_finding,
                )

                wallet_candidates: list[tuple[str, str]] = []
                seen_wallets: set[str] = set()
                for f in list(all_findings):
                    if f.get("status") not in ("found", "info"):
                        continue
                    blob = f"{f.get('evidence') or ''} {f.get('title') or ''} {f.get('data') or ''}"
                    for chain, addr in extract_wallet_addresses(blob):
                        wkey = f"{chain}:{addr}"
                        if wkey not in seen_wallets:
                            seen_wallets.add(wkey)
                            wallet_candidates.append((chain, addr))
                        if len(wallet_candidates) >= 2:
                            break
                    if len(wallet_candidates) >= 2:
                        break
                if wallet_candidates:
                    w_results = await asyncio.wait_for(
                        asyncio.gather(
                            *(
                                lookup_wallet_finding(
                                    ch,
                                    ad,
                                    investigation_id=inv_id,
                                    pivot_from=str(next(iter(normalized_targets.values()), "")),
                                )
                                for ch, ad in wallet_candidates
                            )
                        ),
                        timeout=7.0,
                    )
                    for wf in w_results:
                        if wf:
                            all_findings.append(
                                _sanitize_finding("crypto.wallet_intel", wf, inv_id)
                            )

                # Auto-CLI Enrichment when explicitly enabled by operator
                if getattr(req, "include_cli_tools", False):
                    from opentrace.core.cli_bridge import list_cli_tools, run_cli_tool

                    installed_tools = [t for t in list_cli_tools() if t.get("installed")]
                    cli_tasks: list[tuple[str, str]] = []
                    for t in installed_tools:
                        tt = str(t.get("target_type") or "")
                        if tt == "email" and normalized_targets.get(TargetType.email):
                            cli_tasks.append((str(t["id"]), normalized_targets[TargetType.email]))
                        elif tt == "username" and normalized_targets.get(TargetType.username):
                            cli_tasks.append(
                                (str(t["id"]), normalized_targets[TargetType.username])
                            )
                        elif tt == "phone" and normalized_targets.get(TargetType.phone):
                            cli_tasks.append((str(t["id"]), normalized_targets[TargetType.phone]))
                        elif tt == "domain" and normalized_targets.get(TargetType.web):
                            cli_tasks.append((str(t["id"]), normalized_targets[TargetType.web]))
                    for tid, tval in cli_tasks[:2]:
                        cli_res = await run_cli_tool(tid, tval, timeout=15.0)
                        if cli_res.get("status") == "completed" and cli_res.get("lines"):
                            lines = cli_res["lines"]
                            all_findings.append(
                                {
                                    "id": str(uuid.uuid4()),
                                    "investigation_id": inv_id,
                                    "module_id": f"cli.{tid}",
                                    "source_name": f"CLI: {tid}",
                                    "target_type": next(
                                        iter(normalized_targets.keys()), TargetType.username
                                    ).value,
                                    "matched_identifier": tval,
                                    "status": "found",
                                    "source_status": SourceStatus.succeeded.value,
                                    "confidence": Confidence.high.value,
                                    "verification_status": VerificationStatus.verified.value,
                                    "title": f"Local CLI {tid}: {len(lines)} output line(s) for {tval}",
                                    "evidence": " | ".join(lines[:5]),
                                    "data": {"tool": tid, "target": tval, "lines": lines[:40]},
                                    "observed_at": datetime.now(UTC),
                                }
                            )
            except Exception:
                pass

            # Ensure every finding (including post-scheduler auto-pivots) satisfies required schema keys
            all_findings = [
                _sanitize_finding(
                    str(f.get("module_id") or f.get("source_id") or "opentrace"), f, inv_id
                )
                for f in all_findings
                if isinstance(f, dict)
            ]

            # Deduplicate findings
            deduped = deduplicate_findings(all_findings)

            # Extract entities and edges
            raw_entities = extract_entities(deduped)
            raw_edges = build_edges(raw_entities, deduped)

            # Build Unified Profiles via AdapterOutputContract (Milestone 2)
            unified_profiles = []
            for f in deduped:
                prof = AdapterOutputContract.from_legacy_finding(f)
                if prof is not None:
                    unified_profiles.append(prof)

            profile_relationships = build_profile_relationships(unified_profiles)
            serialized_profiles = [p.model_dump(mode="json") for p in unified_profiles]
            serialized_rels = [r.model_dump(mode="json") for r in profile_relationships]

            entities_schemas = [
                EntitySchema(id=e.id, type=e.type, value=e.value, display_label=e.display_label)
                for e in raw_entities
            ]
            edges_schemas = [
                EdgeSchema(
                    source_entity_id=ed.source_entity_id,
                    dest_entity_id=ed.dest_entity_id,
                    relation=ed.relation,
                    basis=ed.basis,
                    confidence=Confidence(
                        ed.confidence
                        if ed.confidence in ("none", "low", "medium", "high")
                        else "high"
                    ),
                    evidence_ids=ed.evidence_ids,
                    label=ed.label,
                )
                for ed in raw_edges
            ]

            # Calculate counts
            by_status: dict[str, int] = {}
            for f in deduped:
                st = str(f.get("status", "unknown"))
                by_status[st] = by_status.get(st, 0) + 1

            from opentrace.modules.email.registration_engine import (
                get_last_email_registration_report,
            )
            from opentrace.modules.usernames.maigret_engine_provider import get_last_maigret_report
            from opentrace.modules.usernames.sherlock_engine import get_last_sherlock_report

            sherlock_report = next(
                (c.get("_sherlock_report") for c in sherlock_contexts if c.get("_sherlock_report")),
                None,
            ) or get_last_sherlock_report(inv_id)
            maigret_report = next(
                (c.get("_maigret_report") for c in maigret_contexts if c.get("_maigret_report")),
                None,
            ) or get_last_maigret_report(inv_id)
            email_reg_report = next(
                (
                    c.get("_email_registration_report")
                    for c in email_reg_contexts
                    if c.get("_email_registration_report")
                ),
                None,
            ) or get_last_email_registration_report(inv_id)
            bulk_reports: dict[str, dict[str, Any]] = {}
            if isinstance(sherlock_report, dict):
                bulk_reports["username.sherlock_engine"] = sherlock_report
            if isinstance(maigret_report, dict):
                bulk_reports["username.maigret_engine"] = maigret_report
            if isinstance(email_reg_report, dict):
                bulk_reports["email.registration_engine"] = email_reg_report

            # Compute SourceMetrics honestly
            metrics = self._calculate_metrics(
                module_pairs,
                module_statuses,
                all_findings,
                bulk_reports=bulk_reports,
            )

            duration = round(time.perf_counter() - start_time, 3)

            # Determine overall investigation status
            if warnings and any("runtime limit" in w for w in warnings):
                final_status = (
                    InvestigationStatus.partial
                    if any(s == "completed" for s in module_statuses.values())
                    else InvestigationStatus.failed
                )
            elif not module_statuses:
                final_status = (
                    InvestigationStatus.completed if not tasks else InvestigationStatus.failed
                )
            elif all(s == "completed" for s in module_statuses.values()):
                final_status = InvestigationStatus.completed
            elif any(s == "completed" for s in module_statuses.values()):
                final_status = InvestigationStatus.partial
            else:
                final_status = InvestigationStatus.failed

            completed_at = datetime.now(UTC)
            summary = SummarySchema(
                total=len(deduped),
                by_status=by_status,
                duration_seconds=duration,
                module_statuses=module_statuses,
                metrics=metrics,
            )

            # Profile Enrichment
            from opentrace.core.profile_enricher import ProfileEnricher

            enricher = ProfileEnricher()
            first_target_type = (
                next(iter(normalized_targets.keys())) if normalized_targets else TargetType.username
            )
            root_target_val = normalized_targets.get(first_target_type, "")
            unified_profile = enricher.enrich(
                target_query=root_target_val,
                target_type=first_target_type,
                findings=deduped,
                context={
                    "country": req.country,
                    "city": req.city,
                    "organization": req.organization,
                    "profession": req.profession,
                },
            )

            from opentrace.core.pivot_engine import build_pivot_trace_summary

            unified_profile.pivot_trace = build_pivot_trace_summary(
                pivot_hops_trace,
                max_depth=req.max_pivot_depth if req.enable_pivot else 0,
                budget_per_hop=req.max_pivot_budget,
            )

            # Perceptual Hash (dHash) avatar correlation across discovered platforms
            try:
                from opentrace.core.avatar_phash import correlate_avatars_by_phash

                av_entries: list[tuple[str, str]] = []
                for acc in unified_profile.accounts:
                    if acc.avatar_url:
                        av_entries.append((acc.platform, acc.avatar_url))
                for m_item in unified_profile.media:
                    if m_item.url:
                        av_entries.append(
                            (
                                getattr(m_item, "source_platform", "")
                                or getattr(m_item, "platform", "")
                                or "Media",
                                m_item.url,
                            )
                        )
                if len(av_entries) >= 2:
                    phash_corrs = await asyncio.wait_for(
                        correlate_avatars_by_phash(av_entries),
                        timeout=6.0,
                    )
                    if phash_corrs:
                        unified_profile.cross_platform_correlations.extend(phash_corrs)
            except Exception:
                pass

            # Build per-source execution truth records
            source_executions = self._build_source_executions(
                module_pairs=module_pairs,
                normalized_targets=normalized_targets,
                module_statuses=module_statuses,
                all_findings=all_findings,
                bulk_reports=bulk_reports,
            )
            for f in deduped:
                f.pop("_execution_meta", None)

            response = InvestigationResponse(
                id=inv_id,
                user_id=user_id,
                status=final_status,
                created_at=created_at,
                completed_at=completed_at,
                request=req.model_dump(exclude_none=True),
                findings=deduped,  # type: ignore[arg-type]
                entities=entities_schemas,
                edges=edges_schemas,
                profiles=serialized_profiles,
                profile_relationships=serialized_rels,
                summary=summary,
                source_executions=source_executions,
                warnings=warnings,
                unified_profile=unified_profile,
                sherlock_execution=sherlock_report,
                maigret_execution=maigret_report,
                email_registration_execution=email_reg_report,
            )

            # Persist final result
            await self.storage.save_investigation(response.model_dump(), user_id=user_id)
            for p_dict in serialized_profiles:
                await self.storage.save_profile(p_dict, investigation_id=inv_id)
                for obs_dict in p_dict.get("observations", []):
                    obs_with_pid = {**obs_dict, "profile_id": p_dict["profile_id"]}
                    await self.storage.save_profile_observation(obs_with_pid)
            for r_dict in serialized_rels:
                await self.storage.save_profile_relationship(r_dict)

            await self.event_bus.publish(
                Event(
                    type=EventType.investigation_completed,
                    data={
                        "investigation_id": inv_id,
                        "status": final_status.value,
                        "findings_count": len(deduped),
                    },
                )
            )

            return response

        except asyncio.CancelledError:
            logger.info("Investigation %s was cancelled", inv_id)
            from opentrace.modules.usernames.maigret_engine_provider import get_last_maigret_report
            from opentrace.modules.usernames.sherlock_engine import get_last_sherlock_report

            for mod_key, ctx_list, partial_key in (
                ("username.sherlock_engine", sherlock_contexts, "_sherlock_partial_findings"),
                ("username.maigret_engine", maigret_contexts, "_maigret_partial_findings"),
            ):
                for c in ctx_list:
                    partials = c.get(partial_key)
                    if isinstance(partials, list):
                        for pf in partials:
                            if isinstance(pf, dict):
                                all_findings.append(_sanitize_finding(mod_key, pf, inv_id))

            sherlock_report_cancelled = next(
                (c.get("_sherlock_report") for c in sherlock_contexts if c.get("_sherlock_report")),
                None,
            ) or get_last_sherlock_report(inv_id)
            maigret_report_cancelled = next(
                (c.get("_maigret_report") for c in maigret_contexts if c.get("_maigret_report")),
                None,
            ) or get_last_maigret_report(inv_id)
            cancelled_bulk_reports: dict[str, dict[str, Any]] = {}
            if isinstance(sherlock_report_cancelled, dict):
                cancelled_bulk_reports["username.sherlock_engine"] = sherlock_report_cancelled
            if isinstance(maigret_report_cancelled, dict):
                cancelled_bulk_reports["username.maigret_engine"] = maigret_report_cancelled

            all_findings = [
                _sanitize_finding(
                    str(f.get("module_id") or f.get("source_id") or "opentrace"), f, inv_id
                )
                for f in all_findings
                if isinstance(f, dict)
            ]
            duration = round(time.perf_counter() - start_time, 3)
            deduped = deduplicate_findings(all_findings)
            raw_entities = extract_entities(deduped)
            raw_edges = build_edges(raw_entities, deduped)
            entities_schemas = [
                EntitySchema(id=e.id, type=e.type, value=e.value, display_label=e.display_label)
                for e in raw_entities
            ]
            edges_schemas = [
                EdgeSchema(
                    source_entity_id=ed.source_entity_id,
                    dest_entity_id=ed.dest_entity_id,
                    relation=ed.relation,
                    basis=ed.basis,
                    confidence=Confidence(
                        ed.confidence
                        if ed.confidence in ("none", "low", "medium", "high")
                        else "high"
                    ),
                    evidence_ids=ed.evidence_ids,
                    label=ed.label,
                )
                for ed in raw_edges
            ]
            by_status = {}
            for f in deduped:
                st = str(f.get("status", "unknown"))
                by_status[st] = by_status.get(st, 0) + 1

            metrics = self._calculate_metrics(
                module_pairs,
                module_statuses,
                all_findings,
                bulk_reports=cancelled_bulk_reports,
            )

            cancelled_resp = InvestigationResponse(
                id=inv_id,
                user_id=user_id,
                status=InvestigationStatus.cancelled,
                created_at=created_at,
                completed_at=datetime.now(UTC),
                request=req.model_dump(exclude_none=True),
                findings=deduped,  # type: ignore[arg-type]
                entities=entities_schemas,
                edges=edges_schemas,
                summary=SummarySchema(
                    total=len(deduped),
                    by_status=by_status,
                    duration_seconds=duration,
                    module_statuses=module_statuses,
                    metrics=metrics,
                ),
                warnings=warnings + ["Investigation was cancelled by user request."],
                cancellation_reason="Cancelled by user request.",
                sherlock_execution=sherlock_report_cancelled,
                maigret_execution=maigret_report_cancelled,
            )
            await self.storage.save_investigation(cancelled_resp.model_dump(), user_id=user_id)
            await self.event_bus.publish(
                Event(
                    type=EventType.investigation_cancelled,
                    data={"investigation_id": inv_id, "reason": "Cancelled by user request"},
                )
            )
            return cancelled_resp
        finally:
            self._active_tasks.pop(inv_id, None)
            self._live_progress.pop(inv_id, None)

    def enrich_live_record(self, record: dict[str, Any]) -> dict[str, Any]:
        """Overlay real-time in-memory progress & findings onto a running investigation record."""
        inv_id = str(record.get("id") or "")
        status = str(record.get("status") or "")
        if status not in (InvestigationStatus.running.value, InvestigationStatus.queued.value):
            return record

        live = self._live_progress.get(inv_id)
        active_task = self._active_tasks.get(inv_id)
        out = dict(record)

        if live is not None:
            completed = int(live.get("completed", 0))
            total = max(1, int(live.get("total", 1)))
            findings_snap = list(live.get("findings") or [])
            by_status: dict[str, int] = {}
            for item in findings_snap:
                st = str(item.get("status") or "unknown")
                by_status[st] = by_status.get(st, 0) + 1
            raw_sum = out.get("summary")
            summary_copy: dict[str, Any] = dict(raw_sum) if isinstance(raw_sum, dict) else {}
            raw_m = summary_copy.get("metrics")
            metrics_copy: dict[str, Any] = dict(raw_m) if isinstance(raw_m, dict) else {}
            metrics_copy["eligible"] = total
            metrics_copy["attempted"] = completed
            summary_copy["metrics"] = metrics_copy
            summary_copy["total"] = len(findings_snap)
            summary_copy["by_status"] = by_status
            out["summary"] = summary_copy
            out["findings"] = findings_snap
            return out

        # No active task in this process -> orphaned by an earlier server restart
        if active_task is None or active_task.done():
            out["status"] = InvestigationStatus.failed.value
            existing_warnings = list(out.get("warnings") or [])
            msg = "Investigation was interrupted by a server restart. Click Retry or launch a new scan."
            if msg not in existing_warnings:
                existing_warnings.append(msg)
            out["warnings"] = existing_warnings
        return out

    async def cancel_investigation(
        self, investigation_id: str, reason: str = "User cancelled investigation"
    ) -> bool:
        """Cancel an ongoing investigation."""
        task = self._active_tasks.get(investigation_id)
        if task and not task.done():
            task.cancel()
            return True

        rec = await self.storage.get_investigation(investigation_id)
        if rec and rec.get("status") in [
            InvestigationStatus.running.value,
            InvestigationStatus.queued.value,
        ]:
            rec["status"] = InvestigationStatus.cancelled.value
            rec["cancellation_reason"] = reason
            rec["completed_at"] = datetime.now(UTC).isoformat()
            await self.storage.save_investigation(rec)
            await self.event_bus.publish(
                Event(
                    type=EventType.investigation_cancelled,
                    data={"investigation_id": investigation_id, "reason": reason},
                )
            )
            return True
        return False

    async def retry_investigation(
        self, investigation_id: str, user_id: str | None = None
    ) -> InvestigationResponse:
        """Retry failed, rate-limited, or unavailable sources for an existing investigation."""
        rec = await self.storage.get_investigation(investigation_id, user_id=user_id)
        if not rec:
            from opentrace.core.errors import InvestigationNotFoundError

            raise InvestigationNotFoundError(investigation_id)

        req_dict = rec.get("request", {})
        req = InvestigationRequest(**req_dict)
        summary = rec.get("summary", {})
        module_statuses = dict(summary.get("module_statuses", {}))

        # Identify modules that failed, timed out, were rate limited, or unavailable
        retry_modules = [
            mod_id
            for mod_id, st in module_statuses.items()
            if st in ("error", "timeout", "rate_limited", "blocked", "unavailable")
        ]

        # Also inspect findings for modules with errors or unavailable status
        existing_findings = list(rec.get("findings", []))
        for f in existing_findings:
            if f.get("status") in ("error", "unknown") and f.get("module"):
                if f["module"] not in retry_modules:
                    retry_modules.append(f["module"])

        # If no failed modules were detected, fall back to retrying all modules from request
        if not retry_modules:
            retry_modules = req.modules or [m.metadata.id for m in self.registry.list_all()]

        # Re-run investigation with retry_modules
        retry_req = req.model_copy(update={"modules": retry_modules})
        normalized_targets, _ = self._normalize_targets(retry_req)
        module_pairs, _ = self._select_modules(retry_modules, list(normalized_targets.keys()))

        if not module_pairs:
            return InvestigationResponse.model_validate(rec)

        # Remove previous failed findings from retry modules to prevent stale failures
        surviving_findings = [
            f
            for f in existing_findings
            if f.get("module") not in retry_modules or f.get("status") in ("found", "info")
        ]

        # Execute retry tasks
        tasks: list[tuple[OSINTModule, str, dict[str, Any]]] = []
        for mod, target_type in module_pairs:
            target_val = normalized_targets[target_type]
            ctx: dict[str, Any] = {
                "investigation_id": investigation_id,
                "target_type": target_type.value,
                "observed_at": datetime.now(UTC).isoformat(),
            }
            tasks.append((mod, target_val, ctx))

        all_findings = list(surviving_findings)

        def _on_retry_result(mod_id: str, findings: list[dict[str, Any]], status_str: str) -> None:
            module_statuses[mod_id] = status_str
            for f in findings:
                res = dict(f)
                if not res.get("id"):
                    res["id"] = str(uuid.uuid4())
                if not res.get("investigation_id"):
                    res["investigation_id"] = investigation_id
                if not res.get("module_id"):
                    res["module_id"] = mod_id
                if not res.get("source_id"):
                    res["source_id"] = mod_id
                if not res.get("source_name"):
                    res["source_name"] = mod_id
                if not res.get("title"):
                    st = res.get("status", "finding")
                    res["title"] = f"{mod_id}: {st}"
                if not res.get("evidence"):
                    res["evidence"] = str(res.get("data") or "No evidence details provided.")
                if not res.get("observed_at"):
                    res["observed_at"] = datetime.now(UTC)
                if not res.get("target_type"):
                    res["target_type"] = TargetType.username.value
                if not res.get("confidence"):
                    res["confidence"] = (
                        Confidence.none.value
                        if res.get("status") in ("error", "not_found", "unknown")
                        else Confidence.high.value
                    )
                if not res.get("verification_status"):
                    res["verification_status"] = VerificationStatus.unverified.value
                all_findings.append(res)

        await self.scheduler.execute_tasks(tasks, on_result=_on_retry_result)

        deduped = deduplicate_findings(all_findings)
        raw_entities = extract_entities(deduped)
        raw_edges = build_edges(raw_entities, deduped)
        entities_schemas = [
            EntitySchema(id=e.id, type=e.type, value=e.value, display_label=e.display_label)
            for e in raw_entities
        ]
        edges_schemas = [
            EdgeSchema(
                source_entity_id=ed.source_entity_id,
                dest_entity_id=ed.dest_entity_id,
                relation=ed.relation,
                basis=ed.basis,
                confidence=ed.confidence,  # type: ignore[arg-type]
                evidence_ids=ed.evidence_ids,
                label=ed.label,
            )
            for ed in raw_edges
        ]

        by_status: dict[str, int] = {}
        for f in deduped:
            st = str(f.get("status", "unknown"))
            by_status[st] = by_status.get(st, 0) + 1

        metrics = self._calculate_metrics(module_pairs, module_statuses, all_findings)

        if all(s == "completed" for s in module_statuses.values()):
            final_status = InvestigationStatus.completed
        elif any(s == "completed" for s in module_statuses.values()):
            final_status = InvestigationStatus.partial
        else:
            final_status = InvestigationStatus.failed

        completed_at = datetime.now(UTC)
        updated_summary = SummarySchema(
            total=len(deduped),
            by_status=by_status,
            duration_seconds=summary.get("duration_seconds", 0.0),
            module_statuses=module_statuses,
            metrics=metrics,
        )

        raw_created = rec.get("created_at")
        if isinstance(raw_created, str):
            created_at = datetime.fromisoformat(raw_created)
        elif isinstance(raw_created, datetime):
            created_at = raw_created
        else:
            created_at = datetime.now(UTC)

        response = InvestigationResponse(
            id=investigation_id,
            user_id=rec.get("user_id"),
            status=final_status,
            created_at=created_at,
            completed_at=completed_at,
            request=req.model_dump(exclude_none=True),
            findings=deduped,  # type: ignore[arg-type]
            entities=entities_schemas,
            edges=edges_schemas,
            summary=updated_summary,
            warnings=rec.get("warnings", []),
        )

        await self.storage.save_investigation(response.model_dump(), user_id=rec.get("user_id"))
        await self.event_bus.publish(
            Event(
                type=EventType.investigation_completed,
                data={
                    "investigation_id": investigation_id,
                    "status": final_status.value,
                    "findings_count": len(deduped),
                },
            )
        )
        return response
