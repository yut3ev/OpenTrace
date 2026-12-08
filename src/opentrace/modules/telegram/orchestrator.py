"""Telegram Intelligence Orchestrator, JSON/CSV Exporter, and OpenTrace Module Adapter."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.telegram.analytics import analyze_posts
from opentrace.modules.telegram.authorized import (
    fetch_via_bot_api,
    redact_telegram_secrets,
    validate_authorized_scope,
)
from opentrace.modules.telegram.gift_network import build_gift_and_channel_graph
from opentrace.modules.telegram.models import (
    TelegramIdentifierKind,
    TelegramIntelligenceReport,
    TelegramObservation,
    TelegramSearchMode,
    TelegramSearchRequest,
    TelegramVisibility,
)
from opentrace.modules.telegram.parser import (
    normalize_telegram_input,
    parse_fragment_username_html,
    parse_lyzem_search_html,
    parse_public_channel_preview,
    parse_public_profile_html,
)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv(val: Any) -> str:
    text = "" if val is None else str(val)
    return "'" + text if text.startswith(_CSV_FORMULA_PREFIXES) else text


def _build_external_pivots(normalized: str) -> list[dict[str, str]]:
    """Build direct operator OSINT pivot links for external Telegram indexes and bots."""
    q = normalized.lstrip("@")
    return [
        {"name": "Fragment", "kind": "blockchain", "url": f"https://fragment.com/username/{q}"},
        {"name": "Lyzem", "kind": "search", "url": f"https://lyzem.com/search?q={q}"},
        {"name": "TGStat", "kind": "analytics", "url": f"https://tgstat.com/en/channel/@{q}"},
        {
            "name": "Telemetr.io",
            "kind": "analytics",
            "url": f"https://telemetr.io/en/channels?q={q}",
        },
        {"name": "TelegramDB", "kind": "directory", "url": f"https://telegramdb.org/search?q={q}"},
        {"name": "Buzz.im", "kind": "search", "url": f"https://search.buzz.im/?q={q}"},
        {
            "name": "Telegram Directory",
            "kind": "directory",
            "url": f"https://tdirectory.me/search?q={q}",
        },
        {
            "name": "Combot",
            "kind": "analytics",
            "url": f"https://combot.org/top/telegram/groups?q={q}",
        },
        {"name": "Telegcrack", "kind": "search", "url": "https://telegcrack.com/"},
        {"name": "XTEA", "kind": "search", "url": "https://xtea.io/ts_en.html#gsc.tab=0"},
        {"name": "Telegramtrac", "kind": "tool", "url": "https://telegramtrac.streamlit.app/"},
        {"name": "TG Collector", "kind": "tool", "url": "https://www.tgcollector.com/"},
        {"name": "Sang Mata Bot", "kind": "bot", "url": "https://t.me/SangMata_beta_bot"},
        {"name": "Creation Date Bot", "kind": "bot", "url": "https://t.me/creationdatebot"},
        {"name": "UserInfoBot", "kind": "bot", "url": "https://t.me/userinfobot"},
    ]


class TelegramIntelligenceOrchestrator:
    """Coordinates Telegram public & authorized investigations with provenance and exports."""

    async def investigate(self, req: TelegramSearchRequest) -> TelegramIntelligenceReport:
        inv_id = str(uuid.uuid4())
        normalized, kind = normalize_telegram_input(req.query)
        warnings: list[str] = []
        source_statuses: dict[str, str] = {}
        audit_events: list[dict[str, Any]] = []
        observations: list[TelegramObservation] = []

        if kind == TelegramIdentifierKind.unknown or not normalized:
            return TelegramIntelligenceReport(
                investigation_id=inv_id,
                query=req.query,
                normalized_identifier=normalized,
                identifier_kind=kind,
                mode=req.mode,
                status="failed",
                warnings=[
                    f"Input '{req.query}' is not a valid Telegram @username, t.me URL, or numeric ID."
                ],
            )

        # Numeric ID handling: honest explanation when public web resolution is impossible
        if (
            kind == TelegramIdentifierKind.numeric_id
            and req.mode != TelegramSearchMode.authorized_analysis
        ):
            msg = (
                f"Numeric Telegram ID '{normalized}' cannot be resolved through public t.me web previews alone. "
                "Public resolution requires a username or explicitly authorized Bot/MTProto scope."
            )
            return TelegramIntelligenceReport(
                investigation_id=inv_id,
                query=req.query,
                normalized_identifier=normalized,
                identifier_kind=kind,
                mode=req.mode,
                status="partial",
                partial_results=True,
                resolution_explanation=msg,
                warnings=[msg],
                source_statuses={"telegram_public_web": "unsupported"},
            )

        # Authorized scope check if mode == authorized_analysis
        if req.mode == TelegramSearchMode.authorized_analysis:
            ok, err_msg, audit = validate_authorized_scope(req, normalized)
            audit_events.append(audit)
            if not ok:
                return TelegramIntelligenceReport(
                    investigation_id=inv_id,
                    query=req.query,
                    normalized_identifier=normalized,
                    identifier_kind=kind,
                    mode=req.mode,
                    status="blocked",
                    warnings=[err_msg or "Unauthorized scope"],
                    source_statuses={"telegram_authorized_api": "blocked"},
                    audit_events=audit_events,
                )

            chat_info, bot_status = await fetch_via_bot_api(normalized)
            source_statuses["telegram_bot_api"] = bot_status
            channels = [chat_info] if chat_info else []
            if bot_status == "requires_api_key":
                warnings.append("TELEGRAM_BOT_TOKEN is not configured; authorized API skipped.")
            return TelegramIntelligenceReport(
                investigation_id=inv_id,
                query=req.query,
                normalized_identifier=normalized,
                identifier_kind=kind,
                mode=req.mode,
                status="completed" if chat_info else "partial",
                partial_results=chat_info is None,
                warnings=warnings,
                source_statuses=source_statuses,
                channels=channels,
                audit_events=audit_events,
            )

        # Public Web Preview Collection (t.me & t.me/s)
        settings = get_settings()
        headers = {"User-Agent": settings.user_agent, "Accept-Language": "en-US,en;q=0.9"}
        user_profile = None
        channels = []
        raw_posts = []

        # 1. Public Profile Lookup (t.me/<username>)
        profile_url = f"https://t.me/{normalized}"
        try:
            await validate_safe_url_async(profile_url)
            async with create_safe_client(
                timeout=httpx.Timeout(8.0, connect=4.0), headers=headers
            ) as client:
                p_res = await client.get(profile_url)
            if p_res.status_code == 200:
                user_profile = parse_public_profile_html(p_res.text, normalized, profile_url)
                source_statuses["telegram_public_profile"] = (
                    "succeeded" if user_profile else "no_match"
                )
                if user_profile:
                    observations.append(
                        TelegramObservation(
                            entity_id=user_profile.entity_id,
                            source_id="telegram.public_profile",
                            telegram_identifier=normalized,
                            observation_type="public_profile",
                            value=user_profile.display_name or normalized,
                            source_url=profile_url,
                            visibility=TelegramVisibility.public,
                            confidence="high",
                            verification_status="observed",
                            evidence_reference=compute_evidence_hash(
                                profile_url, 200, user_profile.display_name or ""
                            ),
                        )
                    )
                    if user_profile.avatar_url:
                        observations.append(
                            TelegramObservation(
                                entity_id=user_profile.entity_id,
                                source_id="telegram.public_profile",
                                telegram_identifier=normalized,
                                observation_type="profile_avatar",
                                value=user_profile.avatar_url,
                                source_url=profile_url,
                                visibility=TelegramVisibility.public,
                                confidence="high",
                                verification_status="observed",
                                evidence_reference=compute_evidence_hash(
                                    user_profile.avatar_url, 200, "avatar"
                                ),
                            )
                        )
                    if user_profile.bio:
                        observations.append(
                            TelegramObservation(
                                entity_id=user_profile.entity_id,
                                source_id="telegram.public_profile",
                                telegram_identifier=normalized,
                                observation_type="profile_bio",
                                value=user_profile.bio,
                                source_url=profile_url,
                                visibility=TelegramVisibility.public,
                                confidence="high",
                                verification_status="observed",
                                evidence_reference=compute_evidence_hash(
                                    profile_url, 200, user_profile.bio
                                ),
                            )
                        )
            elif p_res.status_code == 429:
                source_statuses["telegram_public_profile"] = "rate_limited"
                warnings.append("Telegram public profile endpoint returned HTTP 429 rate limit.")
            elif p_res.status_code == 404:
                source_statuses["telegram_public_profile"] = "no_match"
            else:
                source_statuses["telegram_public_profile"] = "unavailable"
        except Exception as exc:
            source_statuses["telegram_public_profile"] = "unavailable"
            warnings.append(redact_telegram_secrets(f"Profile fetch error: {exc}"))

        # 2. Public Channel Preview & Posts (t.me/s/<channel>)
        preview_url = f"https://t.me/s/{normalized}"
        try:
            await validate_safe_url_async(preview_url)
            async with create_safe_client(
                timeout=httpx.Timeout(10.0, connect=4.0), headers=headers
            ) as client:
                c_res = await client.get(preview_url)
            if c_res.status_code == 200:
                chan_info, parsed_posts = parse_public_channel_preview(
                    c_res.text, normalized, max_posts=req.max_posts
                )
                if chan_info.preview_available or chan_info.title:
                    channels.append(chan_info)
                    raw_posts.extend(parsed_posts)
                    source_statuses["telegram_public_channel"] = "succeeded"
                    observations.append(
                        TelegramObservation(
                            entity_id=chan_info.entity_id,
                            source_id="telegram.tme_s_preview",
                            telegram_identifier=normalized,
                            observation_type="public_channel",
                            value=chan_info.title or normalized,
                            source_url=preview_url,
                            visibility=TelegramVisibility.public,
                            confidence="high",
                            verification_status="observed",
                            evidence_reference=compute_evidence_hash(
                                preview_url, 200, chan_info.title or ""
                            ),
                        )
                    )

                    # Paginate with TeleGraphite / tme-s ?before= cursor if more posts requested
                    if len(raw_posts) < req.max_posts and raw_posts:
                        numeric_ids = [int(p.post_id) for p in raw_posts if p.post_id.isdigit()]
                        if numeric_ids:
                            oldest_id = min(numeric_ids)
                            page_url = f"https://t.me/s/{normalized}?before={oldest_id}"
                            try:
                                await validate_safe_url_async(page_url)
                                async with create_safe_client(
                                    timeout=httpx.Timeout(8.0, connect=4.0),
                                    headers=headers,
                                ) as p_client:
                                    p2_res = await p_client.get(page_url)
                                if p2_res.status_code == 200:
                                    _, more_posts = parse_public_channel_preview(
                                        p2_res.text,
                                        normalized,
                                        max_posts=req.max_posts - len(raw_posts),
                                    )
                                    seen_pids = {p.post_id for p in raw_posts}
                                    for mp in more_posts:
                                        if mp.post_id not in seen_pids:
                                            raw_posts.append(mp)
                                            seen_pids.add(mp.post_id)
                            except Exception:
                                pass
                else:
                    source_statuses["telegram_public_channel"] = "no_match"
            elif c_res.status_code == 429:
                source_statuses["telegram_public_channel"] = "rate_limited"
                warnings.append("Telegram t.me/s channel preview returned HTTP 429 rate limit.")
            elif c_res.status_code == 404:
                source_statuses["telegram_public_channel"] = "no_match"
            else:
                source_statuses["telegram_public_channel"] = "unavailable"
        except Exception as exc:
            source_statuses["telegram_public_channel"] = "unavailable"
            warnings.append(redact_telegram_secrets(f"Channel preview fetch error: {exc}"))

        # 3. Fragment & Lyzem public lookups (concurrent, short timeout)
        async def _fetch_fragment() -> None:
            frag_url = f"https://fragment.com/username/{normalized}"
            try:
                await validate_safe_url_async(frag_url)
                async with create_safe_client(
                    timeout=httpx.Timeout(6.0, connect=3.0), headers=headers
                ) as f_client:
                    f_res = await f_client.get(frag_url)
                if f_res.status_code == 200:
                    frag = parse_fragment_username_html(f_res.text, normalized)
                    if frag:
                        source_statuses["telegram_fragment"] = "succeeded"
                        val = f"Status: {frag['status']}"
                        if frag.get("ton_price"):
                            val += f" ({frag['ton_price']} TON)"
                        observations.append(
                            TelegramObservation(
                                entity_id=f"tg:fragment:{normalized}",
                                source_id="telegram.fragment",
                                telegram_identifier=normalized,
                                observation_type="fragment_username",
                                value=val,
                                source_url=frag_url,
                                visibility=TelegramVisibility.public,
                                collection_method="fragment_web_lookup",
                                confidence="high",
                                verification_status="observed",
                                evidence_reference=compute_evidence_hash(frag_url, 200, val),
                            )
                        )
                    else:
                        source_statuses["telegram_fragment"] = "no_match"
                else:
                    source_statuses["telegram_fragment"] = "unavailable"
            except Exception:
                source_statuses["telegram_fragment"] = "unavailable"

        async def _fetch_lyzem() -> None:
            lyz_url = f"https://lyzem.com/search?q={normalized}"
            try:
                await validate_safe_url_async(lyz_url)
                async with create_safe_client(
                    timeout=httpx.Timeout(6.0, connect=3.0), headers=headers
                ) as l_client:
                    l_res = await l_client.get(lyz_url)
                if l_res.status_code == 200:
                    hits = parse_lyzem_search_html(l_res.text, limit=8)
                    if hits:
                        source_statuses["telegram_lyzem"] = "succeeded"
                        for hit in hits:
                            observations.append(
                                TelegramObservation(
                                    entity_id=f"tg:lyzem:{hit['handle'].lower()}",
                                    source_id="telegram.lyzem",
                                    telegram_identifier=normalized,
                                    observation_type="lyzem_index_hit",
                                    value=f"@{hit['handle']} — {hit['label']}",
                                    source_url=hit["url"],
                                    visibility=TelegramVisibility.public,
                                    collection_method="lyzem_search",
                                    confidence="medium",
                                    verification_status="observed",
                                    evidence_reference=compute_evidence_hash(
                                        hit["url"], 200, hit["label"]
                                    ),
                                )
                            )
                    else:
                        source_statuses["telegram_lyzem"] = "no_match"
                else:
                    source_statuses["telegram_lyzem"] = "unavailable"
            except Exception:
                source_statuses["telegram_lyzem"] = "unavailable"

        await asyncio.gather(_fetch_fragment(), _fetch_lyzem())

        unique_posts, analytics = analyze_posts(raw_posts)
        gift_edges = (
            build_gift_and_channel_graph(user_profile, channels, unique_posts)
            if req.include_gift_network
            else []
        )

        has_findings = bool(user_profile or channels or unique_posts or observations)
        core_statuses = [
            source_statuses.get("telegram_public_profile", ""),
            source_statuses.get("telegram_public_channel", ""),
        ]
        is_partial = any(v in ("rate_limited", "unavailable", "error") for v in core_statuses)
        all_rate_limited = bool(core_statuses) and all(v == "rate_limited" for v in core_statuses)
        all_unavailable = bool(core_statuses) and all(
            v in ("unavailable", "error") for v in core_statuses
        )
        all_no_match = bool(core_statuses) and all(v == "no_match" for v in core_statuses)

        if has_findings:
            exec_status = "partial" if is_partial else "found"
        elif all_rate_limited:
            exec_status = "rate_limited"
        elif all_unavailable:
            exec_status = "unavailable"
        elif all_no_match:
            exec_status = "not_found"
        else:
            exec_status = "not_found" if not is_partial else "partial"

        return TelegramIntelligenceReport(
            investigation_id=inv_id,
            query=req.query,
            normalized_identifier=normalized,
            identifier_kind=kind,
            mode=req.mode,
            status=exec_status,
            partial_results=is_partial,
            warnings=warnings,
            source_statuses=source_statuses,
            user_profile=user_profile,
            channels=channels,
            posts=unique_posts,
            observations=observations,
            analytics=analytics,
            gift_edges=gift_edges,
            external_pivots=_build_external_pivots(normalized),
            audit_events=audit_events,
        )

    @staticmethod
    def export_json(report: TelegramIntelligenceReport) -> str:
        return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)

    @staticmethod
    def export_csv(report: TelegramIntelligenceReport) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
        writer.writerow(
            [
                "post_id",
                "channel_username",
                "published_at",
                "views",
                "forwarded_from",
                "post_url",
                "visibility",
                "evidence_hash",
                "text",
            ]
        )
        for p in report.posts:
            writer.writerow(
                [
                    _safe_csv(p.post_id),
                    _safe_csv(p.channel_username),
                    _safe_csv(p.published_at.isoformat() if p.published_at else ""),
                    _safe_csv(p.views),
                    _safe_csv(p.forwarded_from or ""),
                    _safe_csv(p.post_url),
                    _safe_csv(p.visibility.value),
                    _safe_csv(p.evidence_hash),
                    _safe_csv(p.text),
                ]
            )
        return buf.getvalue()


class TelegramIntelligenceModule(OSINTModule):
    """OpenTrace OSINTModule adapter integrating Telegram Intelligence into general investigations."""

    _metadata = ModuleMetadata(
        id="telegram.intelligence",
        name="Telegram Public Intelligence",
        version="1.0.0",
        supported_targets=[TargetType.username, TargetType.web],
        source_name="Telegram Public Preview",
        source_url="https://t.me",
        description="Extracts public Telegram profile, channel, post, and cross-reference intelligence.",
        category="messaging",
        access_type="public_web",
        license="MIT",
        limitations=[
            "Public web previews only unless explicitly authorized.",
            "Numeric user IDs cannot be resolved without public username or authorized Bot/MTProto scope.",
        ],
        timeout=10.0,
        max_requests=2,
    )

    @property
    def metadata(self) -> ModuleMetadata:
        return self._metadata

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id", ""))
        orch = TelegramIntelligenceOrchestrator()
        report = await orch.investigate(
            TelegramSearchRequest(query=target, mode=TelegramSearchMode.public_channel)
        )
        found = bool(report.user_profile or report.channels)
        primary_url = (
            report.channels[0].channel_url
            if report.channels
            else (
                report.user_profile.profile_url
                if report.user_profile
                else f"https://t.me/{report.normalized_identifier}"
            )
        )
        return [
            {
                "id": str(uuid.uuid4()),
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": self.metadata.source_name,
                "target_type": ctx.get("target_type", TargetType.username.value),
                "search_type": ctx.get("target_type", TargetType.username.value),
                "matched_identifier": report.normalized_identifier,
                "status": FindingStatus.found.value if found else FindingStatus.not_found.value,
                "source_status": SourceStatus.succeeded.value
                if found
                else SourceStatus.no_match.value,
                "verification_status": VerificationStatus.verified.value
                if found
                else VerificationStatus.unverified.value,
                "title": f"Telegram public intelligence for '{report.normalized_identifier}'"
                if found
                else f"No public Telegram profile or channel for '{report.normalized_identifier}'",
                "evidence": f"Evaluated public Telegram preview ({len(report.channels)} channel(s), {len(report.posts)} post(s)).",
                "source_url": primary_url,
                "observed_at": datetime.now(UTC),
                "confidence": Confidence.high.value if found else Confidence.medium.value,
                "data": report.model_dump(mode="json"),
                "evidence_hash": compute_evidence_hash(
                    primary_url, 200 if found else 404, report.normalized_identifier
                ),
            }
        ]
