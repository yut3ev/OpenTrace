"""Phone Exposure Timeline: Chronological breach/paste appearance tracking with strict password redaction."""

from __future__ import annotations

import base64
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule
from opentrace.modules.phone.phone_osint_pack import generate_phone_formats
from opentrace.modules.security.infostealer_intel import redact_credential_record


class PhoneExposureTimelineModule(OSINTModule):
    """Correlates phone appearances across public pastes and BYOK breach feeds into a chronological timeline."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="phone.exposure_timeline",
            name="Phone Exposure & Paste Timeline",
            version="1.0.0",
            supported_targets=[TargetType.phone],
            source_name="PSBDMP / LeakCheck / DeHashed",
            source_url="https://psbdmp.ws",
            description=(
                "Searches public paste indexes and optional BYOK breach feeds (LeakCheck, DeHashed) "
                "using normalized phone formats to build a chronological exposure timeline linking "
                "co-occurring emails and names (raw passwords strictly redacted)."
            ),
            category="phone",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=14.0,
            max_requests=4,
            limitations=[
                "LeakCheck and DeHashed lookups require optional BYOK keys in Settings; raw passwords are always redacted.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        info = generate_phone_formats(target)
        e164 = info["e164"]
        if not e164:
            return []
        digits = info["digits"]

        leakcheck_key = os.environ.get("LEAKCHECK_API_KEY", "").strip()
        dehashed_key = os.environ.get("DEHASHED_API_KEY", "").strip()
        dehashed_email = os.environ.get("DEHASHED_EMAIL", "").strip()

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(7.0, connect=3.5),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("phone_timeline_transport") is not None:
            client_kwargs["transport"] = ctx["phone_timeline_transport"]

        timeline_events: list[dict[str, Any]] = []
        linked_emails: set[str] = set()
        linked_names: set[str] = set()
        linked_usernames: set[str] = set()

        psb_url = f"https://psbdmp.ws/api/v3/search/{quote(digits)}"
        await validate_safe_url_async(psb_url)

        async with create_safe_client(**client_kwargs) as client:
            # 1. Public Pastebin Dump Index (PSBDMP)
            try:
                pr = await client.get(psb_url)
                if pr.status_code == 200:
                    pd = pr.json()
                    rows = (
                        pd.get("data")
                        if isinstance(pd, dict)
                        else (pd if isinstance(pd, list) else [])
                    )
                    if isinstance(rows, list):
                        for row in rows[:10]:
                            if isinstance(row, dict) and row.get("id"):
                                timeline_events.append(
                                    {
                                        "source": "PSBDMP",
                                        "date": str(row.get("time") or "unknown"),
                                        "title": f"Public Paste {row.get('id')}",
                                        "url": f"https://pastebin.com/{row.get('id')}",
                                        "co_entities": [],
                                    }
                                )
            except Exception:
                pass

            # 2. LeakCheck v2 (BYOK)
            if leakcheck_key:
                lc_url = f"https://leakcheck.io/api/v2/query/{quote(e164)}"
                await validate_safe_url_async(lc_url)
                try:
                    lr = await client.get(lc_url, headers={"X-API-Key": leakcheck_key})
                    if lr.status_code == 200:
                        ld = lr.json()
                        entries = ld.get("result") if isinstance(ld, dict) else None
                        if isinstance(entries, list):
                            for ent in entries[:15]:
                                if not isinstance(ent, dict):
                                    continue
                                safe_ent = redact_credential_record(ent)
                                src_obj = safe_ent.get("source")
                                src_name = (
                                    src_obj.get("name")
                                    if isinstance(src_obj, dict)
                                    else str(src_obj or "LeakCheck")
                                )
                                bdate = (
                                    str(src_obj.get("breach_date") or "unknown")
                                    if isinstance(src_obj, dict)
                                    else "unknown"
                                )
                                co: list[str] = []
                                if safe_ent.get("email") and "@" in str(safe_ent["email"]):
                                    em = str(safe_ent["email"]).strip().lower()
                                    linked_emails.add(em)
                                    co.append(em)
                                if safe_ent.get("username"):
                                    un = str(safe_ent["username"]).strip()
                                    linked_usernames.add(un)
                                    co.append(f"@{un}")
                                timeline_events.append(
                                    {
                                        "source": "LeakCheck",
                                        "date": bdate,
                                        "title": src_name,
                                        "fields": safe_ent.get("fields") or [],
                                        "co_entities": co,
                                    }
                                )
                except Exception:
                    pass

            # 3. DeHashed (BYOK)
            if dehashed_key and dehashed_email:
                dh_url = f"https://api.dehashed.com/search?query=phone:{quote(digits)}&size=15"
                await validate_safe_url_async(dh_url)
                auth_b64 = base64.b64encode(f"{dehashed_email}:{dehashed_key}".encode()).decode(
                    "ascii"
                )
                try:
                    dr = await client.get(dh_url, headers={"Authorization": f"Basic {auth_b64}"})
                    if dr.status_code == 200:
                        dd = dr.json()
                        entries = dd.get("entries") if isinstance(dd, dict) else None
                        if isinstance(entries, list):
                            for ent in entries[:15]:
                                if not isinstance(ent, dict):
                                    continue
                                safe_ent = redact_credential_record(ent)
                                co = []
                                if safe_ent.get("email") and "@" in str(safe_ent["email"]):
                                    em = str(safe_ent["email"]).strip().lower()
                                    linked_emails.add(em)
                                    co.append(em)
                                if safe_ent.get("name"):
                                    nm = str(safe_ent["name"]).strip()
                                    if len(nm) >= 2:
                                        linked_names.add(nm)
                                        co.append(nm)
                                if safe_ent.get("username"):
                                    un = str(safe_ent["username"]).strip()
                                    linked_usernames.add(un)
                                    co.append(f"@{un}")
                                timeline_events.append(
                                    {
                                        "source": "DeHashed",
                                        "date": str(safe_ent.get("obtained_from") or "unknown"),
                                        "title": str(safe_ent.get("database_name") or "Breach"),
                                        "co_entities": co,
                                    }
                                )
                except Exception:
                    pass

        timeline_events.sort(key=lambda e: str(e.get("date") or "9999"))
        found_any = bool(timeline_events)
        ev = (
            f"Phone exposure timeline for {e164}: {len(timeline_events)} event(s), "
            f"{len(linked_emails)} co-occurring email(s), {len(linked_names)} name(s) "
            f"(raw passwords strictly redacted)."
        )

        return [
            {
                "id": f"phone-timeline-{digits}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Phone Exposure Timeline",
                "source_url": psb_url,
                "public_evidence_url": psb_url,
                "target_type": TargetType.phone.value,
                "matched_identifier": e164,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "phone_exposure_timeline",
                "title": (
                    f"Phone Exposure Timeline ({len(timeline_events)} events)"
                    if found_any
                    else f"No Public Phone Paste/Breach Events ({e164})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(psb_url, 200, ev),
                "data": {
                    "phone": e164,
                    "raw_passwords_redacted": True,
                    "event_count": len(timeline_events),
                    "timeline": timeline_events,
                    "linked_emails": sorted(linked_emails),
                    "linked_names": sorted(linked_names),
                    "linked_usernames": sorted(linked_usernames),
                },
            }
        ]
